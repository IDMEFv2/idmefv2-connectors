'''
Runs the CrowdStrike Falcon to IDMEFv2 connector in alerts or streams mode

    python -m idmefv2.connectors.crowdstrike -c crowdstrike-idmefv2.conf
        [--replay-dead-letters | --clear-halt]

Exit codes: 0 when SIGTERM or SIGINT stopped the loop or a command finished, EXIT_REFUSED (1)
when the connector refuses to start or fails, 2 for a command line error, EXIT_HALTED (3) when the
dead-letter threshold halted it, at the time or at a later start or --replay-dead-letters,
EXIT_FORBIDDEN (4) when the CrowdStrike API refused a call for good, the first token request
included (alertssource.Forbidden).
'''
import collections
import configparser
import dataclasses
import datetime
import functools
import getpass
import hashlib
import json
import logging
import math
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
import urllib3
from falconpy import Alerts, EventStreams
from jsonschema.exceptions import SchemaError
from ..configuration import Configuration
from ..connector import ConnectorArgumentParser
from . import crowdstrikeconverter
from .alertssource import (LIMIT, SCOPE, TOKEN, VERDICTS, AlertsSource, Forbidden, epoch_ns,
                          without_host)
from .forwarder import SEEN, Forwarder, SourceRecord, TooManyDeadLetters, manager_client
from .schema import DEFAULT_SCHEMA, Validator
from .state import DeadLetterLog, StateError, StateStore
from .streamssource import APP_ID, FEED_TIMEOUT, StreamsSource

EXIT_REFUSED = 1
EXIT_HALTED = 3
EXIT_FORBIDDEN = 4
ENVIRONMENT = ('FALCON_CLIENT_ID', 'FALCON_CLIENT_SECRET', 'FALCON_BASE_URL')
_SECRET_KEYS = ('password', 'client_id', 'client_secret')
# [crowdstrike] key: default, minimum, maximum
_NUMBERS = {
    'poll_interval': (30, 1, 86400),  # a day; a far larger wait overflows threading.Event.wait
    'page_size': (500, 1, LIMIT),
    # above the indexing lag of the Alerts API
    # TODO(verify) that query_alerts_v2 and get_alerts_v2 agree on updated_timestamp below upper
    'settle_seconds': (60, 60, math.inf),
    'stall_error_seconds': (900, 60, 86400),
    'predid_memory_days': (90, 1, math.inf),
    'deadletter_window': (50, 1, sys.maxsize),  # the largest deque
    'deadletter_limit': (25, 1, math.inf),  # the Forwarder refuses one above the window
    # a day, as poll_interval: a feed silent that long is dead
    'stream_idle_timeout_seconds': (FEED_TIMEOUT, 1, 86400),
}
# the keys of one mode; a value under the other mode is a startup refusal, since the two modes
# name one detection by two revisions and a process per mode would send it twice
_ALERTS_KEYS = ('filter', 'page_size', 'settle_seconds', 'stall_error_seconds', 'start')
_STREAMS_KEYS = ('app_id', 'stream_start', 'stream_idle_timeout_seconds')
_EVICT_EVERY = 86400  # seconds
_FALCON_TIMEOUT = 60  # seconds; FalconPy sets none, and a stuck call would hold the loop forever

_logger = logging.getLogger('crowdstrike-connector')


def _number(cfg: configparser.ConfigParser, key: str) -> int:
    default, low, high = _NUMBERS[key]
    value = cfg.getint('crowdstrike', key, fallback=default)
    if not low <= value <= high:
        raise ValueError(f'[crowdstrike] {key} is {value}, out of [{low}, {high}]')
    return value


def _boolean(cfg: configparser.ConfigParser, section: str, key: str, default: bool) -> bool:
    try:
        return cfg.getboolean(section, key, fallback=default)
    except ValueError as e:  # configparser's text quotes the value but not the key
        raise ValueError(f'[{section}] {key}: {e}') from None


def _settings(cfg: configparser.ConfigParser) -> crowdstrikeconverter.Settings:
    entities = {}
    if cfg.has_section('crowdstrike.entities'):
        for cid, value in cfg.items('crowdstrike.entities'):
            entity_id, _, entity_name = (part.strip() for part in value.partition(','))
            if not (entity_id and entity_name):
                raise ValueError(f'[crowdstrike.entities] {cid} takes <EntityId>, <EntityName>')
            entities[cid] = (entity_id, entity_name)
    keys = {field.name for field in dataclasses.fields(crowdstrikeconverter.Settings)}
    return crowdstrikeconverter.Settings(
        **{key: value for key in keys - {'entities'}
           if (value := cfg.get('crowdstrike', key, fallback=''))},
        entities=entities)


def falcon(service, member_cid: str):
    '''
    The FalconPy service class (Alerts or EventStreams) of FALCON_CLIENT_ID,
    FALCON_CLIENT_SECRET and FALCON_BASE_URL

    Raises:
        Forbidden: the token request answered 401 or 403
        ValueError: the token request failed otherwise, as with a 429, a 5xx or FalconPy's 500
            for a network error
        Both texts name the status and the reason, with the host masked.
    '''
    # FalconPy asks for a token as soon as the service class is built
    client = service(client_id=os.environ['FALCON_CLIENT_ID'],
                     client_secret=os.environ['FALCON_CLIENT_SECRET'],
                     base_url=os.environ['FALCON_BASE_URL'], member_cid=member_cid or None,
                     timeout=_FALCON_TIMEOUT)
    # FalconPy records a refused token instead of raising (falconpy 1.6.6
    # _auth_object/_falcon_interface.py:328-344, read through :528-544)
    if client.token_status != 201:
        reason = without_host(client.token_fail_reason or '')
        # TODO(verify) what a 403 means: no source says, and it stops as a 401 does
        if client.token_status in VERDICTS:
            raise Forbidden(TOKEN, client.token_status, reason)
        raise ValueError(f'the CrowdStrike token request answered {client.token_status}: {reason}')
    return client


def falcon_alerts(member_cid: str) -> Alerts:
    '''The FalconPy Alerts of the environment, see falcon'''
    return falcon(Alerts, member_cid)


def _app_id(get) -> str:
    '''
    Raises:
        ValueError: app_id is not APP_ID (the text shows its length, never its value), or the
            installed urllib3 lacks what the feed reader needs
    '''
    app_id = get('app_id', fallback='')
    if not APP_ID.fullmatch(app_id):
        raise ValueError(f'[crowdstrike] app_id takes 1 to 32 letters and digits, got '
                         f'{len(app_id)} characters')
    missing = [name for name in ('read1', 'shutdown')
               if not hasattr(urllib3.response.HTTPResponse, name)]
    if missing:
        raise ValueError(f'urllib3 {urllib3.__version__} has no HTTPResponse.'
                         f'{" or ".join(missing)}, which streams mode needs; upgrade urllib3')
    return app_id


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _who() -> str:
    try:
        return f'{getpass.getuser()} (uid {os.getuid()})'
    except (KeyError, OSError):
        return f'uid {os.getuid()}'


def _refuse_the_other_mode(cfg: configparser.ConfigParser, mode: str):
    '''
    Raises:
        ValueError: a key of the other mode holds a value; the text names the keys, never a
            value. An empty value, as app_id = in the sample, counts as unset.
    '''
    other, keys = ('streams', _STREAMS_KEYS) if mode == 'alerts' else ('alerts', _ALERTS_KEYS)
    if found := [key for key in keys if cfg.get('crowdstrike', key, fallback='')]:
        raise ValueError(f'[crowdstrike] {", ".join(found)}: {other} mode keys, refused in '
                         f'{mode} mode; run one mode per tenant')


def _alerts_options(cfg: configparser.ConfigParser, state: StateStore, state_dir: Path) -> dict:
    '''
    The AlertsSource options of the file, every alerts key checked here

    Raises:
        ValueError: start is missing while the state holds no cursor, start or the cursor is
            not an RFC 3339 UTC timestamp, or a number is out of range
    '''
    get = functools.partial(cfg.get, 'crowdstrike')
    start = get('start', fallback='') or None
    cursor = state.cursor(SCOPE)
    if start is None and cursor is None:
        raise ValueError(f'[crowdstrike] start is needed while {state_dir} holds no cursor')
    if start not in (None, 'now') and epoch_ns(start) is None:
        raise ValueError(f'[crowdstrike] start takes now or an RFC 3339 UTC timestamp, got '
                         f'{start}')
    if cursor is not None and epoch_ns(cursor) is None:
        raise ValueError(f'{state_dir} holds an alerts cursor that is not an RFC 3339 UTC '
                         'timestamp with a Z suffix; store the value the stall ERROR line names')
    return {'fql': get('filter', fallback="product:'epp'"), 'start': start,
            **{key: _number(cfg, key) for key in _NUMBERS if key in _ALERTS_KEYS}}


def _streams_options(cfg: configparser.ConfigParser) -> dict:
    '''
    The StreamsSource options of the file, every streams key checked here

    Raises:
        ValueError: see _app_id, stream_start is not now or an RFC 3339 UTC timestamp, or
            stream_idle_timeout_seconds is out of range
    '''
    get = functools.partial(cfg.get, 'crowdstrike')
    start = get('stream_start', fallback='') or 'now'
    if start != 'now' and epoch_ns(start) is None:
        raise ValueError(f'[crowdstrike] stream_start takes now or an RFC 3339 UTC timestamp, '
                         f'got {start}')
    return {'app_id': _app_id(get), 'start': start,
            'idle_timeout': _number(cfg, 'stream_idle_timeout_seconds')}


def _secrets_from_the_environment(cfg: configparser.ConfigParser):
    '''
    Raises:
        ValueError: the file holds a secret key, or a FALCON_* variable is unset
    '''
    found = [f'[{section}] {key}' for section in cfg.sections() for key in _SECRET_KEYS
             if cfg.has_option(section, key)]
    if found:
        raise ValueError(f'{", ".join(found)}: secrets come from the environment only')
    missing = [name for name in ENVIRONMENT if not os.environ.get(name)]
    if missing:
        raise ValueError(f'set {", ".join(missing)}')


class _Connector:  # pylint: disable=too-many-instance-attributes
    '''The connector a configuration describes, after every startup check, with its state open'''
    def __init__(self, cfg: configparser.ConfigParser):
        '''
        Raises:
            ValueError, configparser.Error, OSError, SchemaError, StateError: a startup refusal
        '''
        _secrets_from_the_environment(cfg)
        if password := os.environ.get('IDMEFV2_PASSWORD'):
            cfg.set('idmefv2', 'password', password.replace('%', '%%'))
        get = functools.partial(cfg.get, 'crowdstrike')
        self.mode = get('mode', fallback='alerts')
        if self.mode not in ('alerts', 'streams'):
            raise ValueError('[crowdstrike] mode takes alerts or streams')
        _refuse_the_other_mode(cfg, self.mode)
        numbers = {key: _number(cfg, key) for key in _NUMBERS
                   if key not in _ALERTS_KEYS + _STREAMS_KEYS}
        settings = _settings(cfg)
        schema = get('schema', fallback=DEFAULT_SCHEMA.name)
        packaged = DEFAULT_SCHEMA.parent / schema
        validator = Validator(packaged if packaged.is_file() else schema)
        validator.require(crowdstrikeconverter.vocabulary(settings))
        # manager_client and the shared connector.py read them with a refusal that hides the key
        concerto_compat = _boolean(cfg, 'idmefv2', 'concerto_compat', False)
        _boolean(cfg, 'idmefv2', 'verify', False)
        client = manager_client(cfg)
        emit_pred_id = _boolean(cfg, 'crowdstrike', 'emit_pred_id', True)
        if concerto_compat and emit_pred_id:
            _logger.warning('[crowdstrike] emit_pred_id is true with [idmefv2] concerto_compat: '
                            'for each PredID, Concerto at a865c37 marks Obsolete every stored '
                            'alert that shares a hyphen-separated group of its ID with the '
                            'PredID, not only the predecessor; see the section Concerto of the '
                            'connector README (README.md#concerto)')
        self.member_cid = get('member_cid', fallback='')
        state_dir = Path(get('state_dir'))
        # a digest keeps the tenant address out of the state's error messages
        base_url = hashlib.sha256(os.environ['FALCON_BASE_URL'].encode()).hexdigest()[:16]
        self.state = StateStore(state_dir, f'{base_url}|{self.member_cid}|{self.mode}')
        try:
            self.source_options = _streams_options(cfg) if self.mode == 'streams' \
                else _alerts_options(cfg, self.state, state_dir)
            self.dead_letters = DeadLetterLog(state_dir / 'deadletter.jsonl')
            self.forwarder = Forwarder(
                crowdstrikeconverter.CrowdStrikeConverter(settings), validator, client, self.state,
                self.dead_letters,
                deadletter_window=numbers['deadletter_window'],
                deadletter_limit=numbers['deadletter_limit'],
                suppress_noop=_boolean(cfg, 'crowdstrike', 'suppress_noop_updates', True),
                emit_pred_id=emit_pred_id)
        except BaseException:
            self.state.close()
            raise
        self.poll_interval = numbers['poll_interval']
        self.memory_days = numbers['predid_memory_days']

    def _source(self, stop: threading.Event):
        '''The source of the mode, over the FalconPy service class of the environment'''
        if self.mode == 'streams':
            return StreamsSource(falcon(EventStreams, self.member_cid), self.state,
                                 sleep=stop.wait, **self.source_options)
        return AlertsSource(falcon(Alerts, self.member_cid), self.state, sleep=stop.wait,
                            **self.source_options)

    def run(self, stop: threading.Event) -> int:
        '''Polls, delivers and commits each cycle until stop is set, halts, or a call is refused'''
        try:
            source = self._source(stop)
        except Forbidden as e:
            _logger.critical('stopping with exit code %d: %s', EXIT_FORBIDDEN, e)
            return EXIT_FORBIDDEN
        except ValueError as e:
            _logger.critical('refusing to start: %s', e)
            return EXIT_REFUSED
        evict_at = 0
        try:
            while not stop.is_set():
                if time.monotonic() >= evict_at:
                    self._evict()
                    evict_at = time.monotonic() + _EVICT_EVERY
                try:
                    batch = source.poll()
                    outcomes = self.forwarder.process(batch)
                except Forbidden as e:
                    # nothing stored: the fix is in the Falcon console, and the next start works
                    _logger.critical('stopping with exit code %d: %s', EXIT_FORBIDDEN, e)
                    return EXIT_FORBIDDEN
                except TooManyDeadLetters as e:
                    self._halt(batch, e)
                    return EXIT_HALTED
                counts = collections.Counter(outcome.kind for outcome in outcomes)
                # the window starts at the cursor's record, so an idle cycle skips it again
                if counts.keys() - {SEEN}:
                    _logger.info('batch of %d records: %s', len(batch), dict(counts))
                if not source.handled(outcomes):
                    stop.wait(self.poll_interval)
        finally:
            source.close()
        _logger.info('stopped by a signal after the last commit')
        return 0

    def replay(self) -> int:
        '''Sends the dead letters again'''
        _logger.info('dead letters replayed: %s', dict(self.forwarder.replay_dead_letters()))
        return 0

    def clear_halt(self) -> int:
        '''Deletes the halt row and logs who cleared it'''
        halt = self.state.clear_halt()
        if halt is None:
            _logger.info('no halt to clear')
        else:
            _logger.warning('halt of %s cleared at %s by %s on %s, process %d', halt['time'],
                            _utc_now(), _who(), socket.gethostname(), os.getpid())
        return 0

    def _evict(self):
        # a key with letters keeps its revisions, which the replay of its letters needs
        keep = {letter.key for letter in self.dead_letters.read()}
        if evicted := self.state.evict(self.memory_days, keep):
            _logger.info('%d revisions older than %d days evicted', evicted, self.memory_days)

    def _halt(self, batch: list[SourceRecord], error: TooManyDeadLetters):
        halt = {'reason': str(error), 'time': _utc_now(),
                'batch': {'first': [batch[0].key, batch[0].revision],
                          'last': [batch[-1].key, batch[-1].revision]},
                'counters': error.counters}
        self.state.halt(halt)
        shown = {**halt, 'batch': {end: [crowdstrikeconverter.key_ref(key), revision]
                                   for end, (key, revision) in halt['batch'].items()}}
        _logger.critical('halted with exit code %d, which every start repeats until --clear-halt: '
                         '%s', EXIT_HALTED, json.dumps(shown))


def main(argv: list[str] | None = None) -> int:  # pylint: disable=too-many-return-statements
    '''
    Runs the connector, or one of its commands, on the configuration file the command line
    names. Call it from the main thread, which receives SIGTERM and SIGINT.

    Returns:
        int: the exit code
    '''
    parser = ConnectorArgumentParser('crowdstrike')
    command = parser.add_mutually_exclusive_group()
    command.add_argument('--replay-dead-letters', action='store_true',
                         help='send the dead letters again, then exit')
    command.add_argument('--clear-halt', action='store_true',
                         help='delete the halt the dead-letter threshold stored, then exit')
    opts = parser.parse_args(argv)
    try:
        cfg = Configuration(opts)
        log_format = cfg.get('logging', 'format', fallback=logging.BASIC_FORMAT)
        # a field no record has fails here, not on every line the connector logs
        logging.Formatter(log_format).format(logging.makeLogRecord({}))
        logging.basicConfig(level=cfg.get('logging', 'level', fallback='INFO'),
                            filename=cfg.get('logging', 'file', fallback=None), format=log_format)
        if not cfg.sections():
            raise ValueError(f'{opts.conf_file} is missing, unreadable or empty')
        connector = _Connector(cfg)
    except configparser.InterpolationError as e:
        # its text quotes the value, which may hold a secret
        _logger.critical('refusing to start: [%s] %s has a %% that is not %%%% or %%(name)s',
                         e.section, e.option)
        return EXIT_REFUSED
    except (configparser.NoSectionError, configparser.NoOptionError, OSError, SchemaError,
            StateError, ValueError) as e:
        _logger.critical('refusing to start: %s', e)
        return EXIT_REFUSED
    except configparser.Error as e:
        # the text of a parsing error quotes the offending lines, which may hold a secret
        lines = getattr(e, 'errors', None) or [(getattr(e, 'lineno', None), '')]
        _logger.critical('refusing to start: %s, %s on line %s', opts.conf_file, type(e).__name__,
                         ', '.join(str(number) for number, _ in lines))
        return EXIT_REFUSED
    try:
        if opts.clear_halt:
            return connector.clear_halt()
        if halt := connector.state.halted():
            _logger.critical('halted since %s, refusing to process: %s. Fix the cause, then run '
                             'with --clear-halt', halt['time'], halt['reason'])
            return EXIT_HALTED
        if opts.replay_dead_letters:
            return connector.replay()
        stop = threading.Event()
        previous = {number: signal.signal(number, lambda *_: stop.set())
                    for number in (signal.SIGTERM, signal.SIGINT)}
        try:
            return connector.run(stop)
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
    finally:
        connector.state.close()


if __name__ == '__main__':
    sys.exit(main())
