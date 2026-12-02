# pylint: disable=missing-function-docstring, too-few-public-methods, redefined-outer-name
'''
Tests for the command line entry point, with a fake FalconPy Alerts, a local plain HTTP Manager
and a real state, and one test with the real FalconPy Alerts against a local fake API
'''
import configparser
import contextlib
import http.server
import json
import logging
import os
import re
import signal
import sqlite3
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import pytest
from ..idmefv2client_test import PKI
from . import __main__ as connector
from . import crowdstrikeconverter, state, streamssource
from .alertssource import MISSING_FOR, rfc3339
from .alertssource_test import CANARY_HOST, CONNECTION_ERRORS, NOW, FakeAlerts
from .crowdstrikeconverter import message_id
from .forwarder_test import VALIDATOR
from .state import DeadLetter, DeadLetterLog, Revision, StateStore
from .streamssource_test import FakeEventStreams, epp, keyless, other
from .streamssource_test import feed  # pylint: disable=unused-import

TESTDATA = Path(__file__).parent / 'testdata'
FIXTURES = {path.name: json.loads(path.read_text(encoding='utf-8'))
            for path in sorted(TESTDATA.glob('alert-*.json'))}
EPP = sorted(alert['composite_id'] for alert in FIXTURES.values() if alert['product'] == 'epp')
ENVIRONMENT = {'FALCON_CLIENT_ID': 'client-id-for-tests',
               'FALCON_CLIENT_SECRET': 'secret-for-tests',
               'FALCON_BASE_URL': 'https://api.example.test'}


class StoppingAlerts(FakeAlerts):
    '''Raises a stop signal, SIGTERM by default, in each get_alerts_v2'''
    stop_signal = signal.SIGTERM

    def get_alerts_v2(self, composite_ids):
        signal.raise_signal(self.stop_signal)
        return super().get_alerts_v2(composite_ids)


def write_conf(path: Path, sections: dict) -> str:
    '''An INI file of sections; a key set to None is left out'''
    path.write_text(''.join(f'[{section}]\n' + ''.join(f'{key} = {value}\n'
                                                       for key, value in keys.items()
                                                       if value is not None)
                            for section, keys in sections.items()), encoding='utf-8')
    return str(path)


@pytest.fixture
def run(tmp_path, manager, monkeypatch):
    '''main on a test configuration with the given changes and command line options'''
    for name, value in ENVIRONMENT.items():
        monkeypatch.setenv(name, value)
    built = []

    def falcon(**options):
        built.append(options)
        return run.alerts

    monkeypatch.setattr(connector, 'Alerts', falcon)

    def run(*options, changes=None):
        sections = {
            'idmefv2': {'url': f'http://127.0.0.1:{manager.server_port}/',
                        'concerto_compat': 'true'},
            'crowdstrike': {'state_dir': str(tmp_path / 'state'), 'start': '2026-10-01T00:00:00Z'},
        }
        for section, keys in (changes or {}).items():
            sections.setdefault(section, {}).update(keys)
        return connector.main(['-c', write_conf(tmp_path / 'connector.conf', sections), *options])

    run.alerts, run.built, run.state_dir = StoppingAlerts(*FIXTURES.values()), built, \
        tmp_path / 'state'
    return run


class _StopAtFirstWait(threading.Event):
    '''The stop event of a run that ends at its first wait, recording the waits'''
    waits = []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        self.set()
        return True


@pytest.fixture
def waits(monkeypatch):
    monkeypatch.setattr(connector, 'threading', SimpleNamespace(Event=_StopAtFirstWait))
    monkeypatch.setattr(_StopAtFirstWait, 'waits', [])
    return _StopAtFirstWait.waits


def history(count):
    '''count epp alerts one second apart'''
    basic = FIXTURES['alert-epp-basic.json']
    return FakeAlerts(*({**basic, 'composite_id': f'{basic["cid"]}:ind:{n:04}',
                         'updated_timestamp': rfc3339((NOW - 3600 + n) * 10**9)}
                        for n in range(count)))


def posted(manager):
    return [json.loads(request['body']) for request in manager.seen]


def test_the_default_stall_error_comes_after_an_id_can_count_as_deleted():
    default, low, _ = connector._NUMBERS['stall_error_seconds']  # pylint: disable=protected-access
    assert default * 10**9 > MISSING_FOR > low * 10**9


def test_a_long_history_is_read_without_waiting_between_full_pages(run, manager, waits):
    run.alerts = history(25)
    assert run(changes={'crowdstrike': {'page_size': '10'}}) == 0
    assert waits == [30] and len(posted(manager)) == 25


@pytest.mark.parametrize('fail, waited', [
    (lambda run, manager: manager.replies.append((503, {})), [30]),
    (lambda run, manager: run.alerts.failures['query_alerts_v2'].append(500), [30]),
    (lambda run, manager: run.alerts.failures['get_alerts_v2'].append(500), [30]),
    (lambda run, manager: run.alerts.failures['query_alerts_v2'].extend([None, 429]), [30]),
], ids=['manager-503', 'query-500', 'get-500', 'query-429'])
def test_a_failing_manager_or_api_waits_after_its_cycle(run, manager, waits, fail, waited):
    run.alerts = history(25)
    fail(run, manager)
    assert run(changes={'crowdstrike': {'page_size': '10'}}) == 0
    assert waits == waited and len(posted(manager)) < 25


def store(run):
    '''The state of the last run, opened with the scope that run stored'''
    with contextlib.closing(sqlite3.connect(run.state_dir / 'state.sqlite')) as db:
        (scope,) = db.execute("SELECT value FROM meta WHERE name = 'scope'").fetchone()
    return contextlib.closing(StateStore(run.state_dir, scope))


def critical(caplog):
    return [record.getMessage() for record in caplog.records if record.levelno == logging.CRITICAL]


def test_a_run_delivers_every_epp_alert_once_then_each_update_with_pred_id(run, manager):
    assert run() == 0
    messages = posted(manager)
    assert sorted(message['AltNames'][0] for message in messages) == EPP
    assert not any(VALIDATOR.errors(message) for message in messages)
    basic = FIXTURES['alert-epp-basic.json']
    run.alerts.entities[basic['composite_id']] = {**basic, 'status': 'closed',
                                                  'updated_timestamp': '2026-11-04T09:00:00Z'}
    assert run() == 0
    [update] = posted(manager)[len(messages):]
    assert update['ID'] == message_id(basic['composite_id'], '2026-11-04T09:00:00Z')
    assert update['PredID'] == [message_id(basic['composite_id'], basic['updated_timestamp'])]


def test_emit_pred_id_false_sends_updates_without_pred_id_until_it_is_true_again(run, manager):
    basic = FIXTURES['alert-epp-basic.json']
    key = basic['composite_id']

    def update(timestamp, status, changes=None):
        run.alerts.entities[key] = {**basic, 'status': status, 'updated_timestamp': timestamp}
        sent = len(posted(manager))
        assert run(changes=changes) == 0
        [message] = posted(manager)[sent:]
        return message

    off = {'crowdstrike': {'emit_pred_id': 'false'}}
    assert run(changes=off) == 0
    assert 'PredID' not in update('2026-11-04T09:00:00Z', 'closed', off)
    with store(run) as committed:
        assert committed.revisions([key])[key].delivered == '2026-11-04T09:00:00Z'
    assert update('2026-11-04T09:30:00Z', basic['status'])['PredID'] \
        == [message_id(key, '2026-11-04T09:00:00Z')]


@pytest.mark.parametrize('stop', [signal.SIGTERM, signal.SIGINT])
def test_a_stop_signal_ends_the_loop_after_the_commit_of_the_current_batch(run, manager, stop):
    handlers = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    run.alerts.stop_signal = stop
    assert run() == 0
    assert sorted(message['AltNames'][0] for message in posted(manager)) == EPP
    with store(run) as committed:
        assert committed.cursor('alerts') == FIXTURES['alert-epp-mac.json']['updated_timestamp']
    assert (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)) == handlers


def test_falconpy_gets_the_environment_credentials_and_the_member_cid(run):
    assert run(changes={'crowdstrike': {'member_cid': 'child-cid'}}) == 0
    [options] = run.built
    assert {key: options[key] for key in ('client_id', 'client_secret', 'base_url',
                                          'member_cid')} \
        == {'client_id': ENVIRONMENT['FALCON_CLIENT_ID'],
            'client_secret': ENVIRONMENT['FALCON_CLIENT_SECRET'],
            'base_url': ENVIRONMENT['FALCON_BASE_URL'], 'member_cid': 'child-cid'}
    assert 'sanitize_log' not in options and not options.get('debug')


TLS_KEYS = {'url': 'https://manager.localhost/', 'concerto_compat': None,
            'cert': PKI / 'client.pem', 'key': PKI / 'client.key', 'ca': PKI / 'ca.pem'}


@pytest.mark.parametrize('changes, environment, refusal', [
    ({'idmefv2': {'password': 'p'}}, {}, '[idmefv2] password'),
    ({'crowdstrike': {'client_secret': 's'}}, {}, '[crowdstrike] client_secret'),
    ({}, {'FALCON_CLIENT_SECRET': None}, 'FALCON_CLIENT_SECRET'),
    ({'idmefv2': {'concerto_compat': None}}, {}, 'cert and ca'),
    ({'idmefv2': {**TLS_KEYS, 'verify': 'false'}}, {}, 'verify'),
    ({'crowdstrike': {'start': None}}, {}, 'start is needed'),
    ({'crowdstrike': {'start': "2026-10-01T00:00:00Z'"}}, {}, 'RFC 3339'),
    ({'crowdstrike': {'start': '2026-02-30T00:00:00Z'}}, {}, 'RFC 3339'),
    ({'crowdstrike': {'mode': 'other'}}, {}, 'mode'),
    ({'crowdstrike': {'mode': 'streams', 'start': None}}, {}, 'app_id takes'),
    ({'crowdstrike': {'mode': 'streams', 'start': None, 'app_id': 'a' * 33}}, {},
     'got 33 characters'),
    ({'crowdstrike': {'mode': 'streams', 'start': None, 'app_id': 'my-app'}}, {},
     'got 6 characters'),
    ({'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'page_size': '10'}}, {},
     '[crowdstrike] page_size, start: alerts mode keys, refused in streams mode'),
    ({'crowdstrike': {'app_id': 'test1', 'stream_start': 'now'}}, {},
     '[crowdstrike] app_id, stream_start: streams mode keys, refused in alerts mode'),
    ({'crowdstrike': {'stream_idle_timeout_seconds': '60'}}, {},
     '[crowdstrike] stream_idle_timeout_seconds: streams mode keys, refused in alerts mode'),
    ({'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None,
                      'stream_idle_timeout_seconds': '0'}}, {},
     'stream_idle_timeout_seconds is 0, out of [1, 86400]'),
    ({'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None,
                      'stream_idle_timeout_seconds': '86401'}}, {},
     'stream_idle_timeout_seconds is 86401, out of [1, 86400]'),
    ({'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None,
                      'stream_start': '2026-02-30T00:00:00Z'}}, {}, 'stream_start takes'),
    ({'crowdstrike': {'page_size': '10001'}}, {}, 'page_size'),
    ({'crowdstrike': {'settle_seconds': '-1'}}, {}, 'settle_seconds'),
    ({'crowdstrike': {'settle_seconds': '59'}}, {}, 'settle_seconds'),
    ({'crowdstrike': {'stall_error_seconds': '59'}}, {}, 'stall_error_seconds'),
    ({'crowdstrike': {'poll_interval': '86401'}}, {}, 'poll_interval'),
    ({'crowdstrike': {'deadletter_limit': '60'}}, {}, 'deadletter_limit'),
    ({'crowdstrike': {'deadletter_window': '9' * 20}}, {}, 'deadletter_window'),
    ({'crowdstrike.entities': {'cid-a': 'entity-without-name'}}, {}, '[crowdstrike.entities]'),
    ({'crowdstrike': {'suppress_noop_updates': 'maybe'}}, {},
     '[crowdstrike] suppress_noop_updates: Not a boolean: maybe'),
    ({'crowdstrike': {'emit_pred_id': 'maybe'}}, {},
     '[crowdstrike] emit_pred_id: Not a boolean: maybe'),
    ({'crowdstrike': {'emit_pred_id': ''}}, {}, '[crowdstrike] emit_pred_id: Not a boolean: '),
    ({'idmefv2': {'concerto_compat': 'maybe'}}, {},
     '[idmefv2] concerto_compat: Not a boolean: maybe'),
    ({'idmefv2': {'verify': 'maybe'}}, {}, '[idmefv2] verify: Not a boolean: maybe'),
], ids=['idmefv2-password', 'client-secret', 'no-secret-env', 'no-tls', 'tls-no-verify',
        'first-run-no-start', 'start-not-rfc3339', 'start-february-30',
        'other-mode', 'no-app-id', 'app-id-33', 'app-id-dash', 'alerts-keys-in-streams-mode',
        'streams-keys-in-alerts-mode', 'idle-timeout-in-alerts-mode', 'idle-timeout-0',
        'idle-timeout-above-a-day', 'stream-start-february-30',
        'page-size', 'settle-seconds',
        'settle-seconds-59', 'stall-error-59', 'poll-interval',
        'deadletter-limit', 'deadletter-window', 'entity', 'suppress-noop-not-boolean',
        'emit-pred-id-not-boolean', 'emit-pred-id-empty', 'concerto-compat-not-boolean',
        'verify-not-boolean'])
# pylint: disable-next=too-many-arguments, too-many-positional-arguments
def test_a_startup_refusal_exits_1_before_any_call(run, manager, monkeypatch, caplog, changes,
                                                    environment, refusal):
    for name in environment:
        monkeypatch.delenv(name)
    assert run(changes=changes) == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert message.startswith('refusing to start') and refusal in message
    assert not run.built and not manager.seen


def test_a_schema_that_rejects_a_value_the_converter_can_emit_is_refused(run, manager, tmp_path,
                                                                         caplog):
    schema = tmp_path / 'narrow.schema.json'
    schema.write_text(json.dumps({'properties': {'Category': {'items': {'enum': ['Other']}}}}),
                      encoding='utf-8')
    assert run(changes={'crowdstrike': {'schema': str(schema)}}) == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert message.startswith('refusing to start') and 'rejects' in message
    assert not run.built and not manager.seen


def test_an_invalid_app_id_is_refused_without_showing_it(run, caplog):
    assert run(changes={'crowdstrike': {'mode': 'streams', 'start': None, 'app_id': 'my-app'}}) \
        == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert 'got 6 characters' in message and 'my-app' not in message


def test_a_key_of_the_other_mode_is_refused_without_showing_its_value(run, caplog):
    assert run(changes={'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None,
                                        'filter': "product:'secret'"}}) == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert 'filter: alerts mode keys' in message and 'secret' not in message


def test_an_old_urllib3_is_refused_in_streams_mode(run, caplog, monkeypatch):
    for cls in (connector.urllib3.response.HTTPResponse,
                connector.urllib3.response.BaseHTTPResponse):
        monkeypatch.delattr(cls, 'shutdown', raising=False)
    assert run(changes={'crowdstrike': {'mode': 'streams', 'start': None, 'app_id': 'test1'}}) \
        == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert 'HTTPResponse.shutdown' in message


class StoppingEventStreams(FakeEventStreams):
    '''Raises SIGTERM in its second list_available_streams'''

    def list_available_streams(self, app_id):
        if self.lists == 1:
            signal.raise_signal(signal.SIGTERM)
        return super().list_available_streams(app_id)


@pytest.fixture
def streams(run, feed, monkeypatch):
    '''run in streams mode over the feed, with a StoppingEventStreams built per run'''
    def factory(**options):
        streams.built.append(options)
        return StoppingEventStreams(feed)

    monkeypatch.setattr(connector, 'EventStreams', factory)

    def streams(*options, changes=None):
        # a held connection idles out, as a test's second run needs
        sections = {'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None,
                                    'stream_idle_timeout_seconds': '5'}}
        for section, keys in (changes or {}).items():
            sections.setdefault(section, {}).update(keys)
        return run(*options, changes=sections)

    streams.built, streams.state_dir = [], run.state_dir
    return streams


def stream_threads():
    return [thread.name for thread in threading.enumerate() if thread.name.startswith('stream-')]


def test_streams_mode_delivers_only_epp_events_and_stops_after_the_commit(streams, feed,
                                                                          manager):
    feed.add('0', epp(1), other(2), epp(3), other(4))
    feed.tails['0'] = [('end',)]
    assert streams() == 0
    messages = posted(manager)
    assert len(messages) == 2 and not any(VALIDATOR.errors(message) for message in messages)
    assert [message['ID'] for message in messages] == [
        message_id(epp(n)['event']['CompositeId'], f'0:{n}') for n in (1, 3)]
    with store(streams) as committed:
        assert committed.cursor('stream:0') == '4' and committed.cursor('alerts') is None
    assert not stream_threads() and not streams.built[0].get('debug')
    assert [c[1] for c in feed.connections] == ['0', '5']


def test_streams_mode_resumes_at_the_committed_offset_plus_one(streams, feed, manager):
    feed.add('0', epp(1), epp(2), epp(3))
    feed.tails['0'] = [('end',), ('end',)]
    assert streams() == 0
    assert len(posted(manager)) == 3
    feed.add('0', epp(4), epp(5))
    assert streams() == 0
    assert len(posted(manager)) == 5 and len(streams.built) == 2
    assert [c[1] for c in feed.connections] == ['0', '4', '4', '6']


def test_a_stop_signal_logs_the_silences_of_each_connection_before_the_exit(streams, feed,
                                                                            caplog):
    caplog.set_level(logging.INFO)
    feed.add('0', epp(1))
    feed.tails['0'] = [('end',)]
    assert streams() == 0
    logged = [record.getMessage() for record in caplog.records]
    # generation 2 holds its connection open until SIGTERM
    assert [message.partition(' silences ')[0] for message in logged if ' silences ' in message] \
        == ['stream generation 1: partition 0', 'stream generation 2: partition 0']
    assert logged[-1] == 'stopped by a signal after the last commit'
    assert len(feed.connections) == 2


@pytest.mark.parametrize('value, read_timeout', [(None, 60), ('4200', 4200)],
                         ids=['default', 'set'])
# pylint: disable-next=too-many-arguments, too-many-positional-arguments
def test_stream_idle_timeout_seconds_is_the_read_timeout_of_every_feed_connection(
        streams, feed, manager, monkeypatch, value, read_timeout):
    timeouts, get = [], streamssource.requests.get

    def spy(*args, **kwargs):
        timeouts.append(kwargs['timeout'])
        return get(*args, **kwargs)  # pylint: disable=missing-timeout

    monkeypatch.setattr(streamssource.requests, 'get', spy)
    feed.add('0', epp(1))
    feed.tails['0'] = [('end',)]
    assert streams(changes={'crowdstrike': {'stream_idle_timeout_seconds': value}}) == 0
    assert len(posted(manager)) == 1
    assert len(timeouts) == 2 and set(timeouts) == {(streamssource.CONNECT_TIMEOUT, read_timeout)}


def test_a_run_of_malformed_lines_halts_with_a_keyless_batch(streams, feed, manager, caplog):
    feed.add('0', epp(1), b'x', b'y', b'z')
    threshold = {'crowdstrike': {'deadletter_window': '4', 'deadletter_limit': '3'}}
    assert streams(changes=threshold) == connector.EXIT_HALTED
    assert not stream_threads() and len(manager.seen) == 1
    assert critical(caplog)[-1].startswith('halted with exit code 3')
    assert crowdstrikeconverter.key_ref('') in critical(caplog)[-1]
    with store(streams) as halted:
        assert halted.halted()['batch'] == {'first': [epp(1)['event']['CompositeId'], '0:1'],
                                            'last': ['', keyless(1, b'z')]}
    assert streams() == connector.EXIT_HALTED


def test_a_refused_listing_exits_4_with_one_critical_line_and_no_thread(streams, feed, manager,
                                                                         monkeypatch, caplog):
    def refusing(**options):  # pylint: disable=unused-argument
        client = StoppingEventStreams(feed)
        client.failures['list_available_streams'] = [403]
        return client

    monkeypatch.setattr(connector, 'EventStreams', refusing)
    assert streams() == connector.EXIT_FORBIDDEN
    assert critical(caplog) == [
        'stopping with exit code 4: list_available_streams answered 403: failed for '
        'appId=<app_id> at https://<host>/; the API client needs the scope Event streams: READ']
    assert not stream_threads() and not feed.connections and not manager.seen
    assert 'appId=test1' not in caplog.text


def test_a_refused_feed_exits_4_and_the_next_start_runs(streams, feed, manager, caplog):
    feed.add('0', epp(1))
    feed.tails['0'] = [('end',)]
    feed.statuses['0'] = [403]
    assert streams() == connector.EXIT_FORBIDDEN
    assert critical(caplog) == [
        'stopping with exit code 4: partition 0: the feed answered 403, unverified: no source '
        'says what a feed 403 means; the API client needs the scope Event streams: READ']
    assert not stream_threads() and not manager.seen
    with store(streams) as stored:
        assert stored.halted() is None and stored.cursor('stream:0') is None
    assert streams() == 0
    assert len(posted(manager)) == 1


def test_an_alerts_state_directory_is_refused_in_streams_mode(run, streams, caplog):
    assert run() == 0
    assert streams() == connector.EXIT_REFUSED
    [message] = critical(caplog)
    assert 'belongs to' in message and not streams.built


def test_the_sample_configuration_passes_every_startup_check(run, tmp_path, caplog):
    sample = configparser.ConfigParser()
    sample.read(Path(connector.__file__).with_name('crowdstrike-idmefv2.sample.conf'))
    sections = {name: dict(sample[name]) for name in sample.sections()}
    sections['idmefv2'].update(url='https://manager.localhost/', cert=PKI / 'client.pem',
                               key=PKI / 'client.key', ca=PKI / 'ca.pem')
    sections['crowdstrike']['state_dir'] = tmp_path / 'state'
    assert connector.main(['-c', write_conf(tmp_path / 'sample.conf', sections),
                           '--clear-halt']) == 0
    assert not critical(caplog) and run.built == []

def test_a_missing_configuration_file_is_refused(tmp_path, caplog):
    assert connector.main(['-c', str(tmp_path / 'missing.conf')]) == connector.EXIT_REFUSED
    assert 'missing.conf' in critical(caplog)[0]


@contextlib.contextmanager
def bare_root():
    '''The root logger without the handlers of pytest, so that logging.basicConfig configures it'''
    saved, level = logging.root.handlers[:], logging.root.level
    logging.root.handlers.clear()
    try:
        yield
    finally:
        for handler in logging.root.handlers:
            handler.close()
        logging.root.handlers[:] = saved
        logging.root.setLevel(level)


@pytest.mark.parametrize('log_format, first', [
    (None, r'CRITICAL:crowdstrike-connector:refusing to start: '),
    ('%%(levelname)s:%%(relativeCreated)d:%%(name)s:%%(message)s',
     r'CRITICAL:\d+:crowdstrike-connector:refusing to start: '),
], ids=['default', 'relative-time'])
def test_the_logging_format_key_sets_the_format_of_a_log_line(tmp_path, log_format, first):
    log = tmp_path / 'connector.log'
    conf = write_conf(tmp_path / 'connector.conf', {'logging': {'file': log, 'format': log_format}})
    with bare_root():
        assert connector.main(['-c', conf]) == connector.EXIT_REFUSED
    assert re.match(first, log.read_text(encoding='utf-8'))


def test_a_logging_format_field_that_no_record_has_is_refused(tmp_path, capsys):
    log = tmp_path / 'connector.log'
    conf = write_conf(tmp_path / 'connector.conf', {'logging': {
        'file': log, 'format': '%%(levelname)s:%%(no_such_field)s'}})
    with bare_root():
        assert connector.main(['-c', conf]) == connector.EXIT_REFUSED
    assert 'refusing to start: ' in capsys.readouterr().err and not log.exists()


@pytest.mark.parametrize('text, refusal', [
    ('client_secret = CANARY-1\n[idmefv2]\nurl = x\n', 'MissingSectionHeaderError on line 1'),
    ('[idmefv2]\nurl = x\npassword CANARY-1\nb = 1\nCANARY-2\n', 'ParsingError on line 3, 5'),
], ids=['before-any-section', 'no-delimiter'])
# pylint: disable-next=too-many-arguments, too-many-positional-arguments
def test_a_malformed_configuration_is_refused_without_quoting_its_lines(tmp_path, caplog, capsys,
                                                                         text, refusal):
    conf = tmp_path / 'connector.conf'
    conf.write_text(text, encoding='utf-8')
    assert connector.main(['-c', str(conf)]) == connector.EXIT_REFUSED
    assert critical(caplog) == [f'refusing to start: {conf}, {refusal}']
    assert 'CANARY' not in caplog.text + capsys.readouterr().err


def test_a_percent_in_a_value_is_refused_without_quoting_the_value(run, caplog):
    assert run(changes={'idmefv2': {'url': 'https://user:p%40ss@manager.example.test/'}}) \
        == connector.EXIT_REFUSED
    assert '[idmefv2] url' in critical(caplog)[0] and '40ss' not in caplog.text


def test_a_stored_cursor_that_is_not_rfc3339_is_refused_at_startup(run, caplog):
    assert run() == 0
    with store(run) as state:
        state.commit({'alerts': '2026-11-04T09:55:00.001+00:00'}, {})
    assert run() == connector.EXIT_REFUSED
    assert critical(caplog) == [f'refusing to start: {run.state_dir} holds an alerts cursor that '
                                'is not an RFC 3339 UTC timestamp with a Z suffix; store the '
                                'value the stall ERROR line names']


def test_a_second_instance_is_refused(run, caplog):
    assert run() == 0
    with store(run):
        assert run() == connector.EXIT_REFUSED
    assert 'another connector instance' in critical(caplog)[0]


def test_the_state_of_another_tenant_is_refused_without_naming_either(run, monkeypatch, caplog):
    assert run() == 0
    monkeypatch.setenv('FALCON_BASE_URL', 'https://api.other.example.test')
    assert run() == connector.EXIT_REFUSED
    assert 'belongs to' in critical(caplog)[0]
    assert 'api.example.test' not in caplog.text and 'api.other' not in caplog.text


@pytest.fixture(params=['alerts', 'streams'])
def token_answer(request, run, feed, manager, monkeypatch):
    '''
    main in the mode of the parameter, with FALCON_BASE_URL at CANARY_HOST and a FalconPy client
    whose first token request answers status with reason; returns the exit code and the count
    of API calls, feed connections and POSTs made after it
    '''
    monkeypatch.setenv('FALCON_BASE_URL', f'https://{CANARY_HOST}')
    streams = StoppingEventStreams(feed)
    monkeypatch.setattr(connector, 'EventStreams', lambda **options: streams)
    client = streams if request.param == 'streams' else run.alerts

    def start(status: int, reason: str) -> tuple[int, int]:
        client.token_status, client.token_fail_reason = status, reason
        code = run(changes={'crowdstrike': {'mode': 'streams', 'app_id': 'test1', 'start': None}}
                   if request.param == 'streams' else None)
        return code, len(run.alerts.calls) + streams.lists + len(feed.connections) \
            + len(manager.seen)
    return start


@pytest.mark.parametrize('status', [401, 403])
def test_a_token_refused_with_401_or_403_exits_4_with_one_critical_line_and_no_call(
        token_answer, caplog, status):
    reason = f'access denied at https://{CANARY_HOST}/oauth2/token'
    assert token_answer(status, reason) == (connector.EXIT_FORBIDDEN, 0)
    assert critical(caplog) == [f'stopping with exit code 4: the CrowdStrike token request '
                                f'answered {status}: access denied at https://<host>/oauth2/token']
    assert 'canary' not in caplog.text.lower()
    assert not [value for value in ENVIRONMENT.values() if value in caplog.text]


@pytest.mark.parametrize('status, reason', [
    (429, 'API rate limit exceeded'), (500, 'Internal Server Error'),
    # what FalconPy 1.6.6 records when the token request cannot resolve the host
    (500, CONNECTION_ERRORS[0])], ids=['429', '500', 'resolution'])
def test_a_token_request_that_fails_otherwise_exits_1_with_the_reason_and_without_the_host(
        token_answer, caplog, status, reason):
    assert token_answer(status, reason) == (connector.EXIT_REFUSED, 0)
    assert critical(caplog) == [f'refusing to start: the CrowdStrike token request answered '
                                f"{status}: {reason.replace(CANARY_HOST, '<host>')}"]
    assert 'canary' not in caplog.text.lower()


def test_a_refused_call_exits_4_with_one_critical_line_and_the_next_start_runs(run, manager,
                                                                                waits, caplog):
    run.alerts.failures['query_alerts_v2'] = [403]
    assert run() == connector.EXIT_FORBIDDEN
    assert critical(caplog) == ['stopping with exit code 4: query_alerts_v2 answered 403: failed; '
                                'the API client needs the scope Alerts: READ']
    assert waits == [] and not manager.seen
    assert not [value for value in ENVIRONMENT.values() if value in caplog.text]
    with store(run) as stored:
        assert stored.halted() is None
    assert run() == 0
    assert sorted(message['AltNames'][0] for message in posted(manager)) == EPP


def test_concerto_compat_logs_one_warning(run, caplog):
    assert run() == 0
    assert [record.levelno for record in caplog.records
            if 'https-transport-07' in record.getMessage()] == [logging.WARNING]


@pytest.mark.parametrize('changes, warned', [
    ({}, True), ({'crowdstrike': {'emit_pred_id': 'true'}}, True),
    ({'crowdstrike': {'emit_pred_id': 'false'}}, False),
    ({'idmefv2': TLS_KEYS}, False), ({'idmefv2': {**TLS_KEYS, 'concerto_compat': 'false'}}, False),
], ids=['default', 'true', 'emit-pred-id-false', 'no-concerto-compat', 'concerto-compat-false'])
def test_emit_pred_id_with_concerto_compat_logs_one_warning_naming_the_readme_section(
        run, caplog, changes, warned):
    run('--clear-halt', changes=changes)
    assert [record.getMessage() for record in caplog.records
            if record.levelno == logging.WARNING and 'PredID' in record.getMessage()] == \
        ['[crowdstrike] emit_pred_id is true with [idmefv2] concerto_compat: for each PredID, '
         'Concerto at a865c37 marks Obsolete every stored alert that shares a hyphen-separated '
         'group of its ID with the PredID, not only the predecessor; see the section Concerto of '
         'the connector README (README.md#concerto)'] * warned


def test_the_dead_letter_threshold_halts_until_cleared_and_its_letters_replay(run, manager,
                                                                               monkeypatch,
                                                                               caplog):
    def broken(self, src):
        raise ValueError('the source format changed')

    threshold = {'crowdstrike': {'deadletter_window': '2', 'deadletter_limit': '2'}}
    with monkeypatch.context() as patch:
        patch.setattr(crowdstrikeconverter.CrowdStrikeConverter, 'convert', broken)
        assert run(changes=threshold) == connector.EXIT_HALTED
    assert not manager.seen
    assert critical(caplog)[-1].startswith('halted with exit code 3')
    first, *_, last = sorted(FIXTURES.values(), key=lambda alert: alert['updated_timestamp'])
    with store(run) as halted:
        halt = halted.halted()
    assert (halt['batch'], halt['counters']) == (
        {'first': [first['composite_id'], first['updated_timestamp']],
         'last': [last['composite_id'], last['updated_timestamp']]},
        {'dead_letters': 2, 'window': 2, 'limit': 2})
    built = len(run.built)
    for options in [(), ('--replay-dead-letters',)]:
        assert run(*options) == connector.EXIT_HALTED
        assert len(run.built) == built and critical(caplog)[-1].startswith('halted since')
    assert not manager.seen
    assert run('--clear-halt') == 0
    assert 'cleared at' in caplog.text and f'uid {os.getuid()}' in caplog.text
    # the letters are the epp alert and the fcs alert before the threshold tripped
    assert run('--replay-dead-letters') == 0
    assert [message['AltNames'][0] for message in posted(manager)] == [first['composite_id']]
    assert run() == 0
    assert sorted(message['AltNames'][0] for message in posted(manager)) == EPP


@pytest.fixture
def every_site(run, manager, monkeypatch, caplog) -> list[logging.LogRecord]:
    '''The records, at DEBUG, of runs through every log site that names an alert: deferred,
    dead-lettered, declined, suppressed, replay, invalid severity and halt. caplog keeps the
    records of a fixture apart from the test's, so the tests read this list.'''
    caplog.set_level(logging.DEBUG)
    basic = {**FIXTURES['alert-epp-basic.json'], 'severity': 'high'}
    run.alerts.entities[basic['composite_id']] = basic
    manager.replies = [(400, {}), (503, {})]
    assert run() == 0
    assert run() == 0
    for revision in ('2026-11-04T09:00:00Z', '2026-11-04T09:01:00Z'):
        run.alerts.entities[basic['composite_id']] = {**basic, 'updated_timestamp': revision}
        assert run() == 0
    assert run('--replay-dead-letters') == 0

    def broken(self, src):
        raise ValueError('the source format changed')
    monkeypatch.setattr(crowdstrikeconverter.CrowdStrikeConverter, 'convert', broken)
    run.alerts.entities = {key: {**entity, 'updated_timestamp': '2026-11-04T09:30:00Z'}
                           for key, entity in run.alerts.entities.items()}
    assert run(changes={'crowdstrike': {'deadletter_window': '2', 'deadletter_limit': '2'}}) \
        == connector.EXIT_HALTED
    shown = [record.getMessage() for record in caplog.records if record.levelno >= logging.INFO]
    sites = ('deferred', 'dead-lettered', 'declines', 'suppressed', 'dropped', 'severity',
             'halted with')
    assert all(any(site in line for line in shown) for site in sites), shown
    return list(caplog.records)


KEYS = [alert['composite_id'] for alert in FIXTURES.values()]
REF = re.compile(r'key ([0-9a-f]{16})')
MAPPING = re.compile(r'^key ([0-9a-f]{16}) is (.+)$')


def test_no_line_at_info_or_above_holds_a_key(every_site):
    shown = [record.getMessage() for record in every_site if record.levelno >= logging.INFO]
    assert not [line for line in shown if any(key in line for key in KEYS)]
    refs = {ref for line in shown for ref in REF.findall(line)}
    assert refs
    assert refs <= {m[1] for record in every_site
                    if (m := MAPPING.match(record.getMessage())) and m[2] in KEYS}


def test_the_debug_line_mapping_a_reference_comes_before_the_line_holding_it(every_site):
    first = {m[1]: n for n, record in reversed(list(enumerate(every_site)))
             if (m := MAPPING.match(record.getMessage())) and m[2] in KEYS}
    holding = [(n, ref) for n, record in enumerate(every_site)
               if record.levelno >= logging.INFO for ref in REF.findall(record.getMessage())]
    assert holding and all(first[ref] < n for n, ref in holding)


def test_old_revisions_are_evicted_except_those_of_keys_with_dead_letters(run, monkeypatch):
    assert run('--clear-halt') == 0
    with store(run) as prefilled, monkeypatch.context() as patch:
        patch.setattr(state, 'time', SimpleNamespace(time=lambda: 0))
        prefilled.commit({}, {'lettered': Revision('r', None), 'old': Revision('r', 'r')})
    DeadLetterLog(run.state_dir / 'deadletter.jsonl').append(DeadLetter(
        time='1970-01-01T00:00:00Z', reason='rejected', detail='400 Bad Request: ',
        key='lettered', revision='r', scope='alerts', position='r', message=None, raw={}))
    assert run() == 0
    with store(run) as evicted:
        assert set(evicted.revisions(['lettered', 'old'])) == {'lettered'}



def test_an_evicted_cursor_alert_is_sent_again_with_the_same_id_and_body(run, manager):
    assert run() == 0
    first = {message['ID']: message for message in posted(manager)}
    with store(run) as evicted:
        evicted.evict(-1)
    assert run() == 0
    again = posted(manager)[len(first):]
    assert again
    assert [first.get(message['ID']) for message in again] == again

CANARIES = {'FALCON_CLIENT_ID': 'CANARYID7f3a9c', 'FALCON_CLIENT_SECRET': 'CANARYSECRETb81e44'}
CANARY_TOKEN = 'CANARYTOKENd09c12'


class _FalconAPI(http.server.BaseHTTPRequestHandler):
    '''The token, query and entities routes for one alert; the entities route sends SIGTERM'''
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # pylint: disable=invalid-name
        self.server.authorizations.append(self.headers.get('Authorization'))
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        if self.path.startswith('/oauth2/token'):
            self._send(201, {'access_token': CANARY_TOKEN, 'expires_in': 1799,
                             'token_type': 'bearer'})
        else:
            os.kill(os.getpid(), signal.SIGTERM)
            self._send(200, {'meta': {}, 'resources': [self.server.alert], 'errors': []})

    def do_GET(self):  # pylint: disable=invalid-name
        self.server.authorizations.append(self.headers.get('Authorization'))
        self._send(200, {'meta': {}, 'resources': [self.server.alert['composite_id']],
                         'errors': []})

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass


CANARY_SESSION = 'CANARYSESSION5a7e01'


class _FalconStreamsAPI(http.server.BaseHTTPRequestHandler):
    '''The token and list_available_streams routes; the second list sends SIGTERM'''
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # pylint: disable=invalid-name
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        self._send(201, {'access_token': CANARY_TOKEN, 'expires_in': 1799,
                         'token_type': 'bearer'})

    def do_GET(self):  # pylint: disable=invalid-name
        self.server.authorizations.append(self.headers.get('Authorization'))
        if len(self.server.authorizations) == 2:
            os.kill(os.getpid(), signal.SIGTERM)
        self._send(200, {'meta': {}, 'errors': [], 'resources': [{
            'dataFeedURL': f'{self.server.feed.url("0")}?appId=test1',
            'sessionToken': {'token': CANARY_SESSION, 'expiration': '2026-11-04T10:30:00Z'},
            'refreshActiveSessionInterval': 1800,
            'refreshActiveSessionURL': 'https://api.example.test/sensors/entities/'
                                       'datafeed-actions/v1/0?appId=test1&action_name='
                                       'refresh_active_stream_session'}]})

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass


def test_the_real_falconpy_event_streams_logs_no_token_at_debug(tmp_path, manager, feed,
                                                                 monkeypatch, caplog):
    api = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _FalconStreamsAPI)
    api.authorizations, api.feed = [], feed
    threading.Thread(target=api.serve_forever, daemon=True).start()
    environment = {**CANARIES, 'FALCON_BASE_URL': f'http://127.0.0.1:{api.server_port}'}
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    caplog.set_level(logging.DEBUG)
    feed.add('0', epp(1))
    feed.tails['0'] = [('end',)]
    conf = write_conf(tmp_path / 'connector.conf', {
        'logging': {'level': 'DEBUG'},
        'idmefv2': {'url': f'http://127.0.0.1:{manager.server_port}/', 'concerto_compat': 'true'},
        'crowdstrike': {'state_dir': tmp_path / 'state', 'mode': 'streams', 'app_id': 'test1',
                        'stream_start': '2026-10-01T00:00:00Z'}})
    try:
        assert connector.main(['-c', conf]) == 0
    finally:
        api.shutdown()
        api.server_close()
    assert len(manager.seen) == 1 and f'Bearer {CANARY_TOKEN}' in api.authorizations
    assert [c[2] for c in feed.connections[:1]] == [f'Token {CANARY_SESSION}']
    assert any(record.levelno == logging.DEBUG for record in caplog.records)
    for canary in (*CANARIES.values(), CANARY_TOKEN, CANARY_SESSION):
        assert canary not in caplog.text


def test_the_real_falconpy_client_logs_no_credential_or_token_at_debug(tmp_path, manager,
                                                                         monkeypatch, caplog):
    api = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _FalconAPI)
    api.authorizations = []
    api.alert = {**FIXTURES['alert-epp-basic.json'],
                 'updated_timestamp': rfc3339(int(time.time() - 3600) * 10**9)}
    threading.Thread(target=api.serve_forever, daemon=True).start()
    environment = {**CANARIES, 'FALCON_BASE_URL': f'http://127.0.0.1:{api.server_port}'}
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    caplog.set_level(logging.DEBUG)
    conf = write_conf(tmp_path / 'connector.conf', {
        'logging': {'level': 'DEBUG'},
        'idmefv2': {'url': f'http://127.0.0.1:{manager.server_port}/', 'concerto_compat': 'true'},
        'crowdstrike': {'state_dir': tmp_path / 'state',
                        'start': rfc3339(int(time.time() - 86400) * 10**9)}})
    try:
        assert connector.main(['-c', conf]) == 0
    finally:
        api.shutdown()
        api.server_close()
    assert len(manager.seen) == 1 and f'Bearer {CANARY_TOKEN}' in api.authorizations
    assert any(record.levelno == logging.DEBUG for record in caplog.records)
    for canary in (*CANARIES.values(), CANARY_TOKEN):
        assert canary not in caplog.text


class _UnauthorizedFalconAPI(_FalconAPI):
    '''A new token per token request, and 401 to every query'''
    def do_POST(self):  # pylint: disable=invalid-name
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.tokens += 1
        self._send(201, {'access_token': f'{CANARY_TOKEN}{self.server.tokens}',
                         'expires_in': 1799, 'token_type': 'bearer'})

    def do_GET(self):  # pylint: disable=invalid-name
        self.server.authorizations.append(self.headers.get('Authorization'))
        self._send(401, {'meta': {}, 'resources': [], 'errors': [
            {'code': 401, 'message': 'access denied, invalid bearer token'}]})


def test_the_real_falconpy_sends_a_new_token_after_a_401_then_exits_4(tmp_path, manager,
                                                                      monkeypatch, caplog):
    api = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _UnauthorizedFalconAPI)
    api.authorizations, api.tokens = [], 0
    threading.Thread(target=api.serve_forever, daemon=True).start()
    environment = {**CANARIES, 'FALCON_BASE_URL': f'http://127.0.0.1:{api.server_port}'}
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    caplog.set_level(logging.DEBUG)
    conf = write_conf(tmp_path / 'connector.conf', {
        'logging': {'level': 'DEBUG'},
        'idmefv2': {'url': f'http://127.0.0.1:{manager.server_port}/', 'concerto_compat': 'true'},
        'crowdstrike': {'state_dir': tmp_path / 'state', 'start': '2026-10-01T00:00:00Z'}})
    try:
        assert connector.main(['-c', conf]) == connector.EXIT_FORBIDDEN
    finally:
        api.shutdown()
        api.server_close()
    # the Date probe with the token of the start, the window query with the one requested after
    assert api.authorizations == [f'Bearer {CANARY_TOKEN}1', f'Bearer {CANARY_TOKEN}2']
    assert critical(caplog) == [
        'stopping with exit code 4: query_alerts_v2 answered 401 twice in a row, with a new token '
        'requested in between (the token request answered 201): access denied, invalid bearer '
        'token; the API client needs the scope Alerts: READ']
    assert not manager.seen
    for canary in (*CANARIES.values(), CANARY_TOKEN):
        assert canary not in caplog.text
