'''
At-least-once delivery of source records to the IDMEFv2 Manager

Each revision of a detection is converted, validated and POSTed once, unless its content equals
the content of the revision the Manager holds. Its outcome says whether a cursor may pass it:
Delivered, DeadLettered and Skipped are terminal, Deferred is not.
'''
import collections
import dataclasses
import datetime
import logging
from typing import Callable, ClassVar
from configparser import ConfigParser
import requests
from ..connector import _idmefv2_client
from ..idmefv2client import IDMEFv2Client
from .crowdstrikeconverter import (CrowdStrikeConverter, content_fingerprint, key_ref, message_id,
                                   shown)
from .schema import Validator
from .state import DeadLetter, DeadLetterLog, Revision, StateStore

_logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class SourceRecord:
    '''
    One revision of one detection, as a source selected it:
        - key, revision: the detection and its revision, which name the message (message_id)
        - raw: the source entity, None when the source selected it but could not fetch it
        - scope: the cursor the record belongs to, "alerts" or "stream:<partition>"
        - position: what that cursor stores once this record is terminal
    '''
    key: str
    revision: str
    raw: dict | None
    scope: str
    position: str


DELIVERED = 'delivered'
DEAD_LETTERED = 'dead_lettered'
DEFERRED = 'deferred'
SEEN = 'seen'
DECLINED = 'declined'
SUPPRESSED_NOOP = 'suppressed_noop'
COUNTED = frozenset({DELIVERED, DEAD_LETTERED, DECLINED, SUPPRESSED_NOOP})
SUPERSEDED = 'superseded'
MALFORMED = 'malformed'  # a source line that names no detection: a keyless record


@dataclasses.dataclass(frozen=True)
class Delivered:
    '''The Manager acknowledged the message with a 2xx'''
    message_id: str
    kind: ClassVar[str] = DELIVERED


@dataclasses.dataclass(frozen=True)
class DeadLettered:
    '''The Manager will not accept the record as is; it is in the dead-letter log'''
    reason: str
    detail: str | list[str]
    kind: ClassVar[str] = DEAD_LETTERED


@dataclasses.dataclass(frozen=True)
class Skipped:
    '''
    Nothing to send: SEEN, DECLINED, or SUPPRESSED_NOOP when the content is that of the
    delivered revision
    '''
    kind: str


@dataclasses.dataclass(frozen=True)
class Deferred:
    '''Not delivered, to try again in a later run; no cursor may pass it'''
    detail: str
    kind: ClassVar[str] = DEFERRED


Outcome = Delivered | DeadLettered | Skipped | Deferred


def counted(outcomes) -> collections.Counter:
    '''The counts a commit adds to the counters: the outcomes whose kind is in COUNTED'''
    return collections.Counter(outcome.kind for outcome in outcomes if outcome.kind in COUNTED)


class TooManyDeadLetters(Exception):
    '''
    The dead-letter threshold tripped, as when the source format changes. No record of the
    current batch is committed and the process must exit with an error.

    Attributes:
        counters (dict): dead_letters, among the last window outcomes, and the limit
    '''
    def __init__(self, reason: str, counters: dict):
        super().__init__(reason)
        self.counters = counters


# 408 Request Timeout and 429 Too Many Requests may succeed later, unlike the other 4xx
_RETRYABLE_4XX = frozenset({408, 429})


def manager_client(cfg: ConfigParser) -> IDMEFv2Client:
    '''
    The Manager client of the [idmefv2] section, with mutual TLS unless concerto_compat is true.
    concerto_compat allows plain http or one-way TLS, for a Concerto without TLS, and logs one
    WARNING because that does not conform to transport-07 4.5.1 and 4.5.3.

    Raises:
        ValueError: cert or ca is missing without concerto_compat, or a key is invalid
    '''
    if cfg.getboolean('idmefv2', 'concerto_compat', fallback=False):
        _logger.warning('[idmefv2] concerto_compat is true: the connection to the Manager does not '
                        'conform to draft-lehmann-idmefv2-https-transport-07 4.5.1 (TLS 1.3 only) '
                        'and 4.5.3 (mutual authentication)')
    elif not all(cfg.get('idmefv2', key, fallback=None) for key in ('cert', 'ca')):
        raise ValueError('[idmefv2] needs cert and ca for mutual TLS (transport-07 4.5.3), '
                         'unless concerto_compat is true')
    return _idmefv2_client(cfg)


def _deferred(record: SourceRecord, detail: str) -> Deferred:
    _logger.error('key %s revision %s deferred: %s', key_ref(record.key), shown(record.revision),
                  detail)
    return Deferred(detail)


def _classify(record: SourceRecord, response: requests.Response) -> Outcome:
    status = response.status_code
    if 200 <= status < 300:
        return Delivered(message_id(record.key, record.revision))
    if 400 <= status < 500 and status not in _RETRYABLE_4XX:
        # transport-07 4.3: the error goes to the administrator, and the body says why
        return DeadLettered('rejected', f'{status} {response.reason}: {response.text[:500]}')
    # 408, 429 and 5xx after the client's retries, or a 1xx or 3xx, which acknowledges nothing
    return _deferred(record, f'HTTP {status}')


def _loggable(outcome: DeadLettered) -> str:
    '''The detail of a dead letter without the field values, which may be personal data'''
    if outcome.reason == 'schema_invalid':
        paths = [error.split(': ', 1)[0] for error in outcome.detail]
        return f'{len(paths)} errors at {", ".join(paths)}'
    if outcome.reason == MALFORMED:
        return outcome.detail
    # the status of "<status> <reason>: <body>", the type of "<exception type>: <text>"
    return outcome.detail.split(' ', 1)[0].rstrip(':')


def _letter(record: SourceRecord, outcome: DeadLettered, message: dict | None) -> DeadLetter:
    now = datetime.datetime.now(datetime.timezone.utc)
    return DeadLetter(time=now.strftime('%Y-%m-%dT%H:%M:%SZ'), reason=outcome.reason,
                      detail=outcome.detail, key=record.key, revision=record.revision,
                      scope=record.scope, position=record.position, message=message,
                      raw=record.raw)


class Forwarder:  # pylint: disable=too-many-instance-attributes
    '''
    Sends source records through an IDMEFv2Client and keeps the checkpoint in a StateStore

    Attributes:
        declined (Counter): the number of records the converter declined, per scope
    '''
    # pylint: disable-next=too-many-arguments
    def __init__(self, converter: CrowdStrikeConverter, validator: Validator,
                 client: IDMEFv2Client, state: StateStore, dead_letters: DeadLetterLog, *,
                 sign: Callable[[dict], dict] | None = None, deadletter_window: int = 50,
                 deadletter_limit: int = 25, suppress_noop: bool = True,
                 emit_pred_id: bool = True):
        '''
        Args:
            client (IDMEFv2Client): the Manager, with the RetryPolicy of the connector
            sign (Callable): message -> message, called before the validation (JWS, not done)
            deadletter_window, deadletter_limit (int): process() raises TooManyDeadLetters when
                the last deadletter_window Delivered or DeadLettered outcomes hold
                deadletter_limit dead letters or more
            suppress_noop (bool): send nothing for a revision whose content fingerprint equals
                the one of the key's delivered revision; the fingerprint is stored either way
            emit_pred_id (bool): name the key's delivered revision in PredID; the delivered
                revision is stored either way

        Raises:
            ValueError: deadletter_limit is not from 1 to deadletter_window
        '''
        if not 1 <= deadletter_limit <= deadletter_window:
            raise ValueError(f'deadletter_limit {deadletter_limit} must be from 1 to '
                             f'deadletter_window {deadletter_window}')
        self._converter = converter
        self._validator = validator
        self._client = client
        self._state = state
        self._dead_letters = dead_letters
        self._sign = sign
        self.declined = collections.Counter()
        self._dead_or_delivered = collections.deque(maxlen=deadletter_window)
        self._deadletter_limit = deadletter_limit
        self._suppress_noop = suppress_noop
        self._emit_pred_id = emit_pred_id

    def process(self, batch: list[SourceRecord]) -> list[Outcome]:
        '''
        Delivers records in order up to the first Deferred, then commits in one transaction:
        seen, and delivered for a Delivered, for every terminal record, for each scope the
        position of its last terminal record, and the count of each COUNTED kind. A record
        already seen is not sent again.

        Returns:
            list[Outcome]: the outcome of each record up to the first Deferred, included

        Raises:
            TooManyDeadLetters: the dead-letter threshold tripped; nothing was committed
        '''
        known = self._state.revisions({record.key for record in batch})
        outcomes, cursors, changed = [], {}, {}
        for record in batch:
            before = known.get(record.key, Revision())
            outcome, revision = self._deliver(record, before, self._dead_letters.append)
            outcomes.append(outcome)
            if isinstance(outcome, Deferred):
                break
            self._count(outcome)
            if revision != before:
                known[record.key] = changed[record.key] = revision
            # every record before the first Deferred is terminal
            cursors[record.scope] = record.position
        self._state.commit(cursors, changed, counted(outcomes))
        return outcomes

    def replay_dead_letters(self) -> collections.Counter:
        '''
        Sends each dead letter again, once per key and revision, in log order, under the state
        lock. A letter is superseded and dropped when the state committed before the replay has
        delivered its revision, or holds another seen revision: a later one, or an earlier one
        when the letter's batch was never committed. Each other letter goes through the
        transition of process(), with the key's committed Revision minus seen, so its outcome
        sets the seen and delivered revisions the next letter of its key sees and its content is
        compared with the delivered fingerprint. A Delivered letter, one the converter now
        declines, or one whose content the Manager holds is dropped; a letter dead-lettered
        again is kept and not counted again. The first Deferred stops the replay and keeps its
        letter and every later one. The state is committed with the counts, then the log is
        rewritten atomically.

        Returns:
            Counter: the number of letters per result, SUPERSEDED or an outcome kind
        '''
        letters = list({(letter.key, letter.revision): letter
                        for letter in self._dead_letters.read()}.values())
        committed = self._state.revisions({letter.key for letter in letters})
        known, changed, kept, outcomes = dict(committed), {}, [], []
        counts = collections.Counter()
        for n, letter in enumerate(letters):
            row = committed.get(letter.key)
            if row and (row.seen != letter.revision or row.delivered == letter.revision):
                _logger.info('dead letter key %s revision %s superseded or not committed, the key '
                             'is at revision %s, dropped', key_ref(letter.key),
                             shown(letter.revision), shown(row.seen))
                counts[SUPERSEDED] += 1
                continue
            record = SourceRecord(letter.key, letter.revision, letter.raw, letter.scope,
                                  letter.position)
            # seen may be the letter's own revision, which _deliver would skip
            base = known.get(letter.key, Revision())._replace(seen=None)
            outcome, revision = self._deliver(record, base, kept.append)
            outcomes.append(outcome)
            counts[outcome.kind] += 1
            if isinstance(outcome, Deferred):
                kept.extend(letters[n:])
                break
            if outcome.kind == SUPPRESSED_NOOP:
                _logger.info('dead letter key %s revision %s dropped, its content is that of the '
                             'delivered revision %s', key_ref(letter.key),
                             shown(letter.revision), shown(base.delivered))
            elif isinstance(outcome, Skipped):
                _logger.warning('dead letter key %s revision %s dropped, the converter now '
                                'declines it', key_ref(letter.key), shown(letter.revision))
            elif isinstance(outcome, DeadLettered):
                _logger.warning('dead letter key %s revision %s kept', key_ref(letter.key),
                                shown(letter.revision))
            # every keyed letter changes seen; a keyless one stays in the log without a row
            if revision != base:
                known[letter.key] = changed[letter.key] = revision
        self._state.commit({}, changed, counted(outcome for outcome in outcomes
                                                if not isinstance(outcome, DeadLettered)))
        self._dead_letters.rewrite(kept)
        return counts

    def _count(self, outcome: Outcome):
        if not isinstance(outcome, (Delivered, DeadLettered)):
            return
        self._dead_or_delivered.append(isinstance(outcome, DeadLettered))
        dead = sum(self._dead_or_delivered)
        if dead >= self._deadletter_limit:
            reason = (f'{dead} dead letters among the last {len(self._dead_or_delivered)} '
                      f'delivered or dead-lettered records (limit {self._deadletter_limit}), the '
                      'source format may have changed; no record of this batch is committed, so '
                      'a restart sends its delivered records again')
            _logger.critical(reason)
            raise TooManyDeadLetters(reason, {'dead_letters': dead,
                                              'window': len(self._dead_or_delivered),
                                              'limit': self._deadletter_limit})

    def _deliver(self, record: SourceRecord, known: Revision,
                 keep: Callable[[DeadLetter], None]) -> tuple[Outcome, Revision]:
        '''
        Delivers a record whose key is at known, keep storing its dead letter. The only
        transition of a key, for process() and the replay:
            - Delivered: Revision(revision, revision, fingerprint, DELIVERED)
            - DeadLettered, Skipped(DECLINED), Skipped(SUPPRESSED_NOOP): known with seen and
              outcome replaced, so delivered and its fingerprint stay
            - Skipped(SEEN), Deferred: known
        A record without key is dead-lettered as evidence (MALFORMED), never converted or sent,
        and leaves known as it is, so no revisions row has an empty key.

        Returns:
            tuple[Outcome, Revision]: the outcome and the key's Revision after it
        '''
        # first, since an unfetched record's revision may equal the seen one ('' for both)
        if record.raw is None:
            return _deferred(record, 'not fetched'), known
        if record.revision == known.seen:
            return Skipped(SEEN), known
        outcome, message, fingerprint = (DeadLettered(MALFORMED, 'no detection key'), None, None) \
            if not record.key else self._send(record, known)
        if isinstance(outcome, DeadLettered):
            # whatever stops the letter, a full disk or a value JSON cannot encode, the cursor
            # must not pass the record
            try:
                keep(_letter(record, outcome, message))
            except Exception as e:  # pylint: disable=broad-exception-caught
                return _deferred(record, f'dead letter not written ({type(e).__name__})'), known
            _logger.error('key %s revision %s dead-lettered, %s: %s', key_ref(record.key),
                          shown(record.revision), outcome.reason, _loggable(outcome))
        if isinstance(outcome, Deferred) or not record.key:
            return outcome, known
        if isinstance(outcome, Delivered):
            return outcome, Revision(record.revision, record.revision, fingerprint, outcome.kind)
        return outcome, known._replace(seen=record.revision, outcome=outcome.kind)

    # pylint: disable-next=too-many-return-statements
    def _send(self, record: SourceRecord,
              known: Revision) -> tuple[Outcome, dict | None, str | None]:
        '''
        Converts and fingerprints, sets PredID if emit_pred_id is on, signs, validates, then
        POSTs unless the fingerprint is known.fingerprint and suppress_noop is on. Returns the
        outcome, the message and the content fingerprint.
        '''
        try:
            converted, message = self._converter.convert(
                {'key': record.key, 'revision': record.revision, 'raw': record.raw})
            fingerprint = content_fingerprint(message) if converted else None
        # a field of an unexpected type must not stop the connector; replay sends it later
        except Exception as e:  # pylint: disable=broad-exception-caught
            return DeadLettered('conversion_error', f'{type(e).__name__}: {e}'), None, None
        if not converted:
            self.declined[record.scope] += 1
            _logger.warning('the converter declines key %s revision %s, skipped',
                            key_ref(record.key), shown(record.revision))
            return Skipped(DECLINED), None, None
        if self._emit_pred_id and known.delivered is not None:
            message['PredID'] = [message_id(record.key, known.delivered)]
        try:
            if self._sign:
                message = self._sign(message)
            errors = self._validator.errors(message)
        # likewise for a failing sign hook or schema
        except Exception as e:  # pylint: disable=broad-exception-caught
            return (DeadLettered('validation_error', f'{type(e).__name__}: {e}'), message,
                    fingerprint)
        if errors:
            return DeadLettered('schema_invalid', errors), message, fingerprint
        if self._suppress_noop and fingerprint == known.fingerprint:
            _logger.debug('key %s revision %s suppressed, its content is that of revision %s',
                          record.key, shown(record.revision), shown(known.delivered))
            return Skipped(SUPPRESSED_NOOP), message, fingerprint
        try:
            response = self._client.post(message, allow_redirects=False)
        except requests.HTTPError as e:
            response = e.response
        # the exception text may hold the URL and its user information
        except requests.RequestException as e:
            return _deferred(record, type(e).__name__), message, fingerprint
        return _classify(record, response), message, fingerprint
