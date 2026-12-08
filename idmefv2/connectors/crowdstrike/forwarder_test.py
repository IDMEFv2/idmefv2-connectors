# pylint: disable=missing-function-docstring, too-few-public-methods, redefined-outer-name
'''
Tests for the at-least-once forwarder, with a scripted Manager and a real state
'''
import contextlib
import copy
import http
import io
import json
import logging
import sqlite3
import threading
import time
from configparser import ConfigParser
from pathlib import Path
import pytest
import requests
from ..idmefv2client import _TRANSIENT
from ..idmefv2client_test import PKI, _Handler, _Server
from .crowdstrikeconverter import (CrowdStrikeConverter, Settings, alert_record,
                                   content_fingerprint, key_ref, message_id, stream_record)
from .forwarder import (_RETRYABLE_4XX, SUPPRESSED_NOOP, DeadLettered, Deferred, Delivered,
                        Forwarder, Skipped, SourceRecord, TooManyDeadLetters, manager_client)
from .schema import Validator
from .state import DeadLetterLog, Revision, StateStore

TESTDATA = Path(__file__).parent / 'testdata'
VALIDATOR = Validator()
SECRET_URL = 'https://user:secret@manager.example.test/'


def load(name):
    return json.loads((TESTDATA / name).read_text(encoding='utf-8'))


BASIC = load('alert-epp-basic.json')
FCS = load('alert-fcs.json')
STREAM = load('stream-epp-basic.json')


def t(second):
    return f'2026-10-30T10:00:{second:02}.000000001Z'


def alert(name, revision, raw=BASIC, **changes):
    '''An alert record: name tells detections apart, revision is the updated_timestamp'''
    raw = {**raw, 'composite_id': f'{raw["composite_id"]}-{name}', 'updated_timestamp': revision,
           **changes}
    return SourceRecord(**alert_record(raw), scope='alerts', position=revision)


def event(name, partition, offset, metadata=None):
    '''An EppDetectionSummaryEvent record of a stream partition'''
    raw = copy.deepcopy(STREAM)
    raw['event']['CompositeId'] += f'-{name}'
    raw['metadata'].update(offset=offset, **(metadata or {}))
    return SourceRecord(**stream_record(raw, partition), scope=f'stream:{partition}',
                        position=str(offset))


def ids(*records):
    return [message_id(record.key, record.revision) for record in records]


class FakeManager:
    '''
    Answers each POST like IDMEFv2Client.post after its retries: the next scripted status or
    (status, body), raised as HTTPError from 400, or exception, then 200
    '''
    def __init__(self, *script):
        self.script = list(script)
        self.posted = []

    def post(self, message, *, allow_redirects=True):
        assert allow_redirects is False
        self.posted.append(copy.deepcopy(message))
        step = self.script.pop(0) if self.script else 200
        if isinstance(step, Exception):
            raise step
        status, body = step if isinstance(step, tuple) else (step, '')
        response = requests.Response()
        response.status_code = status
        response.reason = http.HTTPStatus(status).phrase
        response.raw = io.BytesIO(body.encode())
        response.url = SECRET_URL
        response.raise_for_status()
        return response


class Connector:
    '''Each call is one connector run: a fresh StateStore, Forwarder and FakeManager'''
    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.dead_letters = DeadLetterLog(state_dir / 'deadletter.jsonl')
        self.posted = []

    @contextlib.contextmanager
    def forwarder(self, *script, **options):
        manager = FakeManager(*script)
        self.posted = manager.posted
        with contextlib.closing(StateStore(self.state_dir, 'scope')) as store:
            yield Forwarder(CrowdStrikeConverter(Settings()), VALIDATOR, manager, store,
                            self.dead_letters, **options)

    def run(self, batch, *script, **options):
        with self.forwarder(*script, **options) as forwarder:
            return forwarder.process(batch)

    def cursor(self, scope='alerts'):
        with contextlib.closing(StateStore(self.state_dir, 'scope')) as store:
            return store.cursor(scope)

    def revision(self, record) -> Revision:
        with contextlib.closing(StateStore(self.state_dir, 'scope')) as store:
            return store.revisions([record.key]).get(record.key, Revision())

    def counters(self):
        with contextlib.closing(StateStore(self.state_dir, 'scope')) as store:
            return store.counters()


@pytest.fixture
def connector(tmp_path):
    return Connector(tmp_path / 'state')


def test_the_cursor_stops_before_the_first_deferred_and_terminal_records_are_not_resent(
        connector):
    batch = [alert('a', t(1)), alert('b', t(2)), alert('f', t(3), FCS), alert('c', t(4)),
             alert('d', t(5))]
    a, b, _, c, d = batch
    assert connector.run(batch, 200, 400, requests.ConnectionError()) == [
        Delivered(*ids(a)), DeadLettered('rejected', '400 Bad Request: '), Skipped('declined'),
        Deferred('ConnectionError')]
    assert [m['ID'] for m in connector.posted] == ids(a, b, c)
    assert connector.cursor() == t(3)

    # the source fetches again from the cursor, here the whole batch
    assert connector.run(batch) == [Skipped('seen')] * 3 + [Delivered(*ids(c)),
                                                            Delivered(*ids(d))]
    assert [m['ID'] for m in connector.posted] == ids(c, d)
    assert connector.cursor() == t(5)
    assert [letter.key for letter in connector.dead_letters.read()] == [b.key]


def test_each_scope_keeps_the_last_record_before_the_first_deferred(connector):
    batch = [event('x', '0', 10), event('y', '1', 20), event('z', '0', 11), event('w', '1', 21)]
    assert connector.run(batch, 200, 200, 503) == [
        Delivered(*ids(batch[0])), Delivered(*ids(batch[1])), Deferred('HTTP 503')]
    assert (connector.cursor('stream:0'), connector.cursor('stream:1')) == ('10', '20')


def test_a_rejected_message_is_dead_lettered_with_its_raw_record_and_never_resent(connector):
    record = alert('a', t(1))
    assert connector.run([record], 400) == [DeadLettered('rejected', '400 Bad Request: ')]
    posted = connector.posted
    [letter] = connector.dead_letters.read()
    assert (letter.reason, letter.detail, letter.key, letter.revision, letter.scope,
            letter.position, letter.message, letter.raw) == (
        'rejected', '400 Bad Request: ', record.key, record.revision, 'alerts', t(1), posted[0],
        record.raw)
    assert letter.time.endswith('Z')
    assert connector.dead_letters.path.stat().st_mode & 0o777 == 0o600
    assert connector.run([record]) == [Skipped('seen')]
    assert not connector.posted
    assert len(connector.dead_letters.read()) == 1


def test_a_later_revision_names_the_delivered_one_in_pred_id(connector):
    first, second = alert('a', t(1)), alert('a', t(2), status='closed')
    connector.run([first])
    assert 'PredID' not in connector.posted[0]
    connector.run([second])
    assert connector.posted[0]['PredID'] == ids(first)


def test_pred_id_off_sends_none_and_turned_on_again_names_the_last_delivered_revision(connector):
    first, closed, noop, reopened = (alert('a', t(1)), alert('a', t(2), status='closed'),
                                     alert('a', t(3), status='closed'), alert('a', t(4)))
    assert connector.run([first, closed, noop], emit_pred_id=False) == [
        Delivered(*ids(first)), Delivered(*ids(closed)), Skipped(SUPPRESSED_NOOP)]
    assert [m['ID'] for m in connector.posted] == ids(first, closed)
    assert not [m for m in connector.posted if 'PredID' in m]
    assert connector.revision(noop).delivered == closed.revision
    assert connector.run([reopened]) == [Delivered(*ids(reopened))]
    assert connector.posted[0]['PredID'] == ids(closed)


def test_replay_with_pred_id_off_sends_none(connector):
    first, closed = alert('a', t(1)), alert('a', t(2), status='closed')
    connector.run([first, closed], 200, 400)
    with connector.forwarder(emit_pred_id=False) as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1}
    assert [m['ID'] for m in connector.posted] == ids(closed)
    assert 'PredID' not in connector.posted[0]


def test_a_later_revision_in_the_same_batch_names_the_delivered_one_in_pred_id(connector):
    first, second = alert('a', t(1)), alert('a', t(2), status='closed')
    connector.run([first, second])
    assert 'PredID' not in connector.posted[0]
    assert connector.posted[1]['PredID'] == ids(first)


def test_pred_id_never_names_a_dead_lettered_revision(connector):
    revisions = [alert('a', t(n), severity=20 * n) for n in range(1, 5)]
    connector.run(revisions[:3], 200, 400, 200)
    assert connector.posted[2]['PredID'] == ids(revisions[0])
    connector.run(revisions[3:])
    assert connector.posted[0]['PredID'] == ids(revisions[2])


def test_the_posted_message_is_the_signed_and_validated_one(connector):
    connector.run([alert('a', t(1))], sign=lambda message: {**message, 'Note': 'signed'})
    assert connector.posted[0]['Note'] == 'signed'
    assert not VALIDATOR.errors(connector.posted[0])


def test_a_signed_message_the_schema_rejects_is_dead_lettered_and_not_sent(connector):
    [outcome] = connector.run([alert('a', t(1))],
                              sign=lambda message: {**message, 'Priority': 'Urgent'})
    assert outcome.reason == 'schema_invalid'
    assert any('Urgent' in error for error in outcome.detail)
    assert not connector.posted
    [letter] = connector.dead_letters.read()
    assert letter.message['Priority'] == 'Urgent'
    assert connector.cursor() == t(1)


@pytest.mark.parametrize('failure, detail', [
    (302, 'HTTP 302'),
    (408, 'HTTP 408'),
    (429, 'HTTP 429'),
    (503, 'HTTP 503'),
    (requests.ConnectionError(), 'ConnectionError'),
    (requests.exceptions.SSLError(), 'SSLError'),
    (requests.exceptions.ChunkedEncodingError(), 'ChunkedEncodingError'),
])
def test_an_unacknowledged_message_is_deferred_and_sent_again_next_run(connector, caplog,
                                                                       failure, detail):
    record = alert('a', t(1))
    assert connector.run([record], failure) == [Deferred(detail)]
    assert connector.cursor() is None
    assert not connector.dead_letters.read()
    assert [(r.levelno, detail in r.getMessage()) for r in caplog.records] == [(logging.ERROR,
                                                                                True)]
    assert connector.run([record]) == [Delivered(*ids(record))]
    assert [m['ID'] for m in connector.posted] == ids(record)
    assert connector.cursor() == t(1)


def test_a_crash_between_the_acknowledgement_and_the_commit_resends_the_same_id(
        connector, monkeypatch):
    record = alert('a', t(1))

    def crash(*_):
        raise sqlite3.OperationalError('disk I/O error')
    monkeypatch.setattr(StateStore, 'commit', crash)
    with pytest.raises(sqlite3.OperationalError):
        connector.run([record])
    first = connector.posted
    monkeypatch.undo()
    assert connector.run([record]) == [Delivered(*ids(record))]
    assert connector.posted == first


def test_an_unwritable_dead_letter_log_defers_the_record(connector):
    connector.dead_letters.path.mkdir(parents=True)
    assert connector.run([alert('a', t(1))], 400) == [
        Deferred('dead letter not written (IsADirectoryError)')]
    assert connector.cursor() is None


@pytest.mark.parametrize('failure', [
    requests.ConnectionError(f"Max retries exceeded with url: {SECRET_URL} (Caused by ...)"),
    requests.exceptions.SSLError(f'certificate verify failed for {SECRET_URL}'),
    503,
    400,
])
def test_no_url_or_secret_reaches_the_log(connector, caplog, failure):
    caplog.set_level(logging.DEBUG)
    connector.run([alert('a', t(1))], failure)
    assert caplog.records
    assert 'secret' not in caplog.text
    assert 'manager.example.test' not in caplog.text


def test_a_revision_taken_from_the_entity_reaches_no_log_line_raw(connector, caplog):
    caplog.set_level(logging.INFO)
    forged = 'x' * 70 + '\n\x1b[31mCRITICAL:forged line'
    assert isinstance(connector.run([alert('a', forged)])[0], DeadLettered)
    with connector.forwarder(400) as forwarder:
        assert forwarder.replay_dead_letters() == {'dead_lettered': 1}
    lines = [record.getMessage() for record in caplog.records
             if record.levelno >= logging.INFO and 'revision' in record.getMessage()]
    assert len(lines) == 3, lines
    assert all('\n' not in line and repr(forged)[:64] in line for line in lines), lines


def test_a_rejection_keeps_the_start_of_the_response_body_in_the_letter_only(connector, caplog):
    body = 'Target[0].User CORP\\john.doe is unknown ' + 'x' * 600
    detail = f'400 Bad Request: {body[:500]}'
    assert connector.run([alert('a', t(1))], (400, body)) == [DeadLettered('rejected', detail)]
    assert connector.dead_letters.read()[0].detail == detail
    assert 'rejected: 400' in caplog.text
    assert 'Bad Request' not in caplog.text and 'john.doe' not in caplog.text


def _crash(*_):
    raise ValueError('no host for CORP\\john.doe at 10.1.2.3')


@pytest.mark.parametrize('crash, logged', [
    (None, ['schema_invalid: 3 errors at ', '$.Sensor[0].IP', '$.Target[0].IP',
            '$.Target[0].User']),
    ('convert', ['conversion_error: ValueError']),
    ('sign', ['validation_error: ValueError']),
], ids=['schema_invalid', 'conversion_error', 'validation_error'])
def test_a_dead_letter_log_line_shows_no_field_value(connector, caplog, monkeypatch, crash,
                                                     logged):
    if crash == 'convert':
        monkeypatch.setattr(CrowdStrikeConverter, 'convert', _crash)
    connector.run([alert('a', t(1), user_name=['CORP\\john.doe'],
                         device={**BASIC['device'], 'local_ip': 'jdoe-laptop.corp 10.1.2.3'})],
                  **({'sign': _crash} if crash == 'sign' else {}))
    [letter] = connector.dead_letters.read()
    assert all(part in caplog.text for part in logged), caplog.text
    for value in ('john.doe', '10.1.2.3'):
        assert value not in caplog.text
        assert value in str(letter.detail)


@pytest.mark.parametrize('record', [
    event('x', '0', 10, {'eventCreationTime': '1793179211987'}),
    alert('a', t(1), device={**BASIC['device'], 'device_id': 1234}),
], ids=['stream-eventCreationTime-string', 'alert-device_id-integer'])
def test_a_converter_crash_is_a_conversion_error_dead_letter(connector, record):
    [outcome] = connector.run([record])
    assert (outcome.reason, outcome.detail.split(':')[0]) == ('conversion_error', 'TypeError')
    assert not connector.posted
    [letter] = connector.dead_letters.read()
    assert (letter.reason, letter.key, letter.message, letter.raw) == (
        'conversion_error', record.key, None, record.raw)
    assert connector.cursor(record.scope) == record.position


@pytest.mark.parametrize('crash', ['sign', 'validator'])
def test_a_sign_or_validator_exception_is_a_validation_error_dead_letter(connector, monkeypatch,
                                                                         crash):
    if crash == 'validator':
        monkeypatch.setattr(Validator, 'errors', _crash)
    record = alert('a', t(1))
    [outcome] = connector.run([record], **({'sign': _crash} if crash == 'sign' else {}))
    assert (outcome.reason, outcome.detail.split(':')[0]) == ('validation_error', 'ValueError')
    assert not connector.posted
    [letter] = connector.dead_letters.read()
    assert (letter.reason, letter.key, letter.raw) == ('validation_error', record.key, record.raw)
    assert connector.cursor() == t(1)


def test_a_raw_record_with_an_unpaired_surrogate_is_dead_lettered(connector):
    record = alert('a', t(1), cmdline='cmd.exe /c \ud800')
    [outcome] = connector.run([record])
    assert outcome.reason == 'conversion_error'
    assert connector.dead_letters.read()[0].raw == record.raw
    assert connector.cursor() == t(1)


def test_a_letter_the_log_cannot_store_defers_the_record(connector, caplog):
    # the schema rejects the object, and JSON cannot encode it in the letter
    [outcome] = connector.run([alert('a', t(1))],
                              sign=lambda message: {**message, 'Note': object()})
    assert outcome == Deferred('dead letter not written (TypeError)')
    assert 'TypeError' in caplog.text
    assert connector.cursor() is None


def test_a_record_the_source_could_not_fetch_is_deferred_even_when_its_revision_was_seen(
        connector):
    # the alerts source gives revision '' to an ID it could not fetch and to an alert without
    # updated_timestamp
    record = alert('a', '')
    assert isinstance(connector.run([record])[0], DeadLettered)
    missing = SourceRecord(record.key, '', None, record.scope, record.position)
    assert connector.run([missing]) == [Deferred('not fetched')]


def test_a_record_seen_again_leaves_its_row_as_it_was(connector, monkeypatch):
    def updated_at():
        with contextlib.closing(sqlite3.connect(connector.state_dir / 'state.sqlite')) as db:
            (written,) = db.execute('SELECT updated_at FROM revisions').fetchone()
        return written
    record = alert('a', t(1))
    connector.run([record])
    written = updated_at()
    monkeypatch.setattr(time, 'time', lambda: written + 86400)
    assert connector.run([record]) == [Skipped('seen')]
    assert updated_at() == written


def test_a_record_the_source_could_not_fetch_is_deferred(connector):
    record = alert('a', t(1))
    missing = SourceRecord(record.key, record.revision, None, record.scope, record.position)
    assert connector.run([missing]) == [Deferred('not fetched')]
    assert not connector.posted
    assert connector.cursor() is None


def test_a_run_of_dead_letters_stops_with_critical_and_commits_nothing(connector, caplog):
    batch = [alert('a', t(1)), alert('b', t(2)), alert('f', t(3), FCS), alert('c', t(4)),
             alert('d', t(5))]
    with pytest.raises(TooManyDeadLetters) as stop:
        connector.run(batch, 200, 400, 400, deadletter_window=2, deadletter_limit=2)
    assert stop.value.counters == {'dead_letters': 2, 'window': 2, 'limit': 2}
    assert [m['ID'] for m in connector.posted] == ids(*batch[:2], batch[3])
    [critical] = [r.getMessage() for r in caplog.records if r.levelno == logging.CRITICAL]
    assert 'restart' in critical
    assert connector.cursor() is None
    assert connector.run(batch)[:2] == [Delivered(*ids(batch[0])), Delivered(*ids(batch[1]))]


def keyless(partition, last, n, line='not json'):
    '''A stream line that names no detection, as StreamsSource hands it out'''
    return SourceRecord('', f'{partition}:{last}+{n}', line, f'stream:{partition}', str(last))


def test_a_keyless_record_is_dead_lettered_counted_and_writes_no_revision(connector, caplog):
    batch = [event('x', '0', 10), keyless('0', 10, 1), keyless('0', 10, 2), event('y', '0', 11)]
    assert connector.run(batch) == [
        Delivered(*ids(batch[0])), DeadLettered('malformed', 'no detection key'),
        DeadLettered('malformed', 'no detection key'), Delivered(*ids(batch[3]))]
    assert [m['ID'] for m in connector.posted] == ids(batch[0], batch[3])
    assert [(letter.key, letter.revision, letter.position, letter.raw, letter.message)
            for letter in connector.dead_letters.read()] == [
        ('', '0:10+1', '10', 'not json', None), ('', '0:10+2', '10', 'not json', None)]
    assert connector.revision(batch[1]) == Revision()
    assert connector.cursor('stream:0') == '11'
    assert connector.counters() == {'delivered': 2, 'dead_lettered': 2}
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR] == [
        f'key {key_ref("")} revision \'0:10+{n}\' dead-lettered, malformed: no detection key'
        for n in (1, 2)]
    # the window counts them, so a run of malformed lines halts
    with pytest.raises(TooManyDeadLetters):
        connector.run([keyless('0', 11, n) for n in range(3)], deadletter_window=3,
                      deadletter_limit=2)


def test_replay_keeps_a_keyless_letter(connector):
    connector.run([keyless('0', 10, 1), event('x', '0', 11)], 400)
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {'dead_lettered': 1, 'delivered': 1}
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {'dead_lettered': 1}
    assert [letter.revision for letter in connector.dead_letters.read()] == ['0:10+1']
    assert connector.revision(keyless('0', 10, 1)) == Revision()
    assert connector.revision(event('x', '0', 11)).delivered == '0:11'
    assert connector.counters() == {'dead_lettered': 2, 'delivered': 1}


@pytest.mark.parametrize('window, limit', [(2, 3), (2, 0), (0, 0)])
def test_a_dead_letter_limit_outside_1_to_the_window_is_refused(connector, window, limit):
    with pytest.raises(ValueError, match='deadletter_limit'):
        with connector.forwarder(deadletter_window=window, deadletter_limit=limit):
            pass


def test_the_retryable_4xx_are_the_transient_4xx_of_the_client():
    assert _RETRYABLE_4XX == {status for status in _TRANSIENT if 400 <= status < 500}


def test_every_declined_record_is_logged_and_counted(connector, caplog):
    records = [alert('f', t(1), FCS), alert('g', t(2), FCS)]
    with connector.forwarder() as forwarder:
        assert forwarder.process(records) == [Skipped('declined')] * 2
        assert forwarder.declined == {'alerts': 2}
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert all(any(key_ref(record.key) in m for m in warnings) for record in records), warnings
    assert not any(record.key in m for m in warnings for record in records)


def test_an_update_whose_content_equals_the_delivered_one_is_suppressed_and_recorded(connector,
                                                                                    caplog):
    first, noop = alert('a', t(1)), alert('a', t(2))
    assert connector.run([first, noop]) == [Delivered(*ids(first)), Skipped(SUPPRESSED_NOOP)]
    assert [m['ID'] for m in connector.posted] == ids(first)
    assert connector.revision(noop) == Revision(t(2), t(1), content_fingerprint(
        connector.posted[0]), SUPPRESSED_NOOP)
    assert connector.cursor() == t(2)
    assert connector.counters() == {'delivered': 1, SUPPRESSED_NOOP: 1}
    assert connector.run([noop]) == [Skipped('seen')]
    assert not [r for r in caplog.records if r.levelno >= logging.INFO]


@pytest.mark.parametrize('change', [{'status': 'closed'}, {'severity': 90},
                                    {'technique_id': 'CST0099'}, {'description': 'other'}],
                         ids=['status', 'priority', 'category', 'description'])
def test_a_change_of_status_priority_or_category_is_sent(connector, change):
    first, changed = alert('a', t(1)), alert('a', t(2), **change)
    assert connector.run([first, changed]) == [Delivered(*ids(first)), Delivered(*ids(changed))]
    assert connector.revision(changed).outcome == 'delivered'


def test_a_suppressed_revision_is_never_a_pred_id_target(connector):
    first, noop, closed = alert('a', t(1)), alert('a', t(2)), alert('a', t(3), status='closed')
    assert connector.run([first, noop, closed]) == [
        Delivered(*ids(first)), Skipped(SUPPRESSED_NOOP), Delivered(*ids(closed))]
    assert [m['ID'] for m in connector.posted] == ids(first, closed)
    assert connector.posted[1]['PredID'] == ids(first)
    assert connector.run([alert('a', t(4), status='closed')]) == [Skipped(SUPPRESSED_NOOP)]
    assert connector.run([alert('a', t(5))])[0] == Delivered(*ids(alert('a', t(5))))
    assert connector.posted[0]['PredID'] == ids(closed)


def test_an_aba_sequence_of_contents_is_sent_three_times(connector):
    x, y, x_again = alert('a', t(1)), alert('a', t(2), status='closed'), alert('a', t(3))
    assert connector.run([x, y, x_again]) == [Delivered(*ids(r)) for r in (x, y, x_again)]


def test_an_invalid_revision_is_dead_lettered_even_when_its_content_matches(connector):
    first, noop = alert('a', t(1)), alert('a', t(2))
    connector.run([first])
    [outcome] = connector.run([noop], sign=lambda message: {**message, 'Priority': 'Urgent'})
    assert outcome.reason == 'schema_invalid'
    assert connector.revision(noop) == Revision(t(2), t(1), content_fingerprint(
        alert_message(first)), 'dead_lettered')


def test_a_dead_letter_between_two_equal_revisions_still_compares_with_the_delivered_one(
        connector):
    first, rejected, noop = alert('a', t(1)), alert('a', t(2), status='closed'), alert('a', t(3))
    assert connector.run([first, rejected, noop], 200, 400) == [
        Delivered(*ids(first)), DeadLettered('rejected', '400 Bad Request: '),
        Skipped(SUPPRESSED_NOOP)]
    assert connector.revision(noop).delivered == t(1)


def test_a_crash_before_the_commit_suppresses_once_after_the_restart(connector, monkeypatch):
    first, noop = alert('a', t(1)), alert('a', t(2))
    connector.run([first])
    commit = StateStore.commit

    def crash(*_):
        monkeypatch.setattr(StateStore, 'commit', commit)
        raise sqlite3.OperationalError('disk I/O error')
    monkeypatch.setattr(StateStore, 'commit', crash)
    with pytest.raises(sqlite3.OperationalError):
        connector.run([noop])
    assert connector.run([noop]) == [Skipped(SUPPRESSED_NOOP)]
    assert not connector.posted
    assert connector.counters() == {'delivered': 1, SUPPRESSED_NOOP: 1}


def test_a_crash_after_a_2xx_resends_the_same_id_and_suppresses_an_equal_successor(
        connector, monkeypatch):
    first, noop = alert('a', t(1)), alert('a', t(2))

    def crash(*_):
        raise sqlite3.OperationalError('disk I/O error')
    monkeypatch.setattr(StateStore, 'commit', crash)
    with pytest.raises(sqlite3.OperationalError):
        connector.run([first])
    monkeypatch.undo()
    assert connector.run([first, noop]) == [Delivered(*ids(first)), Skipped(SUPPRESSED_NOOP)]
    assert [m['ID'] for m in connector.posted] == ids(first)


def test_the_first_update_after_an_upgrade_is_sent_and_the_next_suppressed(connector):
    first, second, third = alert('a', t(1)), alert('a', t(2)), alert('a', t(3))
    with contextlib.closing(StateStore(connector.state_dir, 'scope')) as store:
        store.commit({}, {first.key: Revision(t(1), t(1))})
    assert connector.run([second, third]) == [Delivered(*ids(second)), Skipped(SUPPRESSED_NOOP)]


def test_suppression_off_sends_every_revision_and_keeps_the_fingerprint(connector):
    first, second, third = alert('a', t(1)), alert('a', t(2)), alert('a', t(3))
    assert connector.run([first, second], suppress_noop=False) == [Delivered(*ids(first)),
                                                                    Delivered(*ids(second))]
    assert connector.posted[1]['PredID'] == ids(first)
    assert connector.revision(second).fingerprint == content_fingerprint(connector.posted[1])
    assert connector.run([third]) == [Skipped(SUPPRESSED_NOOP)]


def test_replay_suppresses_a_letter_whose_content_was_delivered(connector, caplog):
    first, second = alert('a', t(1)), alert('a', t(2))
    connector.run([first])
    connector.run([second], sign=lambda message: {**message, 'Priority': 'Urgent'})
    assert len(connector.dead_letters.read()) == 1
    caplog.set_level(logging.INFO)
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {SUPPRESSED_NOOP: 1}
    assert not connector.posted and not connector.dead_letters.read()
    assert connector.revision(second) == Revision(t(2), t(1), content_fingerprint(
        alert_message(first)), SUPPRESSED_NOOP)
    assert any(key_ref(first.key) in m and 'content' in m for m in caplog.messages)
    assert connector.counters() == {'delivered': 1, 'dead_lettered': 1, SUPPRESSED_NOOP: 1}


def test_replay_counts_a_letter_that_stays_dead_once(connector, monkeypatch):
    monkeypatch.setattr(CrowdStrikeConverter, 'convert', _crash)
    connector.run([alert('a', t(1))])
    for _ in range(2):
        with connector.forwarder() as forwarder:
            assert forwarder.replay_dead_letters() == {'dead_lettered': 1}
    assert len(connector.dead_letters.read()) == 1
    assert connector.counters() == {'dead_lettered': 1}


def alert_message(record):
    return CrowdStrikeConverter(Settings()).convert(
        {'key': record.key, 'revision': record.revision, 'raw': record.raw})[1]


def test_the_dead_letter_window_slides(connector):
    outcomes = connector.run([alert(name, t(1)) for name in 'abc'], 400, 200, 400,
                             deadletter_window=2, deadletter_limit=2)
    assert [type(outcome) for outcome in outcomes] == [DeadLettered, Delivered, DeadLettered]
    assert connector.cursor() == t(1)


def test_replay_delivers_keeps_failures_once_and_drops_superseded_letters(connector, caplog):
    a, b, c = alert('a', t(1)), alert('b', t(1)), alert('c', t(1))
    connector.run([a, b, c], 400, 400, 400)
    connector.run([alert('c', t(2))])
    caplog.set_level(logging.INFO)
    with connector.forwarder(200, 400) as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1, 'dead_lettered': 1,
                                                   'superseded': 1}
    assert [m['ID'] for m in connector.posted] == ids(a, b)
    assert [letter.key for letter in connector.dead_letters.read()] == [b.key]
    assert any(key_ref(c.key) in m and 'superseded or not committed' in m
               for m in caplog.messages)
    for failure in (503, 400):
        with connector.forwarder(failure) as forwarder:
            forwarder.replay_dead_letters()
        assert [letter.key for letter in connector.dead_letters.read()] == [b.key]
    connector.run([alert('a', t(2), status='closed')])
    assert connector.posted[0]['PredID'] == ids(a)


def test_replay_gives_each_letter_the_state_the_previous_letter_of_its_key_left(connector):
    # a tripped threshold leaves two revisions of one key in the log and none in the state
    first, second, third = (alert('a', t(n), severity=40 * n) for n in (1, 2, 3))
    with pytest.raises(TooManyDeadLetters):
        connector.run([first, second], 400, 400, deadletter_window=2, deadletter_limit=2)
    with connector.forwarder(200, 400) as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1, 'dead_lettered': 1}
    assert connector.posted[1]['PredID'] == ids(first)
    assert [letter.revision for letter in connector.dead_letters.read()] == [second.revision]
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1}
    assert connector.posted[0]['PredID'] == ids(first)
    assert not connector.dead_letters.read()
    assert connector.run([second, third]) == [Skipped('seen'), Delivered(*ids(third))]
    assert connector.posted[0]['PredID'] == ids(second)


def test_replay_stops_at_the_first_deferred_and_keeps_the_letters_it_did_not_reach(connector):
    a, b, c = alert('a', t(1)), alert('b', t(1)), alert('c', t(1))
    connector.run([a, b, c], 400, 400, 400)
    with connector.forwarder(200, 503) as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1, 'deferred': 1}
    assert [m['ID'] for m in connector.posted] == ids(a, b)
    assert [letter.key for letter in connector.dead_letters.read()] == [b.key, c.key]


def test_replay_logs_the_letters_it_drops_or_keeps(connector, caplog, monkeypatch):
    a, b = alert('a', t(1)), alert('b', t(1))
    connector.run([a, b], 400, 400)
    convert = CrowdStrikeConverter.convert
    monkeypatch.setattr(CrowdStrikeConverter, 'convert', lambda self, src: (
        (False, src) if src['key'] == a.key else convert(self, src)))
    with connector.forwarder(400) as forwarder:
        assert forwarder.replay_dead_letters() == {'declined': 1, 'dead_lettered': 1}
    assert [letter.key for letter in connector.dead_letters.read()] == [b.key]
    assert any(key_ref(a.key) in m and 'declines' in m and 'dropped' in m
               for m in caplog.messages)
    assert any(key_ref(b.key) in m and 'kept' in m for m in caplog.messages)


def test_replay_sends_a_letter_once_after_a_crash_or_a_double_append(connector, monkeypatch):
    record = alert('a', t(1))
    connector.run([record], 400)
    connector.dead_letters.append(connector.dead_letters.read()[0])

    def crash(*_):
        raise OSError('disk full')
    monkeypatch.setattr(DeadLetterLog, 'rewrite', crash)
    with connector.forwarder() as forwarder, pytest.raises(OSError):
        forwarder.replay_dead_letters()
    assert [m['ID'] for m in connector.posted] == ids(record)
    monkeypatch.undo()
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {'superseded': 1}
    assert not connector.posted
    assert not connector.dead_letters.read()


def test_replay_sends_a_letter_whose_key_the_state_evicted(connector):
    record = alert('a', t(1))
    connector.run([record], 400)
    with contextlib.closing(StateStore(connector.state_dir, 'scope')) as store:
        store.evict(-1)
    with connector.forwarder() as forwarder:
        assert forwarder.replay_dead_letters() == {'delivered': 1}
    assert [m['ID'] for m in connector.posted] == ids(record)


def idmefv2_section(keys: str) -> ConfigParser:
    cfg = ConfigParser()
    cfg.read_string('[idmefv2]\n' + keys)
    return cfg


MTLS_KEYS = f'cert = {PKI}/client.pem\nkey = {PKI}/client.key\nca = {PKI}/ca.pem\n'


@pytest.mark.parametrize('keys', [
    'url = http://concerto.localhost:8080/\n',
    'url = http://concerto.localhost:8080/\nconcerto_compat = false\n',
    f'url = https://manager.localhost/\ncert = {PKI}/client.pem\nkey = {PKI}/client.key\n',
    'url = http://manager.localhost/\n' + MTLS_KEYS,
], ids=['no-tls', 'compat-false', 'no-ca', 'http-url'])
def test_the_manager_client_refuses_a_connection_without_mutual_tls(keys):
    with pytest.raises(ValueError):
        manager_client(idmefv2_section(keys))


def test_the_manager_client_with_mutual_tls_logs_no_warning(caplog):
    manager_client(idmefv2_section('url = https://manager.localhost/\n' + MTLS_KEYS))
    assert not caplog.records


def test_concerto_compat_posts_over_plain_http_after_one_warning(caplog):
    httpd = _Server(_Handler, False, [])
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    try:
        client = manager_client(idmefv2_section(
            f'url = http://127.0.0.1:{httpd.server_port}/\nconcerto_compat = true\n'))
        assert client.post({'k': 1}).status_code == 200
    finally:
        httpd.shutdown()
        httpd.server_close()
    [warning] = caplog.records
    assert warning.levelno == logging.WARNING
    assert '4.5.1' in warning.getMessage() and '4.5.3' in warning.getMessage()
