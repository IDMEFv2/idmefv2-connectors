# pylint: disable=missing-function-docstring, too-few-public-methods, redefined-outer-name
# pylint: disable=too-many-instance-attributes, too-many-lines, protected-access
'''
Tests for the streams mode source, with an in-process HTTPS NDJSON feed, a fake FalconPy
EventStreams, a fake refresh timer, a real state and the real Forwarder
'''
import contextlib
import copy
import email.utils
import hashlib
import http.server
import json
import logging
import queue
import random
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
import pytest
import urllib3
from ..idmefv2client_test import PKI
from . import streamssource
from .alertssource import Forbidden
from .alertssource_test import NOW
from .crowdstrikeconverter import CrowdStrikeConverter, Settings, message_id
from .forwarder import DeadLettered, Deferred, Delivered, Forwarder, TooManyDeadLetters
from .forwarder_test import VALIDATOR, FakeManager
from .state import DeadLetterLog, StateStore
from .streamssource import (BEFORE_START, REPEATED, START_SCOPE, Drop, Fold, Keep, StreamsSource,
                            classify, scope)

STREAM = json.loads((Path(__file__).parent / 'testdata' / 'stream-epp-basic.json')
                    .read_text(encoding='utf-8'))
START_MS = NOW * 1000
CANARY_TOKEN = 'CANARYTOKEN4e1c7b'
APP_ID = 'canaryapp9d2f'


def epp(offset, name=None, created=START_MS + 1000, **metadata):
    '''An EppDetectionSummaryEvent at offset; name tells detections apart, offset by default'''
    event = copy.deepcopy(STREAM)
    event['event']['CompositeId'] += f'-{name if name is not None else offset}'
    event['metadata'].update(offset=offset, eventCreationTime=created, **metadata)
    return event


def other(offset, kind='OtherEvent'):
    return {'metadata': {'eventType': kind, 'offset': offset, 'eventCreationTime': START_MS},
            'event': {'OperationName': 'something'}}


def line(obj) -> bytes:
    return obj if isinstance(obj, bytes) else json.dumps(obj).encode()


def part(name='0', last=-1):
    return streamssource._Partition(name, last)


def keyless(last, data: bytes, partition='0') -> str:
    '''The revision of a keyless record without an offset: the cursor and the line digest'''
    return f'{partition}:{last}+{hashlib.sha256(data).hexdigest()[:16]}'


def revision(result):
    return result.record.revision


@pytest.mark.parametrize('data, part, start_ms, expected', [
    (line(epp(5)), part(last=4), START_MS, ('keep', '0:5', 5)),
    (line(epp(5)), part(last=-1), None, ('keep', '0:5', 5)),
    (line(other(6)), part(last=5), START_MS, Fold(6, "'OtherEvent'")),
    (line(epp(6, created=START_MS - 1)), part(last=5), START_MS, Fold(6, BEFORE_START)),
    (line(epp(6, created=START_MS)), part(last=5), START_MS, ('keep', '0:6', 6)),
    (line(epp(6, created='2026-11-04T10:00:00Z')), part(last=5), START_MS, ('keep', '0:6', 6)),
    (line({**epp(6), 'metadata': {'eventType': 'EppDetectionSummaryEvent', 'offset': 6}}),
     part(last=5), START_MS, ('keep', '0:6', 6)),
    (line({'metadata': epp(7)['metadata'], 'event': {'Hostname': 'h'}}), part(last=5), None,
     ('keyless', '0:7', 7, '7')),
    (line({'metadata': epp(7)['metadata'], 'event': 'text'}), part(last=5), None,
     ('keyless', '0:7', 7, '7')),
    (line({'metadata': {'offset': 7}, 'event': epp(7)['event']}), part(last=5), None,
     ('keyless', '0:7', 7, '7')),
    (line({'metadata': {'offset': 7, 'eventType': 3}, 'event': epp(7)['event']}),
     part(last=5), None, ('keyless', '0:7', 7, '7')),
    (line(epp(6, created=True)), part(last=5), START_MS, ('keep', '0:6', 6)),
    (b'not json', part(last=5), None, ('keyless', keyless(5, b'not json'), None, '5')),
    (b'not json', part(), None, ('keyless', keyless(-1, b'not json'), None, '-1')),
    (b'[1, 2]', part(last=5), None, ('keyless', keyless(5, b'[1, 2]'), None, '5')),
    (b'[' * 200000, part(last=5), None, ('keyless', keyless(5, b'[' * 200000), None, '5')),
    (line({'metadata': {'offset': -1}}), part(last=5), None,
     ('keyless', keyless(5, line({'metadata': {'offset': -1}})), None, '5')),
    (line({'metadata': {'offset': True}}), part(last=5), None,
     ('keyless', keyless(5, line({'metadata': {'offset': True}})), None, '5')),
    (line({'metadata': {'offset': '6'}}), part(last=5), None,
     ('keyless', keyless(5, line({'metadata': {'offset': '6'}})), None, '5')),
    (line(epp(5)), part(last=5), None, Drop(REPEATED)),
    (line(other(3)), part(last=5), None, Drop(REPEATED)),
    (line(epp(0)), part(), None, ('keep', '0:0', 0)),
], ids=['epp', 'epp-no-start', 'other-type', 'before-start', 'at-start', 'creation-time-text',
        'no-creation-time', 'no-composite-id', 'event-not-object', 'no-event-type',
        'event-type-not-text', 'creation-time-bool', 'not-json', 'malformed-before-any-offset',
        'json-array', 'deep-nesting', 'negative-offset',
        'bool-offset',
        'text-offset', 'repeated', 'repeated-other-type', 'offset-zero'])
def test_classify_turns_each_kind_of_line_into_a_record_a_fold_or_a_drop(data, part, start_ms,
                                                                       expected):
    result = classify(data, part, start_ms)
    if isinstance(expected, (Fold, Drop)):
        assert result == expected
    else:
        assert isinstance(result, Keep)
        record = result.record
        assert (record.scope, record.revision, result.offset) == ('stream:0', *expected[1:3])
        if expected[0] == 'keep':
            assert record.key == json.loads(data)['event']['CompositeId']
            assert record.raw == json.loads(data) and record.position == str(result.offset)
        else:
            assert record.key == '' and record.position == expected[3]
            assert record.raw == (json.loads(data) if result.offset is not None
                                  else data.decode())


def test_a_malformed_line_keeps_its_bytes_in_raw():
    result = classify(b'\xff\xfe not utf-8', part(last=5), None)
    assert result.record.raw.encode('utf-8', 'surrogateescape') == b'\xff\xfe not utf-8'
    assert json.dumps(result.record.raw)  # the dead letter can hold it


class _Feed(http.server.ThreadingHTTPServer):
    '''
    The NDJSON feed of a tenant: per partition, entries (offset, line) that a connection
    replays from the offset it asks for, then the next tail of tails: steps that are bytes to
    write, 'end' (the body ends), 'hold' (the body stays open for push() until end() or
    release()), or 'reset' (the peer sends RST, and sets reset). statuses holds the statuses
    the next connections answer instead of 200.
    '''
    def __init__(self):
        super().__init__(('127.0.0.1', 0), _FeedHandler)
        self.entries = {}
        self.tails = {}
        self.statuses = {}
        self.pushed = {}
        self.connections = []
        self.written = []
        self.released = threading.Event()
        self.reset = threading.Event()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(PKI / 'server.pem', PKI / 'server.key')
        self.socket = context.wrap_socket(self.socket, server_side=True)

    def handle_error(self, request, client_address):
        pass  # the client shuts its socket on every generation end

    def add(self, partition, *objects):
        '''Appends events to the retained entries of a partition'''
        for obj in objects:
            offset = obj['metadata']['offset'] if isinstance(obj, dict) else None
            self.entries.setdefault(partition, []).append((offset, line(obj)))

    def push(self, partition, *objects):
        '''Writes lines on the newest connection of a partition, while it holds'''
        for obj in objects:
            self.pushed[partition][-1].put(line(obj) + b'\n')

    def end(self, partition):
        self.pushed[partition][-1].put('end')

    def url(self, partition):
        return f'https://127.0.0.1:{self.server_port}/sensors/entities/datafeed/v1/{partition}'


class _FeedHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):  # pylint: disable=invalid-name
        path, _, query = self.path.partition('?')
        partition = path.rsplit('/', 1)[1]
        requested = urllib.parse.parse_qs(query).get('offset', [None])[0]
        feed = self.server
        feed.connections.append((partition, requested, self.headers.get('Authorization')))
        pushed = queue.Queue()
        feed.pushed.setdefault(partition, []).append(pushed)
        if feed.statuses.get(partition):
            self.send_response(feed.statuses[partition].pop(0))
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'{}')
            return
        self.send_response(200)
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        with contextlib.suppress(OSError):  # the client ended the generation
            started = False
            for offset, data in feed.entries.get(partition, []):
                started = started or (offset is not None and offset >= int(requested))
                if started:
                    self._chunk(partition, data + b'\n')
            tails = feed.tails.get(partition) or []
            for step in tails.pop(0) if tails else ('hold',):
                if step == 'end':
                    break
                if step == 'reset':
                    self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                            struct.pack('ii', 1, 0))
                    # the RST leaves when finish() drops the last reference to the socket
                    self.close_connection = True
                    self.server.reset.set()
                    return
                if step == 'hold':
                    self._hold(partition, pushed)
                else:
                    self._chunk(partition, step)
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        self.close_connection = True

    def _chunk(self, partition, data: bytes):
        self.wfile.write(b'%x\r\n%s\r\n' % (len(data), data))
        self.wfile.flush()
        self.server.written.append(partition)

    def _hold(self, partition, pushed):
        while not self.server.released.is_set():
            try:
                item = pushed.get(timeout=0.02)
            except queue.Empty:
                continue
            if item == 'end':
                return
            self._chunk(partition, item)

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass


@pytest.fixture
def feed(monkeypatch):
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', str(PKI / 'ca.pem'))
    monkeypatch.setattr(streamssource, 'BATCH_SECONDS', 0.05)
    httpd = _Feed()
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    yield httpd
    httpd.released.set()
    httpd.shutdown()
    httpd.server_close()


class FakeEventStreams:
    '''
    list_available_streams and refresh_active_stream as FalconPy answers them, with a new
    session token per list and partition. failures holds the results the next calls of a
    method answer: a status, or an exception to raise. login records a new token request.
    '''
    def __init__(self, feed, partitions=('0',), interval=1800):
        self.feed, self.partitions, self.interval = feed, partitions, interval
        self.lists, self.refreshes = 0, []
        self.failures = {'list_available_streams': [], 'refresh_active_stream': []}
        self.resources = None  # replaces the listed resources when set
        self.date = email.utils.formatdate(NOW, usegmt=True)
        self.token_status, self.token_fail_reason, self.logins = 201, None, 0

    def _result(self, name, app_id, status=200, body=None):
        if self.failures[name]:
            failure = self.failures[name].pop(0)
            if isinstance(failure, Exception):
                raise failure
            if isinstance(failure, int):
                return {'status_code': failure, 'headers': {'Date': self.date},
                        'body': {'resources': [], 'errors': [{'code': failure, 'message':
                                 f'failed for appId={app_id} at https://api.example.test/'}]}}
            return failure
        return {'status_code': status, 'headers': {'Date': self.date},
                'body': {'meta': {}, 'resources': body or [], 'errors': []}}

    def token(self, partition):
        return f'{CANARY_TOKEN}-{self.lists}-{partition}'

    def list_available_streams(self, app_id):
        self.lists += 1
        resources = self.resources if self.resources is not None else [{
            'dataFeedURL': f'{self.feed.url(p)}?appId={app_id}',
            'sessionToken': {'token': self.token(p), 'expiration': '2026-11-04T10:30:00Z'},
            'refreshActiveSessionInterval': self.interval,
            'refreshActiveSessionURL': f'https://api.example.test/sensors/entities/'
                                       f'datafeed-actions/v1/{p}?appId={app_id}&action_name='
                                       'refresh_active_stream_session'}
            for p in self.partitions]
        return self._result('list_available_streams', app_id, body=resources)

    def refresh_active_stream(self, partition, app_id):
        self.refreshes.append((partition, app_id))
        return self._result('refresh_active_stream', app_id)

    def login(self):
        self.logins += 1
        return {'status_code': 201, 'headers': {}, 'body': {}}


class FakeTimer:
    '''wait(event, seconds) records seconds and fires at once the scripted number of times,
    then blocks until the event is set'''
    def __init__(self, fires=0):
        self.fires, self.waits = fires, []

    def wait(self, event, seconds):
        self.waits.append(seconds)
        if self.fires and not event.is_set():
            self.fires -= 1
            return False
        return event.wait()


class Run:
    '''One connector run: the loop's cycle over a source, a Forwarder and a FakeManager'''
    def __init__(self, source, forwarder, manager, state, streams):
        self.source, self.forwarder, self.manager = source, forwarder, manager
        self.state, self.streams = state, streams
        self.outcomes, self.batches, self.waited = [], [], 0

    def cycle(self):
        batch = self.source.poll()
        outcomes = self.forwarder.process(batch)
        self.batches.append(list(zip(batch, outcomes)))
        self.outcomes += outcomes
        if not self.source.handled(outcomes):
            self.waited += 1
        return outcomes

    def drain(self, until, timeout=10):
        '''Cycles until until(self), as the loop would'''
        deadline = time.monotonic() + timeout
        while not until(self):
            assert time.monotonic() < deadline, 'drain timed out'
            self.cycle()
        return self

    def revisions(self, kind=Delivered):
        '''The revisions of the records whose outcome is of kind, in order'''
        return [record.revision for batch in self.batches for record, outcome in batch
                if isinstance(outcome, kind)]

    def posted(self):
        '''The revision of each message the Manager received, in order'''
        ids = {message_id(record.key, record.revision): record.revision
               for batch in self.batches for record, _ in batch}
        return [ids[message['ID']] for message in self.manager.posted]

    def cursor(self, partition='0'):
        return self.state.cursor(scope(partition))


class Pipeline:
    '''A state directory and the fakes around it, for one run after another'''
    def __init__(self, tmp_path, feed, partitions=('0',), interval=1800):
        self.state_dir = tmp_path / 'state'
        self.dead_letters = DeadLetterLog(self.state_dir / 'deadletter.jsonl')
        self.streams = FakeEventStreams(feed, partitions, interval)
        self.timer, self.slept, self.stop = FakeTimer(), [], threading.Event()
        self.idle_timeout = 5

    def sleep(self, seconds) -> bool:
        '''The backoff, as stop.wait: records seconds and answers whether stop is set'''
        self.slept.append(seconds)
        return self.stop.is_set()

    @contextlib.contextmanager
    def run(self, *script, start='now', app_id=APP_ID):
        manager = FakeManager(*script)
        with contextlib.closing(StateStore(self.state_dir, 'scope')) as state:
            forwarder = Forwarder(CrowdStrikeConverter(Settings()), VALIDATOR, manager, state,
                                  self.dead_letters, deadletter_window=4, deadletter_limit=3)
            source = StreamsSource(self.streams, state, app_id=app_id, start=start,
                                   idle_timeout=self.idle_timeout, sleep=self.sleep,
                                   wait=self.timer.wait)
            try:
                yield Run(source, forwarder, manager, state, self.streams)
            finally:
                source.close()


@pytest.fixture
def pipeline(tmp_path, feed, caplog):
    caplog.set_level(logging.INFO)
    return Pipeline(tmp_path, feed)


def warnings(caplog, level=logging.WARNING):
    return [record.getMessage() for record in caplog.records if record.levelno == level]


def listed(count):
    return lambda run: run.streams.lists >= count


def delivered(count):
    return lambda run: len(run.revisions()) >= count


def test_only_epp_events_are_sent_and_other_types_move_the_cursor(feed, pipeline):
    feed.add('0', other(3), epp(5), other(6), epp(7), other(8), other(9))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:5', '0:7'] and run.posted() == ['0:5', '0:7']
        assert run.cursor() == '9'
        assert [c[1] for c in feed.connections] == ['0', '10']


def test_each_partition_reconnects_at_its_committed_offset_plus_one(tmp_path, feed):
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'))
    with contextlib.closing(StateStore(pipeline.state_dir, 'scope')) as state:
        state.commit({scope('0'): '10', scope('1'): '20'}, {})
    feed.add('0', epp(9), epp(11), epp(12))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:11', '0:12']
        assert (run.cursor('0'), run.cursor('1')) == ('12', '20')
        feed.push('1', epp(21))
        run.drain(delivered(3))
        assert (run.cursor('0'), run.cursor('1')) == ('12', '21')
        feed.end('1')
        run.drain(listed(3))
    assert sorted(feed.connections[:2]) == [('0', '11', f'Token {CANARY_TOKEN}-1-0'),
                                            ('1', '21', f'Token {CANARY_TOKEN}-1-1')]
    assert [sorted(c[:2] for c in feed.connections[n:n + 2]) for n in (2, 4)] == [
        [('0', '13'), ('1', '21')], [('0', '13'), ('1', '22')]]


def test_a_first_start_asks_for_offset_zero_and_stores_start_from_the_date_header(feed,
                                                                                    pipeline):
    feed.add('0', epp(0), epp(1))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:0', '0:1'] and run.cursor() == '1'
        assert run.state.cursor(START_SCOPE) == str(START_MS)
    assert [c[1] for c in feed.connections] == ['0', '2']


def test_offset_zero_is_committed_not_reset(feed, pipeline):
    feed.add('0', epp(0))
    feed.tails['0'] = [('end',), ('end',)]
    with pipeline.run() as run:
        run.drain(listed(3))
        assert run.revisions() == ['0:0'] and run.cursor() == '0'
    assert [c[1] for c in feed.connections] == ['0', '1', '1']


def test_first_event_above_requested_warns_once(feed, pipeline, caplog):
    feed.add('0', epp(5), epp(9), epp(10))
    with pipeline.run() as run:
        run.drain(delivered(3))
        assert run.revisions() == ['0:5', '0:9', '0:10']
    assert warnings(caplog) == ['partition 0: the feed skipped offsets 0 to 4']


def test_a_repeated_offset_is_dropped_and_a_gap_is_logged_once(feed, pipeline, caplog):
    feed.add('0', epp(1), epp(1, name='again'), epp(1), epp(5), epp(5), other(7), other(7))
    with pipeline.run() as run:
        run.drain(lambda run: run.cursor() == '7')
        assert run.revisions() == ['0:1', '0:5'] and run.posted() == ['0:1', '0:5']
    assert warnings(caplog) == ['partition 0: the feed skipped offsets 0 to 0',
                                'partition 0: the feed repeated offsets up to 1, dropped']


def test_a_deferred_record_is_sent_before_any_later_record(feed, pipeline):
    feed.add('0', epp(1), epp(2), epp(3))
    with pipeline.run(200, 503) as run:
        run.drain(delivered(3))
        assert run.posted() == ['0:1', '0:2', '0:2', '0:3']
        assert run.revisions(Deferred) == ['0:2'] and run.waited == 1
        assert run.cursor() == '3'
    assert [c[1] for c in feed.connections] == ['0', '2']


def test_a_manager_outage_loses_no_event_and_keeps_the_order(tmp_path, feed):
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'))
    feed.add('0', *(epp(n) for n in range(1, 8)))
    feed.add('1', *(epp(n, name=f'b{n}') for n in range(1, 6)))
    with pipeline.run(200, 503, 503, 200, 200, 503, 200, 503, 503, 503) as run:
        run.drain(delivered(12))
        assert [r for r in run.revisions() if r[0] == '0'] == [f'0:{n}' for n in range(1, 8)]
        assert [r for r in run.revisions() if r[0] == '1'] == [f'1:{n}' for n in range(1, 6)]
        assert (run.cursor('0'), run.cursor('1')) == ('7', '5')
        assert run.waited == len(run.revisions(Deferred)) == 6
    # the committed offset never moves backward, so neither does the offset a connection asks
    for partition in ('0', '1'):
        asked = [int(c[1]) for c in feed.connections if c[0] == partition]
        assert asked == sorted(asked) and asked[0] == 0


def test_the_start_filter_holds_across_a_generation_restart(feed, pipeline, caplog):
    start = '2026-11-04T10:00:00Z'  # START_MS
    feed.add('0', epp(1, created=START_MS - 1), epp(2), epp(3, created=START_MS - 5000),
             epp(4), other(5))
    with pipeline.run(503, start=start) as run:
        run.drain(lambda run: run.cursor() == '5')
        assert run.posted() == ['0:2', '0:2', '0:4']
        assert run.state.cursor(START_SCOPE) == str(START_MS)
    assert [c[1] for c in feed.connections] == ['0', '2']
    # generation 2 read 2 to 5 again and folded 3 again
    summaries = [m for m in warnings(caplog, logging.INFO) if 'before start' in m]
    assert len(summaries) == 2 and summaries[1] == \
        'stream generation 2 ended after 4 lines: 1 before start, other types ' \
        '{"\'OtherEvent\'": 1}; its connections read 4 lines, 0 blank, 0 torn bytes'


def test_a_start_that_differs_from_the_stored_one_warns_once_and_loses(feed, pipeline, caplog):
    feed.add('0', epp(0, created=START_MS - 1), epp(1))
    for start in ('2026-11-04T10:00:00Z', '2026-11-04T09:00:00Z', 'now'):
        caplog.clear()
        lists = pipeline.streams.lists
        with pipeline.run(start=start) as run:
            run.drain(lambda run, lists=lists: run.streams.lists > lists and run.cursor() == '1')
            assert run.state.cursor(START_SCOPE) == str(START_MS)
            assert run.revisions(Delivered) == (['0:1'] if start.endswith('10:00:00Z') else [])
        assert warnings(caplog) == ([
            'stream_start = 2026-11-04T09:00:00Z differs from the stored start of '
            f'{START_MS} ms, which wins; the key is read on the first generation of a state only']
            if start.endswith('09:00:00Z') else [])


def test_an_epp_event_without_creation_time_reaches_the_forwarder_unfiltered(feed, pipeline):
    feed.add('0', epp(1, created=None), epp(2, created='text'))
    with pipeline.run() as run:
        run.drain(lambda run: run.cursor() == '2')
        # the converter needs the time, so each is a dead letter, never a silent fold
        assert run.revisions(DeadLettered) == ['0:1', '0:2'] and run.revisions() == []


def test_a_malformed_line_is_dead_lettered_without_a_revision_row(feed, pipeline):
    feed.add('0', epp(1), b'not json', b'{"metadata": {"offset": 2}, "event": 1', epp(3))
    with pipeline.run() as run:
        run.drain(lambda run: run.cursor() == '3')
        assert run.revisions() == ['0:1', '0:3']
        assert [(letter.key, letter.revision, letter.position, letter.raw)
                for letter in pipeline.dead_letters.read()] == [
            ('', keyless(1, b'not json'), '1', 'not json'),
            ('', keyless(1, b'{"metadata": {"offset": 2}, "event": 1'), '1',
             '{"metadata": {"offset": 2}, "event": 1')]
        assert run.state.revisions(['']) == {}
        assert run.state.counters() == {'delivered': 2, 'dead_lettered': 2}


class _Body:
    '''A response whose body read1 answers in the given pieces, then EOF'''
    def __init__(self, *pieces):
        self.raw, self.pieces = self, list(pieces)

    def read1(self, size, decode_content):  # pylint: disable=unused-argument
        return self.pieces.pop(0) if self.pieces else b''

    def close(self):
        pass


def test_the_reader_queues_an_over_long_line_in_pieces_it_never_holds_whole(monkeypatch):
    monkeypatch.setattr(streamssource, 'LINE_LIMIT', 10)
    gen = streamssource._Generation(1, {})
    streamssource._read(gen, '0', _Body(b'{"a":1}\n' + b'x' * 12, b'x' * 13, b'x\n{"b":2}\n'))
    items = [gen.lines.get_nowait() for _ in range(gen.lines.qsize())]
    assert items == [('0', b'{"a":1}'), ('0', b'x' * 10), ('0', b'x' * 10), ('0', b'x' * 6),
                     ('0', b'{"b":2}'), ('0', 'EOF', False, 5, 0, 0)]


class _Timed:
    '''A response whose read1 answers each (time, piece) with the clock at that time, then ends
    at end, with EOF or by raising failure'''
    def __init__(self, began, pieces, end, failure=None):
        self.raw, self.now, self.pieces = self, began, list(pieces)
        self.end, self.failure = end, failure

    def clock(self):
        return self.now

    def read1(self, size, decode_content):  # pylint: disable=unused-argument
        if self.pieces:
            self.now, piece = self.pieces.pop(0)
            return piece
        self.now = self.end
        if self.failure:
            raise self.failure
        return b''

    def close(self):
        pass


def silences(caplog) -> list:
    '''(partition, numbers) of each silences line, in order'''
    return [(match[1], json.loads(match[2])) for record in caplog.records
            if (match := re.fullmatch(r'stream generation \d+: partition (\S+) silences (\{.*\})',
                                      record.getMessage()))]


def read_timed(monkeypatch, body) -> streamssource._Generation:
    monkeypatch.setattr(streamssource, 'time', SimpleNamespace(monotonic=body.clock))
    gen = streamssource._Generation(1, {})
    streamssource._read(gen, '0', body)
    return gen


NO_GAP = {'min': None, 'max': None, 'above': {'60': 0, '300': 0}, 'buckets': {}}


def test_the_reader_logs_the_gaps_between_lines_at_their_arrival_blank_lines_apart(monkeypatch,
                                                                                   caplog):
    caplog.set_level(logging.INFO)
    gen = read_timed(monkeypatch, _Timed(100.0, [(100.5, b'{"a":1}\n\n'), (102.5, b'\n'),
                                                 (170.5, b'{"b":2}\n{"c":3}\n'),
                                                 (500.5, b'{"d":4}\n{"e"')], 530.5))
    assert gen.ends == [('0', 'EOF', False, 4, 2, 4)]
    # bucket k holds [10 ** (k / 10), 10 ** ((k + 1) / 10)) s: 2 s in 3, 68 and 70 s in 18,
    # 330 s in 25, and the gap between two lines of one read, 0 s, in -30
    assert silences(caplog) == [('0', {
        'lines': 4, 'blank': 2, 'head': 0.5, 'tail': 30.0,
        # every line: gaps of 0, 2, 68, 0 and 330 s
        'every': {'min': 0.0, 'max': 330.0, 'above': {'60': 2, '300': 1},
                  'buckets': {'-30': 2, '3': 1, '18': 1, '25': 1}},
        # the non-blank lines: gaps of 70, 0 and 330 s
        'nonblank': {'min': 0.0, 'max': 330.0, 'above': {'60': 2, '300': 1},
                     'buckets': {'-30': 1, '18': 1, '25': 1}},
        # the blank lines: 0.5 s after the start in the read of {"a":1}, then 2 s after it
        'blanks': [[0.5, 0.0], [2.5, 2.0]]})]


def test_a_connection_without_a_line_logs_one_silence_from_its_start_to_its_end(monkeypatch,
                                                                                caplog):
    caplog.set_level(logging.INFO)
    gen = read_timed(monkeypatch, _Timed(100.0, [], 4300.0,
                                         urllib3.exceptions.ReadTimeoutError(None, None, 'idle')))
    assert gen.ends == [('0', 'ReadTimeoutError', True, 0, 0, 0)]
    assert silences(caplog) == [('0', {'lines': 0, 'blank': 0, 'head': 4200.0, 'tail': None,
                                       'every': NO_GAP, 'nonblank': NO_GAP, 'blanks': []})]


def test_a_blank_line_is_timed_with_the_silence_before_it(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    read_timed(monkeypatch, _Timed(10.0, [(15.0, b'\n'), (20.0, b'{"a":1}\n'), (25.0, b'\n\n'),
                                          (90.0, b'\n')], 100.0))
    [(_, logged)] = silences(caplog)
    # the first one after the head silence, two in one read, then one after 65 s
    assert logged['blanks'] == [[5.0, 5.0], [15.0, 5.0], [15.0, 0.0], [80.0, 65.0]]


def test_a_connection_times_at_most_blank_times_blank_lines(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(streamssource, 'BLANK_TIMES', 3)
    read_timed(monkeypatch, _Timed(0.0, [(float(n), b'\n') for n in range(1, 6)], 10.0))
    [(_, logged)] = silences(caplog)
    assert (logged['blank'], logged['blanks']) == (5, [[1.0, 1.0], [2.0, 1.0], [3.0, 1.0]])


def test_a_blank_line_alone_ends_the_head_silence_but_gives_no_non_blank_gap(monkeypatch,
                                                                             caplog):
    caplog.set_level(logging.INFO)
    read_timed(monkeypatch, _Timed(0.0, [(30.0, b'\n'), (90.0, b'\n')], 100.0))
    [(_, logged)] = silences(caplog)
    assert (logged['lines'], logged['blank'], logged['head'], logged['tail']) == (0, 2, 30.0, 10.0)
    assert logged['every'] == {'min': 60.0, 'max': 60.0, 'above': {'60': 0, '300': 0},
                               'buckets': {'17': 1}}
    assert logged['nonblank'] == NO_GAP


def test_the_gap_histogram_has_a_bucket_per_tenth_of_a_decade_whatever_the_line_count():
    gaps, at, rng = streamssource._Gaps(), 0.0, random.Random(7)
    for _ in range(100_000):
        at += rng.choice((0.0, 10 ** rng.uniform(-6, 6)))
        gaps.add(at)
    # FLOOR (below 1.26 ms) to the bucket of 10 ** 6 s: 91 buckets at most, whatever the count
    assert sum(gaps.buckets.values()) == 99_999
    assert set(gaps.buckets) <= set(range(-30, 61)) and len(gaps.summary()['buckets']) <= 91
    for gap in (10 ** rng.uniform(-3, 6) for _ in range(10_000)):
        k = streamssource.bucket(gap)
        assert 10 ** (k / 10) <= gap * (1 + 1e-12) and gap < 10 ** ((k + 1) / 10) * (1 + 1e-12)
    assert streamssource.bucket(0.0) == streamssource.bucket(1e-9) == -30


def test_a_stop_writes_the_silences_of_every_connection_before_close_returns(tmp_path, feed,
                                                                            caplog):
    caplog.set_level(logging.INFO)
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'))
    feed.add('0', epp(0), b'', epp(1))
    with pipeline.run() as run:
        run.drain(delivered(2))
        time.sleep(0.3)
        run.source.close()
        logged = dict(silences(caplog))
    assert sorted(logged) == ['0', '1']
    assert (logged['0']['lines'], logged['0']['blank']) == (2, 1)
    assert logged['0']['tail'] >= 0.3
    # partition 1 sent nothing: one silence, the connection's whole life
    assert (logged['1']['lines'], logged['1']['tail'], logged['1']['every']) == (0, None, NO_GAP)
    assert logged['1']['head'] >= 0.3


def test_a_feed_without_newlines_dead_letters_its_pieces_and_halts(feed, pipeline, monkeypatch):
    monkeypatch.setattr(streamssource, 'LINE_LIMIT', 100)
    feed.tails['0'] = [(b'z' * 350, 'hold')]
    with pipeline.run() as run:
        with pytest.raises(TooManyDeadLetters):
            run.drain(lambda run: False, timeout=5)
    assert [letter.raw for letter in pipeline.dead_letters.read()] == ['z' * 100] * 3


def test_distinct_malformed_lines_at_one_cursor_both_survive_the_replay(feed, pipeline):
    feed.add('0', epp(1))
    feed.tails['0'] = [(b'first\n', 'end'), (b'second\n', 'end')]
    with pipeline.run() as run:
        run.drain(lambda run: len(pipeline.dead_letters.read()) == 2)
        letters = pipeline.dead_letters.read()
        assert [letter.raw for letter in letters] == ['first', 'second']
        assert letters[0].revision != letters[1].revision
        assert dict(run.forwarder.replay_dead_letters()) == {'dead_lettered': 2}
    assert [letter.raw for letter in pipeline.dead_letters.read()] == ['first', 'second']


def test_a_run_of_malformed_lines_halts_the_connector(feed, pipeline):
    feed.add('0', epp(1), b'x', b'y', b'z')
    with pipeline.run() as run:
        with pytest.raises(TooManyDeadLetters):
            run.drain(lambda run: False, timeout=5)
    assert [letter.raw for letter in pipeline.dead_letters.read()] == ['x', 'y', 'z']


def test_a_torn_last_line_is_read_again_and_never_dead_lettered(feed, pipeline, caplog):
    feed.add('0', epp(1), epp(2))
    torn = b'{"metadata": {"offset": 3, "eventType"'
    feed.tails['0'] = [(torn, 'end')]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:1', '0:2'] and run.cursor() == '2'
        feed.push('0', epp(3))
        run.drain(delivered(3))
        assert run.revisions() == ['0:1', '0:2', '0:3']
    assert not pipeline.dead_letters.read()
    assert [c[1] for c in feed.connections] == ['0', '3']
    assert f'ended on EOF after 2 lines, 0 blank, {len(torn)} torn bytes' \
        in ' '.join(warnings(caplog))


def test_blank_lines_are_counted_and_skipped(feed, pipeline, caplog):
    feed.add('0', epp(1), b'', b'  ', epp(2))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:1', '0:2'] and not pipeline.dead_letters.read()
    assert 'after 2 lines, 2 blank' in ' '.join(warnings(caplog))


def test_the_generation_summary_counts_the_lines_of_every_connection(tmp_path, feed, caplog):
    caplog.set_level(logging.INFO)
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'))
    feed.add('0', epp(0), b'')
    feed.add('1', epp(0, name='a'), b'', epp(1, name='b'))
    with pipeline.run() as run:
        run.drain(delivered(3))
        feed.end('0')
        run.drain(listed(2))
    assert 'partition 0 ended on EOF after 1 lines, 1 blank, 0 torn bytes' in warnings(caplog)[0]
    assert [m for m in warnings(caplog, logging.INFO) if 'generation 1 ended' in m][0].endswith(
        '; its connections read 3 lines, 2 blank, 0 torn bytes')


def test_the_generation_start_line_names_each_partition_with_its_listed_refresh_interval(
        tmp_path, feed, caplog):
    caplog.set_level(logging.INFO)
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'), interval=1234)
    feed.add('0', epp(0))
    with pipeline.run() as run:
        run.drain(delivered(1))
    assert [m for m in warnings(caplog, logging.INFO) if m.startswith('stream generation 1: ')
            and ' silences ' not in m] == [
        'stream generation 1: partition 0 from offset 0 with a refresh interval of 1234 s, '
        'partition 1 from offset 0 with a refresh interval of 1234 s']


def test_the_refresh_runs_every_nine_tenths_of_the_interval(pipeline):
    pipeline.timer.fires = 2
    with pipeline.run() as run:
        run.drain(lambda run: len(run.streams.refreshes) >= 2)
    assert run.streams.refreshes == [('0', APP_ID)] * 2
    assert pipeline.timer.waits[:3] == [1620.0, 1620.0, 1620.0]


def test_a_2xx_refresh_with_an_empty_body_is_a_success(pipeline, caplog):
    # FalconPy answers an empty 200 body with a NoContentWarning in errors
    empty = {'status_code': 200, 'headers': {}, 'body': {'errors': [
        {'code': 200, 'message': 'No content was received for this request.'}]}}
    pipeline.timer.fires = 2
    pipeline.streams.failures['refresh_active_stream'] = [empty]
    with pipeline.run() as run:
        run.drain(lambda run: len(run.streams.refreshes) >= 2)
        assert run.streams.lists == 1
    assert pipeline.timer.waits[:3] == [1620.0, 1620.0, 1620.0] and not warnings(caplog)


def test_a_transient_refresh_failure_is_tried_again_within_the_session(pipeline, caplog):
    pipeline.timer.fires = 3
    pipeline.streams.failures['refresh_active_stream'] = [503, ConnectionError('x')]
    with pipeline.run() as run:
        run.drain(lambda run: len(run.streams.refreshes) >= 3)
        assert run.streams.lists == 1
    assert pipeline.timer.waits[:4] == [1620.0, 30, 30, 1620.0]
    assert warnings(caplog) == [
        'partition 0: refresh_active_stream answered 503, tried again in 30 s',
        'partition 0: refresh_active_stream answered ConnectionError, tried again in 30 s']


def test_each_refresh_call_logs_its_partition_status_and_duration_at_info(pipeline, caplog):
    pipeline.timer.fires = 3
    pipeline.streams.failures['refresh_active_stream'] = [
        503, ConnectionError(f'https://api.example.test/?appId={APP_ID}')]
    answer = pipeline.streams.refresh_active_stream

    def slow(partition, app_id):
        time.sleep(0.05)
        return answer(partition, app_id)

    pipeline.streams.refresh_active_stream = slow
    with pipeline.run() as run:
        run.drain(lambda run: len(run.streams.refreshes) >= 3)
    calls = [message.rsplit(' in ', 1) for message in warnings(caplog, logging.INFO)
             if 'refresh_active_stream' in message]
    assert [text for text, _ in calls] == [f'partition 0: refresh_active_stream answered {why}'
                                           for why in ('503', 'ConnectionError', '200')]
    assert all(0.05 <= float(duration.removesuffix(' s')) < 1 for _, duration in calls)


@pytest.mark.parametrize('failure, why, interval', [(403, 'refresh 403', 1800),
                                                     (503, 'refresh 503', 20)],
                         ids=['other-status', 'no-time-left'])
# pylint: disable-next=too-many-arguments, too-many-positional-arguments
def test_a_failed_refresh_ends_the_generation_and_the_next_lists_again(tmp_path, feed, caplog,
                                                                       failure, why, interval):
    pipeline = Pipeline(tmp_path, feed, interval=interval)
    pipeline.timer.fires = 1
    pipeline.streams.failures['refresh_active_stream'] = [failure]
    feed.add('0', epp(1))
    with pipeline.run() as run:
        # the End of the refresh may be queued before the line, which the next generation reads
        run.drain(lambda run: run.streams.lists >= 2 and len(run.revisions()) >= 1)
        assert run.revisions() == ['0:1']
    assert [c[2] for c in feed.connections[:2]] == [f'Token {CANARY_TOKEN}-{n}-0'
                                                    for n in (1, 2)]
    assert f'partition 0 ended on {why}' in ' '.join(warnings(caplog))


def test_an_ended_feed_reconnects_with_a_new_token(feed, pipeline, caplog):
    feed.add('0', epp(1))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
    assert [c[2] for c in feed.connections] == [f'Token {CANARY_TOKEN}-{n}-0' for n in (1, 2)]
    assert 'partition 0 ended on EOF' in ' '.join(warnings(caplog))


def test_an_idle_feed_reconnects_at_info_after_the_read_timeout(feed, pipeline, caplog):
    pipeline.idle_timeout = 0.2
    feed.add('0', epp(0))
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:0']
    assert [c[1] for c in feed.connections] == ['0', '1']
    assert not warnings(caplog)
    assert 'partition 0 ended on ReadTimeoutError' in ' '.join(warnings(caplog, logging.INFO))


def test_a_401_names_an_app_id_conflict_and_backs_off(feed, pipeline, caplog):
    feed.statuses['0'] = [401, 401, 401]
    with pipeline.run() as run:
        for _ in range(3):
            assert run.cycle() == []
    assert pipeline.slept == [2, 4] and pipeline.streams.logins == 0
    assert [m for m in warnings(caplog, logging.ERROR) if '401' in m] == [
        'partition 0: the feed answered 401: another stream uses app_id, or the session token '
        'was used already'] * 3


def test_a_feed_that_only_repeats_committed_offsets_backs_off(feed, pipeline):
    with contextlib.closing(StateStore(pipeline.state_dir, 'scope')) as state:
        state.commit({scope('0'): '5'}, {})
    feed.tails['0'] = [(line(epp(5)) + b'\n', 'end')] * 4
    with pipeline.run() as run:
        run.drain(listed(4))
        assert run.cursor() == '5' and not run.outcomes
    assert pipeline.slept == [2, 4, 8]


def test_a_stop_during_the_backoff_starts_no_generation(feed, pipeline):
    pipeline.streams.failures['list_available_streams'] = [503]
    with pipeline.run() as run:
        assert run.cycle() == []
        pipeline.stop.set()
        assert run.cycle() == []
    assert pipeline.slept == [2] and run.streams.lists == 1 and not feed.connections


def test_a_feed_that_closes_at_once_backs_off_up_to_the_cap(feed, pipeline):
    feed.tails['0'] = [('end',)] * 8
    with pipeline.run() as run:
        run.drain(listed(8))
    assert pipeline.slept == [2, 4, 8, 16, 32, 60, 60]


@pytest.mark.parametrize('change, field', [
    (lambda r: r.update(dataFeedURL=r['dataFeedURL'].replace('https', 'http')),
     'https dataFeedURL'),
    (lambda r: r.pop('dataFeedURL'), 'https dataFeedURL'),
    (lambda r: r.update(sessionToken={'expiration': 'x'}), 'sessionToken.token'),
    (lambda r: r.update(sessionToken='text'), 'sessionToken.token'),
    (lambda r: r.update(refreshActiveSessionInterval=0), 'refreshActiveSessionInterval'),
    (lambda r: r.update(refreshActiveSessionInterval='1800'), 'refreshActiveSessionInterval'),
    (lambda r: r.update(refreshActiveSessionURL='https://api.example.test/other'),
     'refreshActiveSessionURL'),
], ids=['http-url', 'no-url', 'no-token', 'token-not-object', 'zero-interval',
        'text-interval', 'no-partition'])
def test_a_list_without_a_usable_resource_starts_nothing(feed, pipeline, caplog, change, field):
    good = pipeline.streams.list_available_streams(APP_ID)['body']['resources']
    bad = copy.deepcopy(good)
    change(bad[0])
    pipeline.streams.resources = good + bad
    with pipeline.run() as run:
        assert run.cycle() == []
    assert not feed.connections
    assert warnings(caplog, logging.ERROR) == [
        f'list_available_streams: a resource has no usable {field}']


@pytest.mark.parametrize('resources, message', [
    ([], 'list_available_streams listed no stream for app_id; another running stream may use it'),
    (['text'], 'list_available_streams: a resource has no usable resource'),
    ('twice', 'list_available_streams listed one partition twice'),
], ids=['empty', 'not-an-object', 'duplicate-partition'])
def test_a_list_of_no_distinct_stream_starts_nothing(feed, pipeline, caplog, resources, message):
    good = pipeline.streams.list_available_streams(APP_ID)['body']['resources']
    pipeline.streams.resources = good * 2 if resources == 'twice' else resources
    with pipeline.run() as run:
        assert run.cycle() == [] and run.cycle() == []
    assert not feed.connections and pipeline.slept == [2]
    assert warnings(caplog, logging.ERROR) == [message] * 2


def test_a_failed_list_or_a_missing_date_header_starts_nothing(feed, pipeline, caplog):
    no_date = {'status_code': 200, 'headers': {},
               'body': {'resources': pipeline.streams.list_available_streams(APP_ID)['body']
                        ['resources'], 'errors': []}}
    pipeline.streams.failures['list_available_streams'] = [429, b'not json', no_date]
    with pipeline.run() as run:
        for _ in range(3):
            assert run.cycle() == []
        assert run.state.cursor(START_SCOPE) is None
    assert not feed.connections and pipeline.slept == [2, 4]
    assert warnings(caplog, logging.ERROR) == [
        'list_available_streams answered 429: failed for appId=<app_id> at https://<host>/',
        'list_available_streams answered no JSON: ',
        'list_available_streams answered without a Date header, so stream_start = now has no '
        'time; the next generation asks again']


def test_a_403_to_the_list_stops_before_any_connection_and_stores_nothing(feed, pipeline,
                                                                          caplog):
    pipeline.streams.failures['list_available_streams'] = [403]
    with pipeline.run() as run:
        with pytest.raises(Forbidden) as refused:
            run.cycle()
        assert run.state.cursor(START_SCOPE) is None
    assert str(refused.value) == 'list_available_streams answered 403: failed for appId=<app_id> ' \
                                 'at https://<host>/; the API client needs the scope Event ' \
                                 'streams: READ'
    assert warnings(caplog, logging.ERROR) == [
        'list_available_streams answered 403: failed for appId=<app_id> at https://<host>/']
    assert not feed.connections and pipeline.slept == [] and pipeline.streams.logins == 0


def test_a_second_401_to_the_list_stops_one_backoff_after_a_new_token(feed, pipeline):
    pipeline.streams.failures['list_available_streams'] = [401, 401]
    with pipeline.run() as run:
        assert run.cycle() == []
        with pytest.raises(Forbidden, match=r'^list_available_streams answered 401 twice in a '
                                            r'row, with a new token requested in between \(the '
                                            r'token request answered 201\): failed for '
                                            r'appId=<app_id> at https://<host>/; the API client '
                                            r'needs the scope Event streams: READ$'):
            run.cycle()
    assert pipeline.slept == [2] and pipeline.streams.logins == 1 and not feed.connections


def test_a_listing_or_another_failure_between_two_list_401s_ends_the_row(feed, pipeline):
    pipeline.streams.failures['list_available_streams'] = [401]
    feed.statuses['0'] = [401]  # the feed's 401 neither counts nor ends the row
    with pipeline.run() as run:
        assert run.cycle() == [] and run.cycle() == []  # a list 401, then a list 200
        pipeline.streams.failures['list_available_streams'] = [401, 503, 401]
        for _ in range(3):
            assert run.cycle() == []
    assert pipeline.streams.logins == 3 and pipeline.slept == [2, 4, 8, 16]


def test_a_feed_403_stops_and_closes_the_partitions_already_connected(tmp_path, feed, caplog,
                                                                      monkeypatch):
    pipeline = Pipeline(tmp_path, feed, partitions=('0', '1'))
    feed.statuses['1'] = [403]
    responses, get = [], streamssource.requests.get

    def spy(*args, **kwargs):
        responses.append(get(*args, **kwargs))  # pylint: disable=missing-timeout
        return responses[-1]

    monkeypatch.setattr(streamssource.requests, 'get', spy)
    with pipeline.run() as run:
        with pytest.raises(Forbidden) as refused:
            run.cycle()
        assert run.cursor('0') is None and run.cursor('1') is None
    assert str(refused.value) == 'partition 1: the feed answered 403, unverified: no source ' \
                                 'says what a feed 403 means; the API client needs the scope ' \
                                 'Event streams: READ'
    assert 'partition 1: the feed answered 403' in warnings(caplog, logging.ERROR)
    assert [c[0] for c in feed.connections] == ['0', '1']
    assert len(responses) == 2 and all(response.raw.closed for response in responses)
    assert not [t for t in threading.enumerate() if t.name.startswith('stream-')]


@pytest.mark.parametrize('cursor', ['2026-11-04T10:00:00Z', ' 5', '+5', '\u0665', '-2', '1_0'],
                         ids=['timestamp', 'space', 'plus', 'arabic-digit', 'minus-two',
                              'underscore'])
def test_a_stored_cursor_that_is_not_an_offset_starts_nothing(feed, pipeline, caplog, cursor):
    with contextlib.closing(StateStore(pipeline.state_dir, 'scope')) as state:
        state.commit({scope('0'): cursor}, {})
    with pipeline.run() as run:
        assert run.cycle() == []
    assert not feed.connections
    assert warnings(caplog, logging.ERROR) == [
        f'partition 0: the stored cursor {cursor!r} is not an offset; store the offset of the '
        'last delivered event']


def test_a_one_letter_app_id_is_masked_without_touching_the_text_around(pipeline, caplog):
    pipeline.streams.failures['list_available_streams'] = [429]
    with pipeline.run(app_id='a') as run:
        assert run.cycle() == []
    assert warnings(caplog, logging.ERROR) == [
        'list_available_streams answered 429: failed for appId=<app_id> at https://<host>/']


def test_a_connection_refused_or_a_feed_error_logs_its_type_or_status_only(feed, pipeline,
                                                                            caplog):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        closed = sock.getsockname()[1]
    good = pipeline.streams.list_available_streams(APP_ID)['body']['resources']
    pipeline.streams.resources = copy.deepcopy(good)
    pipeline.streams.resources[0]['dataFeedURL'] = \
        f'https://127.0.0.1:{closed}/sensors/entities/datafeed/v1/0?appId={APP_ID}'
    feed.statuses['0'] = [503]
    caplog.set_level(logging.DEBUG)
    with pipeline.run() as run:
        assert run.cycle() == []
        pipeline.streams.resources = None
        assert run.cycle() == []
    assert warnings(caplog, logging.ERROR) == [
        'partition 0: the feed connection failed with ConnectionError',
        'partition 0: the feed answered 503']
    assert CANARY_TOKEN not in caplog.text


def test_close_leaves_no_thread_running_at_once(feed, pipeline):
    feed.add('0', epp(1))
    with pipeline.run() as run:
        run.drain(delivered(1))
        assert [t.name for t in threading.enumerate() if t.name.startswith('stream-')] == \
            ['stream-0-read', 'stream-0-refresh']
        started = time.monotonic()
        run.source.close()
        assert time.monotonic() - started < 2  # not the idle timeout
        assert not [t for t in threading.enumerate() if t.name.startswith('stream-')]
        assert run.cursor() == '1'


def test_close_does_not_wait_for_a_refresh_in_flight(pipeline):
    in_flight, release = threading.Event(), threading.Event()

    def slow_refresh(partition, app_id):  # pylint: disable=unused-argument
        in_flight.set()
        release.wait(5)
        return {'status_code': 200, 'headers': {}, 'body': {'errors': [], 'resources': []}}

    pipeline.streams.refresh_active_stream = slow_refresh
    pipeline.timer.fires = 1
    with pipeline.run() as run:
        run.cycle()
        assert in_flight.wait(3)
        started = time.monotonic()
        run.source.close()
        assert time.monotonic() - started < 3
    release.set()
    for thread in threading.enumerate():
        if thread.name.startswith('stream-'):
            thread.join(3)


def test_a_peer_reset_behind_a_full_queue_leaves_close_quiet(feed, pipeline, monkeypatch):
    monkeypatch.setattr(streamssource, 'QUEUE_LINES', 1)
    monkeypatch.setattr(streamssource, 'BATCH_RECORDS', 5)
    feed.add('0', *(epp(n) for n in range(1, 50)))
    feed.tails['0'] = [('hold', 'reset')]
    with pipeline.run() as run:
        run.cycle()
        time.sleep(0.3)  # the reader has read every line and is blocked in _put
        feed.end('0')
        assert feed.reset.wait(3)
        time.sleep(0.2)  # only close sees the reset socket, since the reader is not reading
        run.source.close()
        assert run.cursor() == '5'
    assert not [t for t in threading.enumerate() if t.name.startswith('stream-')]


def test_a_slow_consumer_blocks_the_reader_not_memory(feed, pipeline, monkeypatch):
    monkeypatch.setattr(streamssource, 'QUEUE_LINES', 10)
    padding = 'x' * 20000
    feed.add('0', *(other(n, kind=padding) for n in range(1, 1001)))  # 20 MB
    with pipeline.run() as run:
        run.cycle()
        time.sleep(0.5)
        assert 0 < len(feed.written) < 1000, 'the reader kept taking lines without a consumer'
        run.drain(lambda run: run.cursor() == '1000')


def test_a_thread_of_a_dropped_generation_cannot_feed_the_next(feed, pipeline, monkeypatch):
    monkeypatch.setattr(streamssource, 'QUEUE_LINES', 3)
    feed.add('0', *(epp(n) for n in range(1, 41)))
    with pipeline.run(200, 503) as run:
        run.drain(delivered(40))
        assert run.posted() == ['0:1', '0:2'] + [f'0:{n}' for n in range(2, 41)]
        assert run.cursor() == '40'
    assert [c[1] for c in feed.connections] == ['0', '2']


def test_no_token_or_feed_url_reaches_a_log_line(feed, pipeline, caplog):
    caplog.set_level(logging.DEBUG)
    pipeline.timer.fires = 1
    pipeline.streams.failures['refresh_active_stream'] = [403]
    pipeline.streams.failures['list_available_streams'] = [429]
    feed.statuses['0'] = [401]
    feed.add('0', epp(1), b'not json')
    with pipeline.run(503) as run:
        run.drain(listed(4))
    assert warnings(caplog, logging.ERROR)
    for canary in (CANARY_TOKEN, feed.url('0'), 'datafeed-actions'):
        assert canary not in caplog.text
    assert not [record for record in caplog.records
                if record.levelno >= logging.INFO and APP_ID in record.getMessage()]


def test_the_generation_summary_counts_folded_types(feed, pipeline, caplog):
    feed.add('0', other(1), other(2, kind='Another'), epp(3, created=START_MS - 1), epp(4))
    feed.tails['0'] = [('end',)]
    with pipeline.run() as run:
        run.drain(listed(2))
        assert run.revisions() == ['0:4']
    assert "ended after 4 lines: 1 before start, other types {\"'OtherEvent'\": 1, " \
           "\"'Another'\": 1}" in ' '.join(warnings(caplog, logging.INFO))


def _entries(rng, partition, events):
    '''The (offset, line) entries of one partition: keyed EPP events, other types, events before
    start, keyless EPP events, and offsetless garbage between them'''
    entries = []
    for offset in range(events):
        if rng.random() < 0.1:
            entries.append((None, b'{"no": "metadata"}'))
        if rng.random() < 0.05:
            entries.append((None, b'not json'))
        kind = rng.random()
        if kind < 0.15:
            entries.append((offset, line(other(offset))))
        elif kind < 0.2:
            entries.append((offset, line(epp(offset, created=START_MS - 1))))
        elif kind < 0.25:
            entries.append((offset, line({**epp(offset), 'event': {}})))
        else:
            entries.append((offset, line(epp(offset, name=f'{partition}-{offset}'))))
    return entries


def _served(entries, requested):
    '''The lines a connection at requested gets, as _FeedHandler serves them'''
    started = False
    for offset, data in entries:
        started = started or (offset is not None and offset >= requested)
        if started:
            yield data


@pytest.mark.parametrize('flaky, dead', [(0.0, 0.0), (0.2, 0.0), (0.2, 0.2)])
@pytest.mark.parametrize('seed', range(10))
# pylint: disable-next=too-many-locals
def test_a_committed_offset_never_passes_an_event_without_a_terminal_outcome(
        tmp_path, monkeypatch, seed, flaky, dead):
    '''Seeded runs over folds, keyless lines, EOF, crashes, Deferred and dead letters'''
    monkeypatch.setattr(streamssource, 'BATCH_SECONDS', 0.01)
    rng = random.Random(seed)
    feeds = {partition: _entries(rng, partition, 40) for partition in ('p0', 'p1')}
    generations = []
    dead_letters = DeadLetterLog(tmp_path / 'deadletter.jsonl')

    def send(record, known):  # pylint: disable=unused-argument
        roll = rng.random()
        if roll < flaky:
            return Deferred('flaky'), None, None
        if roll < flaky + dead:
            return DeadLettered('rejected', '400'), {}, None
        return Delivered(message_id(record.key, record.revision)), {}, None

    def start_generation():
        gen = streamssource._Generation(len(generations) + 1, {})
        for partition, entries in feeds.items():
            last = int(state.cursor(scope(partition)) or -1)
            gen.partitions[partition] = streamssource._Partition(partition, last)
            for data in _served(entries, last + 1):
                gen.lines.put(streamssource._Line(partition, data))
        crash = rng.random() < 0.3
        if not crash:
            for partition in feeds:
                gen.lines.put(streamssource._End(partition, 'EOF'))
        generations.append((gen, crash))
        return gen

    def wanted(partition, offset):
        '''The EPP events of a partition at or below offset: key or None when keyless'''
        for position, data in feeds[partition]:
            if position is not None and position <= offset:
                event = json.loads(data)
                metadata = event['metadata']
                if metadata['eventType'] == streamssource.EPP \
                        and metadata['eventCreationTime'] >= START_MS:
                    yield position, event['event'].get('CompositeId')

    def check():
        letters = {letter.revision for letter in dead_letters.read()}
        for partition in feeds:
            cursor = int(state.cursor(scope(partition)) or -1)
            events = list(wanted(partition, cursor))
            known = state.revisions([key for _, key in events if key])
            for offset, key in events:
                why = f'seed {seed}: {partition} cursor {cursor} passed offset {offset}'
                if key is None:
                    assert f'{partition}:{offset}' in letters, why + ' without a letter'
                else:
                    assert key in known and known[key].seen == f'{partition}:{offset}' \
                        and known[key].outcome in ('delivered', 'dead_lettered'), why

    with contextlib.closing(StateStore(tmp_path / 'state', 'scope')) as state:
        forwarder = Forwarder(None, None, None, state, dead_letters, deadletter_window=10**6,
                              deadletter_limit=10**6)
        forwarder._send = send
        source = StreamsSource(None, state, app_id=APP_ID, sleep=lambda seconds: False)
        source._start_ms = START_MS
        source._start_generation = start_generation
        ends = {partition: max(o for o, _ in entries if o is not None)
                for partition, entries in feeds.items()}
        for _ in range(500):
            batch = source.poll()
            outcomes = forwarder.process(batch)
            check()
            if source.handled(outcomes):
                gen, crash = generations[-1]
                if crash and gen.lines.empty():
                    source._gen = None  # the process died: nothing read survives
            if all(state.cursor(scope(p)) == str(end) for p, end in ends.items()):
                break
        else:
            pytest.fail(f'seed {seed}: the cursors never reached the end of the feeds')
        source.close()
        check()


def test_a_keyless_record_in_a_batch_leaves_the_state_without_its_row(feed, pipeline):
    feed.add('0', {'metadata': {'offset': 1, 'eventType': 'EppDetectionSummaryEvent'}})
    with pipeline.run() as run:
        run.drain(lambda run: run.cursor() == '1')
        [letter] = pipeline.dead_letters.read()
        assert (letter.key, letter.revision, letter.position) == ('', '0:1', '1')
        assert run.state.revisions(['']) == {} and run.revisions(Delivered) == []
