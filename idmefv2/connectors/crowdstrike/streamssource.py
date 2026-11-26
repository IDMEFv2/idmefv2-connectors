'''
The streams mode source: EppDetectionSummaryEvent records read from Falcon Event Streams

A generation lists the streams of app_id, connects once to each partition at its committed
offset + 1 (0 without a cursor), and runs one reader and one refresh thread per partition.
Readers only split the body into lines and queue them. The main thread turns lines into
SourceRecords, with classify, and alone touches the state. A Deferred, an ended or idle reader
or a failed refresh ends the generation, and the next poll starts one from the state, so every
recovery takes the same path.
'''
import collections
import contextlib
import dataclasses
import email.utils
import hashlib
import json
import logging
import math
import queue
import re
import threading
import time
from typing import Callable, NamedTuple
import requests
import urllib3
from .alertssource import (BACKOFF_CAP, FEED, Refusals, answer, api_errors, date_ns, epoch_ns,
                           without_host)
from .crowdstrikeconverter import shown, stream_record
from .forwarder import Deferred, Outcome, SourceRecord
from .state import StateStore

APP_ID = re.compile(r'[A-Za-z0-9]{1,32}')  # falconpy _endpoint/_event_streams.py:77-83
EPP = 'EppDetectionSummaryEvent'
START_SCOPE = 'stream'  # the cursor row that holds start as epoch milliseconds
BATCH_RECORDS = 100
BATCH_SECONDS = 1.0
QUEUE_LINES = 1000  # ten batches; a full queue blocks the readers, so the socket backs up
REFRESH_FRACTION = 0.9  # FIG fig/falcon/stream.py:76, gofalcon api_streaming.go:88
REFRESH_RETRY = 30  # seconds; gofalcon retries a refresh on a network error, 429 or 5xx
# seconds a stop waits for a refresh in flight; a late one refreshes the same partition and
# app_id, which is harmless, so the daemon thread may outlive the generation
REFRESH_JOIN = 1.0
CONNECT_TIMEOUT = 10  # seconds, the connector's own choice, so a dead feed host frees the reader
# the default of stream_idle_timeout_seconds, seconds without a byte before a reader ends, FIG
# fig/falcon/stream.py:178
# TODO(verify) how often the feed of a tenant with no traffic at all sends a blank line
FEED_TIMEOUT = 60
READ_SIZE = 65536
# bytes; the connector's own bound, an EppDetectionSummaryEvent line is a few KB
LINE_LIMIT = 1 << 20
SILENCE_ABOVE = (60, 300)  # seconds; a reader counts the gaps longer than each
# a gap of s seconds falls in the histogram bucket floor(DECADE * log10(s)), so a quantile read
# from the histogram is right to within a factor 10 ** (1 / DECADE); FLOOR also holds every gap
# below 1 ms, such as the gaps between the lines of one read
DECADE, FLOOR = 10, -30
# blank lines a connection times: enough to tell a period from a silence threshold, while a
# day-long connection stays bounded
BLANK_TIMES = 100
# FIG fig/falcon/models.py:107-108
_PARTITION = re.compile(r'/sensors/entities/datafeed-actions/v1/([0-9a-zA-Z]+)\?')
_OFFSET = re.compile(r'-1|[0-9]+')  # a stored partition cursor
NO_STREAM = 'list_available_streams listed no stream for app_id; another running stream may use it'
REPEATED = 'repeated'
GAP = 'gap'
BEFORE_START = 'before_start'

_logger = logging.getLogger(__name__)


def scope(partition: str) -> str:
    '''The cursor scope of a partition'''
    return f'stream:{partition}'


@dataclasses.dataclass(frozen=True)
class _Stream:
    '''One list_available_streams resource, parsed; url and token never reach a repr'''
    partition: str
    interval: int
    url: str = dataclasses.field(repr=False)
    token: str = dataclasses.field(repr=False)


class _Line(NamedTuple):
    '''One complete, non-blank line of a partition, without its newline'''
    partition: str
    data: bytes


class _End(NamedTuple):
    '''A reader or refresh thread stopped; why is an exception type name or a status'''
    partition: str
    why: str
    idle: bool = False
    lines: int = 0
    blank: int = 0
    torn: int = 0


def bucket(seconds: float) -> int:
    '''The histogram bucket of a gap: k holds [10 ** (k / DECADE), 10 ** ((k + 1) / DECADE))'''
    return max(FLOOR, math.floor(DECADE * math.log10(seconds))) if seconds > 0 else FLOOR


@dataclasses.dataclass
class _Gaps:
    '''
    The gaps between the arrival times of a series of lines, in memory that does not grow with
    the connection: the count of lines, the first and last arrival, the shortest and longest
    gap, the count of gaps above each SILENCE_ABOVE threshold and a histogram of bucket(gap)
    '''
    count: int = 0
    first: float | None = None
    last: float | None = None
    shortest: float = math.inf
    longest: float = 0.0
    above: collections.Counter = dataclasses.field(default_factory=collections.Counter)
    buckets: collections.Counter = dataclasses.field(default_factory=collections.Counter)

    def add(self, at: float):
        '''A line arrived at at, a time.monotonic() value'''
        if self.last is None:
            self.first = at
        else:
            gap = at - self.last
            self.shortest, self.longest = min(self.shortest, gap), max(self.longest, gap)
            self.above.update(threshold for threshold in SILENCE_ABOVE if gap > threshold)
            self.buckets[bucket(gap)] += 1
        self.count += 1
        self.last = at

    def summary(self) -> dict:
        '''Numbers only, seconds to the millisecond; min and max are None without a gap'''
        gapped = bool(self.buckets)
        return {'min': round(self.shortest, 3) if gapped else None,
                'max': round(self.longest, 3) if gapped else None,
                'above': {threshold: self.above[threshold] for threshold in SILENCE_ABOVE},
                'buckets': dict(sorted(self.buckets.items()))}


@dataclasses.dataclass
class _Silences:
    '''
    The arrival times of the lines of one connection: in every (all lines) and lines (non-blank
    ones), and blanks, [seconds from the start, seconds since the line before] of the first
    BLANK_TIMES blank lines
    '''
    began: float  # time.monotonic() at the reader's start
    every: _Gaps = dataclasses.field(default_factory=_Gaps)
    lines: _Gaps = dataclasses.field(default_factory=_Gaps)
    blanks: list = dataclasses.field(default_factory=list)

    def add(self, now: float, blank: bool):
        '''A line arrived at now, a time.monotonic() value'''
        if not blank:
            self.lines.add(now)
        elif len(self.blanks) < BLANK_TIMES:  # before every.add moves every.last to now
            last = self.began if self.every.last is None else self.every.last
            self.blanks.append([round(now - self.began, 3), round(now - last, 3)])
        self.every.add(now)

    def summary(self, ended: float) -> dict:
        '''The silences line: the gaps, the silence from the start to the first line (to ended
        without one) and from the last line to ended, and the blanks'''
        head = (ended if self.every.first is None else self.every.first) - self.began
        tail = None if self.every.last is None else round(ended - self.every.last, 3)
        return {'lines': self.lines.count, 'blank': self.every.count - self.lines.count,
                'head': round(head, 3), 'tail': tail, 'every': self.every.summary(),
                'nonblank': self.lines.summary(), 'blanks': self.blanks}


@dataclasses.dataclass
class _Partition:
    '''What the main thread knows of one partition within a generation'''
    name: str
    last: int  # the largest offset taken: the committed cursor at the start, -1 without one
    warned: set = dataclasses.field(default_factory=set)


@dataclasses.dataclass
class _Generation:  # pylint: disable=too-many-instance-attributes
    '''One list call and what it started; lines holds _Line and _End items'''
    number: int
    partitions: dict
    stop: threading.Event = dataclasses.field(default_factory=threading.Event)
    lines: queue.Queue = dataclasses.field(default_factory=lambda: queue.Queue(QUEUE_LINES))
    responses: list = dataclasses.field(default_factory=list)
    readers: list = dataclasses.field(default_factory=list)
    refreshers: list = dataclasses.field(default_factory=list)
    taken: int = 0
    folded: collections.Counter = dataclasses.field(default_factory=collections.Counter)
    ended: _End | None = None
    # every reader's _End, for the summary; once stop is set, _put queues none
    ends: list = dataclasses.field(default_factory=list)


class Keep(NamedTuple):
    '''A record for the Forwarder; offset is None for a line without one'''
    record: SourceRecord
    offset: int | None


class Fold(NamedTuple):
    '''No record; the offset passes the cursor with the partition's previous record'''
    offset: int
    why: str  # the event type, or BEFORE_START


class Drop(NamedTuple):
    '''A line the cursor never passes, with the WARNING it earns once per generation'''
    why: str


# pylint: disable-next=too-many-return-statements
def classify(data: bytes, part: _Partition, start_ms: int | None) -> Keep | Fold | Drop:
    '''
    What one line of partition part becomes, with last as part holds it:
        - a JSON object without an integer metadata.offset >= 0: Keep of a keyless record,
          revision "<p>:<last>+<line digest>", position last, which the Forwarder dead-letters
          as malformed; the digest keeps two distinct lines read at one cursor apart in the
          replay, and collapses a line read again
        - offset <= last: Drop(REPEATED)
        - no non-empty string metadata.eventType, or an EppDetectionSummaryEvent without a
          non-empty string event.CompositeId: Keep of a keyless record at its offset,
          dead-lettered as malformed, so a framing change is never folded in silence
        - an event of another type, or an EppDetectionSummaryEvent whose integer
          eventCreationTime is below start_ms: Fold, so the cursor passes it without a record
        - an EppDetectionSummaryEvent: Keep of its record, revision "<p>:<offset>"
    '''
    try:
        event = json.loads(data)
    except (ValueError, RecursionError):  # a line nested deeper than the stack is malformed
        event = None
    metadata = event.get('metadata') if isinstance(event, dict) else None
    offset = metadata.get('offset') if isinstance(metadata, dict) else None
    if not _natural(offset):
        digest = hashlib.sha256(data).hexdigest()[:16]
        return Keep(SourceRecord('', f'{part.name}:{part.last}+{digest}',
                                 data.decode('utf-8', 'surrogateescape'), scope(part.name),
                                 str(part.last)), None)
    if offset <= part.last:
        return Drop(REPEATED)
    kind = metadata.get('eventType')
    if not _text(kind):
        return _keyless(event, part, offset)
    if kind != EPP:
        return Fold(offset, shown(kind))
    created = metadata.get('eventCreationTime')
    if start_ms is not None and _natural(created) and created < start_ms:
        return Fold(offset, BEFORE_START)
    detection = event.get('event')
    if not _text(detection.get('CompositeId') if isinstance(detection, dict) else None):
        return _keyless(event, part, offset)
    return Keep(SourceRecord(**stream_record(event, part.name), scope=scope(part.name),
                             position=str(offset)), offset)


def _natural(value) -> bool:
    '''An int that is not a bool, 0 or above'''
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _text(value) -> bool:
    return isinstance(value, str) and bool(value)


def _keyless(event: dict, part: _Partition, offset: int) -> Keep:
    return Keep(SourceRecord('', f'{part.name}:{offset}', event, scope(part.name), str(offset)),
                offset)


def _ok(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def _put(gen: _Generation, item: _Line | _End):
    '''Queues item unless the generation stops first'''
    while not gen.stop.is_set():
        try:
            gen.lines.put(item, timeout=1)
            return
        except queue.Full:
            pass


def _read(gen: _Generation, partition: str, response: requests.Response):
    '''
    Thread: queues complete lines until the body ends, fails, idles or gen stops. Times each
    line in _Silences when the read that brought it returns, then logs one INFO line of its
    summary.
    '''
    # one JSON object per newline-terminated line
    # TODO(verify) whether blank lines come at a period or after some seconds of silence:
    # the blanks key of the silences line times each one
    why, idle, pending = 'EOF', False, b''
    silences = _Silences(time.monotonic())
    try:
        while data := response.raw.read1(READ_SIZE, decode_content=True):
            now = time.monotonic()
            *complete, pending = (pending + data).split(b'\n')
            for line in complete:
                if line.strip():
                    silences.add(now, blank=False)
                    _put(gen, _Line(partition, line))
                else:
                    silences.add(now, blank=True)
            # a line past LINE_LIMIT goes out in LINE_LIMIT pieces, each a malformed record,
            # so memory stays bounded and a feed without newlines halts the connector
            while len(pending) > LINE_LIMIT:
                silences.add(now, blank=False)
                _put(gen, _Line(partition, pending[:LINE_LIMIT]))
                pending = pending[LINE_LIMIT:]
    except urllib3.exceptions.ReadTimeoutError:
        why, idle = 'ReadTimeoutError', True
    # the thread's top level; the text of a requests or urllib3 error holds the URL with appId
    except Exception as e:  # pylint: disable=broad-exception-caught
        why = type(e).__name__
    finally:
        ended = time.monotonic()
        # the _End must reach the queue whatever a close after a shutdown raises, or the
        # generation would never end
        with contextlib.suppress(Exception):
            response.close()
        summary = silences.summary(ended)
        # _stop joins the reader, so a stop by SIGTERM still writes this line
        _logger.info('stream generation %d: partition %s silences %s', gen.number, partition,
                     json.dumps(summary))
        # a last fragment without newline is torn: read again by the next generation
        end = _End(partition, why, idle, summary['lines'], summary['blank'], len(pending))
        gen.ends.append(end)
        _put(gen, end)


class StreamsSource:  # pylint: disable=too-many-instance-attributes
    '''
    Turns the lines of every partition into SourceRecords of scope "stream:<partition>", in the
    order the readers queued them. Same three methods as AlertsSource: poll, handled, close.
    '''
    # pylint: disable-next=too-many-arguments
    def __init__(self, streams, state: StateStore, *, app_id: str, start: str = 'now',
                 idle_timeout: float = FEED_TIMEOUT, sleep: Callable[[float], object] = time.sleep,
                 wait: Callable[[threading.Event, float], bool] = threading.Event.wait):
        '''
        Args:
            streams: a falconpy.EventStreams, or an object with its list_available_streams and
                refresh_active_stream
            state (StateStore): read for the cursors; the source commits only the start and
                offsets no record needs
            app_id (str): checked against APP_ID by the caller
            start (str): stream_start, "now" or an RFC 3339 UTC timestamp, stored once as
                epoch milliseconds under START_SCOPE; an EppDetectionSummaryEvent created
                before it is folded. A later value loses to the stored one, with one WARNING.
            idle_timeout (float): stream_idle_timeout_seconds, the read timeout of a feed
                connection
            sleep (Callable): the backoff before a generation start, stop.wait in the
                connector; a true result means the connector stops, so poll starts nothing
            wait (Callable): the refresh timer, wait(gen.stop, seconds) -> stopped
        '''
        self._streams, self._state, self._app_id, self._start = streams, state, app_id, start
        self._idle_timeout, self._sleep, self._wait = idle_timeout, sleep, wait
        self._start_ms = None
        self._gen = None
        self._number = self._failures = 0
        self._refusals = Refusals(streams)

    def poll(self) -> list[SourceRecord]:
        '''
        Returns:
            list[SourceRecord]: up to BATCH_RECORDS records taken within BATCH_SECONDS or up
                to an _End. Empty while no generation can start, after a backoff.

        Raises:
            Forbidden: the listing or a feed connection was refused for good, see Refusals; no
                connection of the attempt is left open
        '''
        if self._gen is None or self._gen.ended is not None:
            self._stop()
            if self._failures and self._sleep(min(BACKOFF_CAP, 2 ** self._failures)):
                return []  # the connector stops, so no list call and no connection
            self._gen = self._start_generation()
            if self._gen is None:
                self._failures += 1
                return []
        records, passed = self._take(self._gen)
        # safe: handled() ended the generation of any Deferred record, so none is in flight
        if passed:
            self._state.commit(passed, {})
        return records

    def handled(self, outcomes: list[Outcome]) -> bool:
        '''
        Stops the generation when an outcome is Deferred, so the next poll reads again from
        the committed offsets.

        Returns:
            bool: False after a Deferred, so the loop waits poll_interval; True otherwise,
                since poll itself waits up to BATCH_SECONDS for lines
        '''
        if any(isinstance(outcome, Deferred) for outcome in outcomes):
            self._stop()
            return False
        return True

    def close(self):
        '''Stops the generation; no reader of it runs once close returns, and a refresh in
        flight ends on its own'''
        self._stop()

    def _start_generation(self) -> _Generation | None:
        streams = self._list()
        if streams is None:
            return None
        gen = _Generation(self._number + 1, {})
        # closes the responses opened so far on a None and on Forbidden alike
        with contextlib.ExitStack() as opened:
            for stream in streams:
                last = self._last(stream.partition)
                response = None if last is None else self._connect(stream, last + 1)
                if response is None:
                    return None
                gen.responses.append(opened.enter_context(response))
                gen.partitions[stream.partition] = _Partition(stream.partition, last)
            opened.pop_all()  # every partition connected; _stop closes them from here on
        for stream, response in zip(streams, gen.responses):
            gen.readers.append(
                threading.Thread(target=_read, args=(gen, stream.partition, response),
                                 name=f'stream-{stream.partition}-read', daemon=True))
            gen.refreshers.append(
                threading.Thread(target=self._refresh, args=(gen, stream),
                                 name=f'stream-{stream.partition}-refresh', daemon=True))
        for thread in gen.readers + gen.refreshers:
            thread.start()
        self._number = gen.number
        # the interval as listed, never the URL or the token beside it
        _logger.info('stream generation %d: %s', gen.number, ', '.join(
            f'partition {stream.partition} from offset {gen.partitions[stream.partition].last + 1}'
            f' with a refresh interval of {stream.interval} s' for stream in streams))
        return gen

    def _last(self, partition: str) -> int | None:
        '''The committed offset of a partition, -1 without a cursor, None for a cursor that is
        not an offset'''
        cursor = self._state.cursor(scope(partition))
        if cursor is None:
            return -1
        if _OFFSET.fullmatch(cursor):  # int() alone takes ' 5', '+5', '1_0' and other digits
            return int(cursor)
        _logger.error('partition %s: the stored cursor %s is not an offset; store the offset '
                      'of the last delivered event', partition, shown(cursor))
        return None

    def _list(self) -> list[_Stream] | None:
        '''list_available_streams parsed at the boundary; ERROR names a field, never a value'''
        result = self._streams.list_available_streams(app_id=self._app_id)
        result = result if isinstance(result, dict) else {}
        status = answer(result)
        if not _ok(status):
            errors = self._masked(api_errors(result))
            _logger.error('list_available_streams answered %s: %s',
                          result.get('status_code', 'no JSON'), errors)
            self._refusals.check('list_available_streams', status, errors)
            return None
        self._refusals.check('list_available_streams', status, '')
        if self._start_ms is None and not self._store_start(result):
            return None
        streams = []
        for resource in result['body'].get('resources') or []:
            parsed = _parse(resource)
            if isinstance(parsed, str):
                _logger.error('list_available_streams: a resource has no usable %s', parsed)
                return None
            streams.append(parsed)
        if not streams:
            _logger.error(NO_STREAM)
            return None
        if len({stream.partition for stream in streams}) < len(streams):
            _logger.error('list_available_streams listed one partition twice')
            return None
        return streams

    def _store_start(self, result: dict) -> bool:
        '''Reads start_ms from the state, after storing start once on the first generation'''
        stored = self._state.cursor(START_SCOPE)
        if stored is None:
            if self._start == 'now':
                ns = date_ns(result)
                if ns is None:
                    _logger.error('list_available_streams answered without a Date header, so '
                                  'stream_start = now has no time; the next generation asks '
                                  'again')
                    return False
            else:
                ns = epoch_ns(self._start)
            stored = str(ns // 10**6)
            self._state.commit({START_SCOPE: stored}, {})
        elif self._start != 'now' and str(epoch_ns(self._start) // 10**6) != stored:
            _logger.warning('stream_start = %s differs from the stored start of %s ms, which '
                            'wins; the key is read on the first generation of a state only',
                            self._start, stored)
        self._start_ms = int(stored)
        return True

    def _connect(self, stream: _Stream, offset: int) -> requests.Response | None:
        '''GET dataFeedURL with &offset=<offset>, which the feed answers inclusively'''
        headers = {'Authorization': f'Token {stream.token}',
                   'Date': email.utils.formatdate(usegmt=True), 'Connection': 'Keep-Alive',
                   'Accept': 'application/json'}
        try:
            response = requests.get(stream.url, params={'offset': offset}, headers=headers,
                                    stream=True, timeout=(CONNECT_TIMEOUT, self._idle_timeout),
                                    allow_redirects=False)
        # the text holds the URL with appId
        except requests.RequestException as e:
            _logger.error('partition %s: the feed connection failed with %s', stream.partition,
                          type(e).__name__)
            return None
        if _ok(response.status_code):
            return response
        if response.status_code == 401:
            # ERROR, no generation and the backoff, as for a first 401 to the list call; the 401 may
            # also answer a session token used twice, since a token connects only once (gofalcon
            # api_streaming.go:207-208).
            # TODO(verify) whether a duplicate app_id gets the 401 that CrowdStrike documents
            _logger.error('partition %s: the feed answered 401: another stream uses app_id, or '
                          'the session token was used already', stream.partition)
        else:
            _logger.error('partition %s: the feed answered %d', stream.partition,
                          response.status_code)
            if _logger.isEnabledFor(logging.DEBUG):
                try:
                    body = response.raw.read(300, decode_content=True).decode('utf-8', 'replace')
                except (OSError, urllib3.exceptions.HTTPError) as e:
                    body = f'<{type(e).__name__}>'
                _logger.debug('partition %s: the feed body starts with %s', stream.partition,
                              self._masked(without_host(body)))
        response.close()
        # TODO(verify) what a feed 403 means: no source says, so it stops the connector as a
        # listing 403 does
        self._refusals.check(FEED, response.status_code, f'partition {stream.partition}')
        return None

    def _masked(self, text: str) -> str:
        '''text with the app_id of a query string masked; a bare one could be any letter'''
        return text.replace(f'appId={self._app_id}', 'appId=<app_id>')

    def _take(self, gen: _Generation) -> tuple[list[SourceRecord], dict[str, str]]:
        '''The records of one batch, and the offsets no record of it needs, per classify'''
        records, passed, last_index = [], {}, {}
        deadline = time.monotonic() + BATCH_SECONDS
        while len(records) < BATCH_RECORDS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                item = gen.lines.get(timeout=remaining)
            except queue.Empty:
                break
            if isinstance(item, _End):
                gen.ended = item
                _logger.log(logging.INFO if item.idle else logging.WARNING,
                            'stream generation %d: partition %s ended on %s after %d lines, %d '
                            'blank, %d torn bytes', gen.number, item.partition, item.why,
                            item.lines, item.blank, item.torn)
                break
            part = gen.partitions[item.partition]
            result = classify(item.data, part, self._start_ms)
            if isinstance(result, Drop):
                self._warn(part, REPEATED, f'partition {part.name}: the feed repeated offsets up '
                                           f'to {part.last}, dropped')
                continue
            gen.taken += 1  # a record or a fold is progress, which resets the backoff
            if result.offset is not None:
                if result.offset > part.last + 1:
                    self._warn(part, GAP, f'partition {part.name}: the feed skipped offsets '
                                          f'{part.last + 1} to {result.offset - 1}')
                part.last = result.offset
            if isinstance(result, Keep):
                last_index[part.name] = len(records)
                records.append(result.record)
                continue
            gen.folded[result.why] += 1
            if part.name in last_index:
                records[last_index[part.name]] = dataclasses.replace(
                    records[last_index[part.name]], position=str(result.offset))
            else:
                passed[scope(part.name)] = str(result.offset)
        return records, passed

    def _warn(self, part: _Partition, kind: str, message: str):
        if kind not in part.warned:
            part.warned.add(kind)
            _logger.warning(message)

    def _stop(self):
        '''Ends the generation: sockets shut, readers joined, refreshers joined for at most
        REFRESH_JOIN'''
        gen, self._gen = self._gen, None
        if gen is None:
            return
        gen.stop.set()
        for response in gen.responses:
            # a socket the peer reset (ENOTCONN), one the reader closed first (EBADF) or one
            # released at EOF; the reader then ends on its own read, so the join still holds
            with contextlib.suppress(Exception):
                response.raw.shutdown()
        for thread in gen.readers:  # the shutdown wakes each one
            thread.join()
        deadline = time.monotonic() + REFRESH_JOIN
        for thread in gen.refreshers:  # idle ones wake on stop; one in a call may run late
            thread.join(max(0.0, deadline - time.monotonic()))
        self._failures = 0 if gen.taken else self._failures + 1
        _logger.info('stream generation %d ended after %d lines: %d before start, other types '
                     '%s; its connections read %d lines, %d blank, %d torn bytes', gen.number,
                     gen.taken, gen.folded.pop(BEFORE_START, 0), dict(gen.folded),
                     *(sum(getattr(end, name) for end in gen.ends)
                       for name in ('lines', 'blank', 'torn')))

    def _refresh(self, gen: _Generation, stream: _Stream):
        '''
        Thread: refreshes the session at REFRESH_FRACTION of its interval until gen.stop. A
        refresh that fails on a network error, a 429 or a 5xx is tried again after
        REFRESH_RETRY seconds while the session has time left; any other failure queues the
        _End that ends the generation.
        '''
        due = time.monotonic() + stream.interval
        delay = REFRESH_FRACTION * stream.interval
        while not self._wait(gen.stop, delay):
            began = time.monotonic()
            status, why = self._refresh_once(stream.partition)
            _logger.info('partition %s: refresh_active_stream answered %s in %.3f s',
                         stream.partition, why, time.monotonic() - began)
            if _ok(status):
                due = time.monotonic() + stream.interval
                delay = REFRESH_FRACTION * stream.interval
            elif (status is None or status == 429 or status >= 500) \
                    and time.monotonic() + REFRESH_RETRY < due:
                _logger.warning('partition %s: refresh_active_stream answered %s, tried again '
                                'in %d s', stream.partition, why, REFRESH_RETRY)
                delay = REFRESH_RETRY
            else:
                _put(gen, _End(stream.partition, f'refresh {why}'))
                return

    def _refresh_once(self, partition: str) -> tuple[int | None, str]:
        '''The status of one refresh and its loggable cause: a status or a type name'''
        try:
            result = self._streams.refresh_active_stream(partition=partition,
                                                         app_id=self._app_id)
        # the thread's top level; a FalconPy exception text may hold the host
        except Exception as e:  # pylint: disable=broad-exception-caught
            return None, type(e).__name__
        # the status alone: FalconPy records an empty 2xx body as an error, and a refresh
        # answers no body (FIG fig/falcon/api.py:113 checks the status only)
        status = result.get('status_code') if isinstance(result, dict) else None
        return (status if isinstance(status, int) else None), str(status or 'no JSON')


def _parse(resource) -> _Stream | str:
    '''A resource as a _Stream, or the name of the field it lacks'''
    if not isinstance(resource, dict):
        return 'resource'
    url = resource.get('dataFeedURL')
    if not (isinstance(url, str) and url.startswith('https://')):
        return 'https dataFeedURL'
    session = resource.get('sessionToken')
    token = session.get('token') if isinstance(session, dict) else None
    if not (isinstance(token, str) and token):
        return 'sessionToken.token'
    interval = resource.get('refreshActiveSessionInterval')
    if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
        return 'refreshActiveSessionInterval'
    match = _PARTITION.search(str(resource.get('refreshActiveSessionURL', '')))
    if not match:
        return 'refreshActiveSessionURL'
    return _Stream(match.group(1), interval, url, token)
