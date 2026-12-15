'''
The alerts mode source: revisions of Falcon alerts read with the Alerts API v2

Each cycle, query_alerts_v2 selects the IDs whose updated_timestamp is in [cursor, upper), sorted
ascending, and get_alerts_v2 fetches them. upper is the Date header of the previous FalconPy
response minus settle_seconds, so the host clock plays no part. FQL compares updated_timestamp at
millisecond precision and query_alerts_v2 sorts at millisecond precision, so a lower bound
covers its whole millisecond.
'''
import calendar
import datetime
import email.utils
import logging
import os
import re
import time
import urllib.parse
from typing import Callable, NamedTuple
from .crowdstrikeconverter import key_ref
from .forwarder import Deferred, Outcome, SourceRecord
from .state import Revision, StateStore

SCOPE = 'alerts'
SORT = 'updated_timestamp|asc'
CHUNK = 100  # the official FalconPy sample's get_alerts_v2 chunk
LIMIT = 10000  # the documented maximum of limit
# an ID counts as deleted when get_alerts_v2 left it out of genuine answers in MISSES cycles that
# span MISSING_FOR of Date header time, well above the indexing lag
MISSES = 3
MISSING_FOR = 600 * 10**9
BACKOFF_CAP = 60  # seconds
STALL_ERROR_INTERVAL_CAP = 3600 * 10**9
RFC3339 = re.compile(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z')
_MS = 10**6

_logger = logging.getLogger(__name__)


def epoch_ns(text) -> int | None:
    '''An RFC 3339 UTC timestamp as epoch nanoseconds, None for anything else'''
    match = RFC3339.fullmatch(text) if isinstance(text, str) else None
    if not match:
        return None
    *fields, fraction = match.groups()
    try:
        seconds = calendar.timegm(datetime.datetime(*map(int, fields)).timetuple())
    except ValueError:  # an impossible date, such as February 30
        return None
    return seconds * 10**9 + int((fraction or '').ljust(9, '0'))


def rfc3339(ns: int) -> str:
    '''Epoch nanoseconds as an RFC 3339 UTC timestamp with 9 fraction digits'''
    seconds, rest = divmod(ns, 10**9)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(seconds)) + f'.{rest:09d}Z'


def header(result: dict, name: str):
    '''A header of a FalconPy result, by case-insensitive name'''
    return next((value for key, value in result.get('headers', {}).items()
                 if key.lower() == name.lower()), None)


def date_ns(result: dict) -> int | None:
    '''The Date header of a FalconPy result as epoch nanoseconds, None when absent or invalid'''
    # parsedate_tz reads the unknown zone -0000 as UTC, parsedate_to_datetime as host time
    try:
        return email.utils.mktime_tz(email.utils.parsedate_tz(header(result, 'Date'))) * 10**9
    except (TypeError, ValueError):
        return None


def without_host(text: str) -> str:
    '''text on one line, at most 300 characters, without the API host it may name'''
    # the tenant address comes only from the environment and stays out of logs and reports
    text = re.sub(r"(https?://|host=')[^\s'\"/]+", r'\1<host>', ' '.join(text.split()))
    base_url = os.environ.get('FALCON_BASE_URL', '')
    # FalconPy prefixes https:// to a value without a scheme
    host = urllib.parse.urlsplit(base_url if '://' in base_url else f'//{base_url}').hostname
    return (re.sub(re.escape(host), '<host>', text, flags=re.I) if host else text)[:300]


def api_errors(result: dict) -> str:
    '''The error messages of a FalconPy result, without the host they may name'''
    body = result.get('body')
    errors = (body.get('errors') if isinstance(body, dict) else None) or []
    return without_host('; '.join(str(error.get('message', error) if isinstance(error, dict)
                                      else error) for error in errors))


def answer(result: dict) -> int | None:
    '''
    The status code of a genuine answer: a dict body and, for a 2xx, no errors. None for a
    failed call, such as FalconPy's 200 with errors for an empty body.
    '''
    body, status = result.get('body'), result.get('status_code')
    genuine = isinstance(body, dict) and isinstance(status, int) \
        and not (200 <= status < 300 and body.get('errors'))
    return status if genuine else None


def _ok(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


FEED = 'dataFeedURL'  # the feed connection of streams mode, the one guarded call outside FalconPy
TOKEN = 'token'  # the token request FalconPy makes when the connector builds its client
# the API scope each guarded call needs
SCOPES = {'query_alerts_v2': 'Alerts: READ', 'get_alerts_v2': 'Alerts: READ',
          'list_available_streams': 'Event streams: READ', FEED: 'Event streams: READ'}
VERDICTS = (201, 401, 403)  # token request statuses that are CrowdStrike's word on the credentials


class Forbidden(Exception):
    '''
    A refused call that no retry fixes, so the process must exit with code 4 and store nothing:
    a 401 or 403 to the first token request, a 403, or a 401 right after a 401 with a new token
    requested in between. str() is the CRITICAL text: the call, the status, the masked detail
    and, for a key of SCOPES, the scope, never a host, an appId, a token or a URL.
    '''
    def __init__(self, call: str, status: int, detail: str, token_status: int | None = None):
        '''
        Args:
            call (str): a key of SCOPES, or TOKEN
            detail (str): the masked error text, or "partition <p>" for FEED
            token_status (int | None): for a 401, the status of the token request after the
                first one
        '''
        if call == TOKEN:
            super().__init__(f'the CrowdStrike token request answered {status}: {detail}')
            return
        if call == FEED:
            text = (f'{detail}: the feed answered {status}, unverified: no source says what a '
                    f'feed {status} means')
        elif status == 401:
            text = (f'{call} answered 401 twice in a row, with a new token requested in between '
                    f'(the token request answered {token_status}): {detail}')
        else:
            text = f'{call} answered {status}: {detail}'
        super().__init__(f'{text}; the API client needs the scope {SCOPES[call]}')


class Refusals:  # pylint: disable=too-few-public-methods
    '''
    Which answer of a guarded call (SCOPES) of one FalconPy client stops the connector. A 403
    stops it at once. A 401 requests a new token, since FalconPy renews its token by its own
    clock only (falconpy 1.6.6 _auth_object/_falcon_interface.py:571-575, 603-608), and the
    next answer decides: a 401 stops it when that token request got a verdict (VERDICTS), any
    other answer ends the row. A feed answer carries the listing's session token, not the
    OAuth2 token, so its 401 neither counts nor ends the row. Main thread only.
    '''
    def __init__(self, client):
        '''
        Args:
            client: the FalconPy service class of the source, or an object with its login,
                token_status and token_fail_reason
        '''
        self._client = client
        # the token_status of the login after the previous answer's 401, None after any other
        self._relogin = None

    def check(self, call: str, status: int | None, detail: str):
        '''
        One answer of call: answer(result) for a FalconPy call, the HTTP status for FEED

        Raises:
            Forbidden: see the class
        '''
        if status == 403:
            raise Forbidden(call, status, detail)
        if call == FEED:
            return
        if status != 401:
            self._relogin = None
            return
        if self._relogin in VERDICTS:
            raise Forbidden(call, status, detail, self._relogin)
        self._client.login()  # falconpy 1.6.6 _service_class/_service_class.py:200-202
        self._relogin = self._client.token_status
        if self._relogin != 201:
            # a refused token has no time left, so it is stale (_bearer_token.py:75-77)
            _logger.error('the CrowdStrike token request answered %s: %s; FalconPy requests a '
                          'token again before the next call', self._relogin,
                          without_host(self._client.token_fail_reason or ''))


def more_to_read(batch_size: int, page_size: int, outcomes: list[Outcome],
                 cursor_moved: bool) -> bool:
    '''
    Whether the next cycle starts at once: after a full page handled to its end that moved the
    cursor, more of the window waits. A short page, a Deferred outcome (the Manager or the API
    failed) or a cursor that did not move (a stall) makes the loop wait poll_interval, so no
    failure can spin.
    '''
    return batch_size >= page_size and cursor_moved \
        and not any(isinstance(outcome, Deferred) for outcome in outcomes)


_NO_MISS = (0, 0, 0)


def _deleted(miss: tuple[int, int, int]) -> bool:
    first, last, cycles = miss
    return cycles >= MISSES and last - first >= MISSING_FOR


class _Stall(NamedTuple):
    '''A cursor that cannot leave its millisecond: bucket, and the Date times of the stall's
    start and of its next ERROR'''
    bucket: int
    since: int
    due: int


def _bucket(cursor: str) -> int:
    return epoch_ns(cursor) // _MS * _MS


class AlertsSource:  # pylint: disable=too-many-instance-attributes
    '''
    Turns the alerts of the window [cursor, upper) into SourceRecords of scope "alerts", in the
    order query_alerts_v2 returned their IDs. A record's position is the largest updated_timestamp
    from the cursor to it, so the cursor never moves backward. The run loop calls poll, then
    handled with the outcomes, and close at its end.
    '''
    # pylint: disable-next=too-many-arguments
    def __init__(self, alerts, state: StateStore, *, fql: str, start: str | None,
                 page_size: int, settle_seconds: int, stall_error_seconds: int = 900,
                 sleep: Callable[[float], object] = time.sleep):
        '''
        Args:
            alerts: a falconpy.Alerts, or an object with its query_alerts_v2 and get_alerts_v2
            state (StateStore): read for the cursor and the seen revisions; the source writes the
                cursor itself only to store the start and to leave a millisecond
            fql (str): the user filter, ANDed to the window
            start (str | None): the first cursor when the state has none, "now" or RFC 3339
            stall_error_seconds (int): Date time a stall lasts before its first ERROR, which then
                repeats every min(stall_error_seconds, STALL_ERROR_INTERVAL_CAP)
            sleep (Callable): waits the backoff after a 429
        '''
        self._alerts, self._state, self._fql, self._start = alerts, state, fql, start
        self._page_size, self._settle, self._sleep = page_size, settle_seconds * 10**9, sleep
        self._stall_error = stall_error_seconds * 10**9
        self._date = None
        self._throttled = self._backoff = 0
        # ID: Date of its first and last genuine miss, and the number of misses
        self._misses = {}
        self._stall = None
        self._before = None
        self._refusals = Refusals(alerts)

    def poll(self) -> list[SourceRecord]:
        '''
        Returns:
            list[SourceRecord]: a record for every selected ID except those taken as deleted.
                raw is None for an ID not fetched, which the Forwarder defers, and for an alert
                updated at or after upper, which changed after the query ran. Empty when
                query_alerts_v2 failed. A stall is logged, never raised.

        Raises:
            Forbidden: a call was refused for good, see Refusals; the alerts fetched in this
                poll are dropped uncommitted
        '''
        self._before = self._state.cursor(SCOPE)
        if self._date is None:
            self._call('query_alerts_v2', limit=1, **self._filter(''))
            if self._date is None:
                _logger.error('query_alerts_v2 answered without a Date header, so the window has '
                              'no upper bound; the next cycle asks again')
                return []
        upper = self._date - self._settle
        while True:
            cursor = self._cursor(upper)
            bucket = _bucket(cursor)
            if self._stall and bucket != self._stall.bucket:
                _logger.info('the cursor left the stall at %s after %d s',
                             rfc3339(self._stall.bucket), (self._date - self._stall.since) // 10**9)
                self._stall = None
            listed = self._ids(
                f"updated_timestamp:>='{cursor}'+updated_timestamp:<'{rfc3339(upper)}'",
                self._page_size)
            if listed is None:
                return []
            ids, complete = listed[0], False
            ids, seen = self._unseen(ids, bucket)
            entities, answered = self._fetch(ids)
            # a full page that cannot move the cursor's millisecond would come back every cycle
            if len(ids) + len(seen) == self._page_size \
                    and self._within_ms(entities, cursor, upper, bool(seen)):
                listed = self._bucket_ids(bucket)
                if listed is None:
                    return []
                ids, complete = listed
                ids, seen = self._unseen(ids, bucket)
                entities, answered = self._fetch(ids)
            records = self._records(ids, entities, answered, cursor, upper)
            if not (complete and self._clean(records)):
                if len(ids) == self._page_size and not records:
                    self._stalled(bucket, f'the {len(ids)} IDs of a full query_alerts_v2 page '
                                  'are taken as deleted; a larger page_size moves past them')
                return records
            # every member was listed, fetched and seen; one updated meanwhile left the millisecond
            self._state.commit({SCOPE: rfc3339(bucket + _MS)}, {})

    def handled(self, outcomes: list[Outcome]) -> bool:
        '''
        Returns:
            bool: whether the next cycle starts at once, per more_to_read. len(outcomes) is the
                batch size unless one is Deferred, and then the answer is False either way.
        '''
        return more_to_read(len(outcomes), self._page_size, outcomes,
                            self._state.cursor(SCOPE) != self._before)

    def close(self):
        '''Nothing to release'''

    def _call(self, name: str, **parameters) -> tuple[int | None, dict]:
        '''The status code of a genuine answer and its body, or None and {} for a failed call'''
        if self._backoff:
            self._sleep(self._backoff)
            self._backoff = 0
        result = getattr(self._alerts, name)(**parameters)
        # FalconPy returns the bytes of a body that is not JSON
        result = result if isinstance(result, dict) else {}
        self._date = date_ns(result) or self._date
        status = answer(result)
        if status == 429:
            self._throttled += 1
            self._backoff = min(BACKOFF_CAP, 2 ** self._throttled)
            _logger.warning('%s answered 429, the next call waits %d s', name, self._backoff)
        else:
            self._throttled = 0
            if not (_ok(status) or status == 404):
                _logger.error('%s answered %s: %s', name, result.get('status_code', 'no JSON'),
                              api_errors(result))
        self._refusals.check(name, status, api_errors(result))
        return status, result['body'] if status is not None else {}

    def _filter(self, extra: str) -> dict:
        # the parentheses stop an OR (,) of the user filter from widening the window
        fql = f'({self._fql})+{extra}' if self._fql and extra else self._fql or extra
        return {'filter': fql} if fql else {}

    def _cursor(self, upper: int) -> str:
        cursor = self._state.cursor(SCOPE)
        if cursor is None:
            cursor = rfc3339(upper) if self._start == 'now' else self._start
            # stored now, so that a restart before the first record keeps the same start
            self._state.commit({SCOPE: cursor}, {})
        return cursor

    def _ids(self, extra: str, limit: int) -> tuple[list[str], object] | None:
        '''The first IDs of the window extra and its meta.pagination.total, None when it failed'''
        status, body = self._call('query_alerts_v2', **self._filter(extra), sort=SORT, offset=0,
                                  limit=limit)
        if not _ok(status):
            return None
        return body.get('resources') or [], ((body.get('meta') or {}).get('pagination')
                                             or {}).get('total')

    def _bucket_ids(self, bucket: int) -> tuple[list[str], bool] | None:
        '''
        The IDs of the millisecond bucket from one query, since offset pages over one sort key
        need not agree, and whether they are complete: as many distinct IDs as
        meta.pagination.total. None when the query failed.
        '''
        listed = self._ids(f"updated_timestamp:>='{rfc3339(bucket)}'"
                           f"+updated_timestamp:<'{rfc3339(bucket + _MS)}'", LIMIT)
        if listed is None:
            return None
        ids, total = listed
        complete = total == len(set(ids))
        if not complete:
            self._stalled(bucket, f'{total} alerts in its millisecond, more than the {LIMIT} one '
                          'query lists' if isinstance(total, int) and total > LIMIT else
                          f'query_alerts_v2 listed {len(set(ids))} IDs in its millisecond with '
                          f'meta.pagination.total {total!r:.64}')
        return ids, complete

    def _stalled(self, bucket: int, cause: str):
        '''
        One WARNING when a stall starts in a new millisecond, then the ERROR cadence of
        stall_error_seconds in __init__. Polling goes on; only a cursor move out of the
        millisecond ends the stall, so a failed cycle in between neither resets nor extends it.
        '''
        if self._stall is None or self._stall.bucket != bucket:
            _logger.warning('the cursor is stalled at %s: %s', rfc3339(bucket), cause)
            self._stall = _Stall(bucket, self._date, self._date + self._stall_error)
            return
        if self._date >= self._stall.due:
            _logger.error('the cursor has been stalled at %s for %d s: %s. To move it by hand, '
                          'stop the connector and store a cursor at or after %s', rfc3339(bucket),
                          (self._date - self._stall.since) // 10**9, cause,
                          rfc3339(bucket + _MS))
            self._stall = self._stall._replace(
                due=self._date + min(self._stall_error, STALL_ERROR_INTERVAL_CAP))

    def _fetch(self, ids: list[str], size: int = CHUNK) -> tuple[dict[str, dict], set[str]]:
        '''
        The entities get_alerts_v2 returns, by composite_id, and the IDs it answered with a
        genuine 2xx or a 404. Fetching stops at the first other result, so the IDs after it stay
        unfetched.
        '''
        entities, answered = {}, set()
        for start in range(0, len(ids), size):
            chunk = ids[start:start + size]
            status, body = self._call('get_alerts_v2', composite_ids=chunk)
            # TODO(verify) the body of a 404, taken to hold the alerts found in resources
            found = {entity.get('composite_id'): entity for entity in body.get('resources') or []
                     if isinstance(entity, dict)}
            if status == 404 and not found and len(chunk) > 1:
                # it may mean that one alert is missing, not all of them: ask for each alone
                found, done = self._fetch(chunk, 1)
            elif _ok(status) or status == 404:
                done = set(chunk)
            else:
                break
            entities.update(found)
            answered |= done
            if done != set(chunk):
                break
        return entities, answered

    def _unseen(self, ids: list[str], bucket: int) -> tuple[list[str], set[str]]:
        '''
        While the cursor is stalled in bucket, the IDs it lists every cycle and whose seen
        revision is in bucket are not fetched again: ids without them, and them
        '''
        if self._stall is None or self._stall.bucket != bucket:
            return ids, set()
        seen = {key for key, revision in self._state.revisions(set(ids)).items()
                if (ns := epoch_ns(revision.seen)) is not None and ns // _MS * _MS == bucket}
        return [key for key in ids if key not in seen], seen

    def _within_ms(self, entities: dict[str, dict], cursor: str, upper: int,
                   seen: bool) -> bool:
        '''The latest fetched or seen revision below upper is in the cursor's millisecond'''
        times = [ns for entity in entities.values()
                 if (ns := epoch_ns(entity.get('updated_timestamp'))) is not None and ns < upper]
        if seen:
            times.append(epoch_ns(cursor))
        return bool(times) and max(times) // _MS == epoch_ns(cursor) // _MS

    def _records(self, ids: list[str], entities: dict[str, dict], answered: set[str],
                 cursor: str, upper: int) -> list[SourceRecord]:
        self._count_misses(ids, entities, answered)
        records, position = [], cursor
        for key in ids:
            entity = entities.get(key)
            if entity is None:
                if not _deleted(self._misses.get(key, _NO_MISS)):
                    # the revision is unknown, and the Forwarder defers a record without raw
                    records.append(SourceRecord(key, '', None, SCOPE, position))
                continue
            revision = entity.get('updated_timestamp')
            ns = epoch_ns(revision)
            if ns is not None and ns >= upper:
                records.append(SourceRecord(key, revision, None, SCOPE, position))
                continue
            if ns is not None and ns > epoch_ns(position):
                position = revision
            # a record with no valid updated_timestamp fails the schema and is dead-lettered
            records.append(SourceRecord(key, revision if isinstance(revision, str) else '',
                                        entity, SCOPE, position))
        return records

    def _count_misses(self, ids: list[str], entities: dict[str, dict], answered: set[str]):
        '''
        Keeps the misses of the selected IDs: a genuine 2xx or 404 that left an ID out counts
        one, a failed call neither counts nor resets. Logs each ID once, when it becomes deleted.
        '''
        misses = {}
        for key in ids:
            if key not in entities and (key in answered or key in self._misses):
                first, _, cycles = self._misses.get(key, (self._date, self._date, 0))
                misses[key] = ((first, self._date, cycles + 1) if key in answered
                               else self._misses[key])
                if _deleted(misses[key]) and not _deleted(self._misses.get(key, _NO_MISS)):
                    _logger.error('key %s missing from get_alerts_v2 for %d s over %d cycles, '
                                  'taken as deleted and skipped', key_ref(key),
                                  (self._date - first) // 10**9, cycles + 1)
        self._misses = misses

    def _clean(self, records: list[SourceRecord]) -> bool:
        '''Every record was fetched and its revision was already seen'''
        known = self._state.revisions({record.key for record in records})
        return all(record.raw is not None and
                   known.get(record.key, Revision()).seen == record.revision for record in records)
