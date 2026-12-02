# pylint: disable=missing-function-docstring, too-few-public-methods, redefined-outer-name
# pylint: disable=too-many-instance-attributes
'''
Tests for the alerts mode source, with a fake FalconPy Alerts object, a real state and the real
Forwarder
'''
import calendar
import contextlib
import copy
import email.utils
import itertools
import json
import logging
import re
import time
from pathlib import Path
from types import SimpleNamespace
import pytest
from .alertssource import (LIMIT, AlertsSource, Forbidden, api_errors, date_ns, epoch_ns,
                           more_to_read, rfc3339)
from .crowdstrikeconverter import CrowdStrikeConverter, Settings, key_ref, message_id
from .forwarder import Deferred, Delivered, Forwarder, Skipped, SourceRecord
from .forwarder_test import VALIDATOR, FakeManager
from .state import DeadLetterLog, StateStore

BASIC = json.loads((Path(__file__).parent / 'testdata' / 'alert-epp-basic.json')
                   .read_text(encoding='utf-8'))
NOW = calendar.timegm((2026, 11, 4, 10, 0, 0))
HOST = 'api.eu-1.example.test'


def ts(seconds, ns=0):
    '''An updated_timestamp the given seconds and nanoseconds from NOW'''
    return rfc3339((NOW + seconds) * 10**9 + ns)


def alert(name, updated):
    return {**BASIC, 'composite_id': f'{BASIC["cid"]}:ind:{name}', 'updated_timestamp': updated}


def key(name):
    return f'{BASIC["cid"]}:ind:{name}'


def _ms(text):
    return epoch_ns(text) // 10**6


class FakeAlerts:
    '''
    query_alerts_v2 and get_alerts_v2 over entities, as the Alerts API answers them: FQL compares
    updated_timestamp at millisecond precision, the sort orders milliseconds only (here the
    nanoseconds of one millisecond come in descending order), and get_alerts_v2 returns the
    entities in reverse order. failures holds the statuses the next calls of a method answer,
    None for a normal answer, or the FalconPy result itself.
    hidden holds IDs query_alerts_v2 selects and get_alerts_v2 does not return. tokens holds the
    statuses the next login calls answer, 201 when empty.
    '''
    def __init__(self, *entities):
        self.entities = {entity['composite_id']: entity for entity in entities}
        self.now = NOW
        self.calls = []
        self.failures = {'query_alerts_v2': [], 'get_alerts_v2': []}
        self.hidden = set()
        self.token_status, self.token_fail_reason = 201, None
        self.tokens, self.logins = [], 0

    def update(self, name, updated):
        self.entities[key(name)] = {**self.entities[key(name)], 'updated_timestamp': updated}

    def _result(self, status, body):
        return {'status_code': status, 'body': body,
                'headers': {'Date': email.utils.formatdate(self.now, usegmt=True)}}

    def _failure(self, name):
        status = self.failures[name].pop(0) if self.failures[name] else None
        if not isinstance(status, int):
            return status
        if status == 500:  # what FalconPy returns when the connection fails: no headers
            return {'status_code': 500, 'headers': {}, 'body': {'resources': [], 'errors': [{
                'code': 500, 'message': f"HTTPSConnectionPool(host='{HOST}', port=443): Max "
                                        "retries exceeded with url: /alerts/queries/alerts/v2"}]}}
        return self._result(status, {'resources': [], 'errors': [{'code': status,
                                                                    'message': 'failed'}]})

    def query_alerts_v2(self, **parameters):
        self.calls.append(('query_alerts_v2', parameters))
        if (failure := self._failure('query_alerts_v2')) is not None:
            return failure
        fql = parameters.get('filter', '')
        lower = re.search(r"updated_timestamp:>='([^']*)'", fql)
        upper = re.search(r"updated_timestamp:<'([^']*)'", fql)
        selected = sorted((entity for entity in self.entities.values()
                           if (not lower or _ms(entity['updated_timestamp']) >= _ms(lower[1]))
                           and (not upper or _ms(entity['updated_timestamp']) < _ms(upper[1]))),
                          key=lambda entity: (_ms(entity['updated_timestamp']),
                                              -epoch_ns(entity['updated_timestamp'])))
        offset, limit = parameters.get('offset', 0), parameters['limit']
        return self._result(200, {'resources': [entity['composite_id'] for entity in
                                                selected[offset:offset + limit]],
                                  'meta': {'pagination': {'offset': offset, 'limit': limit,
                                                          'total': len(selected)}},
                                  'errors': []})

    def get_alerts_v2(self, composite_ids):
        self.calls.append(('get_alerts_v2', composite_ids))
        if (failure := self._failure('get_alerts_v2')) is not None:
            return failure
        found = [copy.deepcopy(self.entities[i]) for i in composite_ids
                 if i in self.entities and i not in self.hidden]
        return self._result(200, {'resources': found[::-1], 'errors': []})

    def login(self):
        '''A new token request, recorded as FalconPy's ServiceClass.login records it'''
        self.logins += 1
        self.token_status = self.tokens.pop(0) if self.tokens else 201
        self.token_fail_reason = None if self.token_status == 201 else \
            f"HTTPSConnectionPool(host='{HOST}', port=443): Read timed out. (read timeout=60)"
        return {'status_code': self.token_status, 'headers': {}, 'body': {}}

    def queries(self):
        return [parameters for name, parameters in self.calls if name == 'query_alerts_v2']

    def gets(self):
        return [ids for name, ids in self.calls if name == 'get_alerts_v2']


class StubConverter:
    '''A converter that maps the key and revision only, fast enough for 10000 records'''
    def convert(self, src):
        return True, {'ID': message_id(src['key'], src['revision']), 'AltNames': [src['key']],
                      'CreateTime': src['revision']}


class Connector:
    '''One poll then one Forwarder.process per cycle, as __main__ runs them'''
    def __init__(self, state_dir, alerts, converter=None, validator=VALIDATOR, **options):
        self.alerts, self.slept = alerts, []
        self.store = StateStore(state_dir, 'scope')
        self.manager = FakeManager()
        self.forwarder = Forwarder(converter or CrowdStrikeConverter(Settings()), validator,
                                   self.manager, self.store,
                                   DeadLetterLog(state_dir / 'deadletter.jsonl'),
                                   suppress_noop=False)
        self.source = AlertsSource(alerts, self.store, **{
            'fql': "product:'epp'", 'start': ts(-3600), 'page_size': 500, 'settle_seconds': 60,
            'sleep': self.slept.append, **options})

    def cycle(self):
        records = self.source.poll()
        self.forwarder.process(records)
        return records

    def posted(self):
        '''(composite_id, updated_timestamp) of each message the Manager received'''
        return [(message['AltNames'][0], message['CreateTime']) for message in self.manager.posted]


@pytest.fixture
def connect(tmp_path):
    with contextlib.ExitStack() as stack:
        def connect(*entities, **options):
            alerts = entities[0] if isinstance(entities[0], FakeAlerts) else FakeAlerts(*entities)
            connector = Connector(tmp_path, alerts, **options)
            stack.callback(connector.store.close)
            return connector
        yield connect


def test_the_window_runs_from_the_cursor_to_the_previous_date_header_minus_settle(connect):
    connector = connect(alert('a', ts(-120)))
    connector.cycle()
    connector.alerts.now += 30
    connector.cycle()
    connector.cycle()
    assert connector.alerts.queries() == [
        {'filter': "product:'epp'", 'limit': 1},
        {'filter': f"(product:'epp')+updated_timestamp:>='{ts(-3600)}'"
                   f"+updated_timestamp:<'{ts(-60)}'",
         'sort': 'updated_timestamp|asc', 'offset': 0, 'limit': 500},
        {'filter': f"(product:'epp')+updated_timestamp:>='{ts(-120)}'"
                   f"+updated_timestamp:<'{ts(-60)}'",
         'sort': 'updated_timestamp|asc', 'offset': 0, 'limit': 500},
        {'filter': f"(product:'epp')+updated_timestamp:>='{ts(-120)}'"
                   f"+updated_timestamp:<'{ts(-30)}'",
         'sort': 'updated_timestamp|asc', 'offset': 0, 'limit': 500},
    ]
    assert connector.posted() == [(key('a'), ts(-120))]


def test_each_cycle_restarts_at_offset_0_from_the_committed_cursor(connect):
    connector = connect(*(alert(name, ts(-300 + n)) for n, name in enumerate('abcde')),
                        page_size=2)
    for _ in range(4):
        connector.cycle()
    assert [(q['offset'], q['filter'].split("'")[3]) for q in connector.alerts.queries()[1:]] \
        == [(0, ts(-3600)), (0, ts(-299)), (0, ts(-298)), (0, ts(-297))]
    assert connector.posted() == [(key(name), ts(-300 + n)) for n, name in enumerate('abcde')]


def test_records_follow_the_query_order_and_ids_go_to_get_in_chunks_of_100(connect):
    connector = connect(*(alert(f'{n:03}', ts(-1000 + n)) for n in range(250)))
    records = connector.cycle()
    assert [record.key for record in records] == [key(f'{n:03}') for n in range(250)]
    assert [len(ids) for ids in connector.alerts.gets()] == [100, 100, 50]
    assert connector.posted() == [(key(f'{n:03}'), ts(-1000 + n)) for n in range(250)]


class _OffsetZero(FakeAlerts):
    '''Refuses a query with an offset or a limit the API does not document'''
    def query_alerts_v2(self, **parameters):
        assert parameters.get('offset', 0) == 0 and parameters['limit'] <= LIMIT, parameters
        return super().query_alerts_v2(**parameters)


def test_a_window_of_more_than_10000_alerts_drains_from_offset_0(connect):
    many = [{'composite_id': f'id{n}', 'updated_timestamp': ts(-3000 + n // 4, n % 4)}
            for n in range(10001)]
    connector = connect(_OffsetZero(*many), page_size=2500, converter=StubConverter(),
                        validator=SimpleNamespace(errors=lambda message: []))
    for _ in range(6):
        connector.cycle()
    assert sorted(connector.posted()) == sorted((e['composite_id'], e['updated_timestamp'])
                                                for e in many)
    assert connector.store.cursor('alerts') == many[-1]['updated_timestamp']
    assert [len(q) for q in connector.alerts.gets()[:3]] == [100, 100, 100]


def test_the_cursor_never_moves_back_inside_a_millisecond(connect):
    late, early = ts(-120, 900_000), ts(-120, 100_000)
    connector = connect(alert('late', late), alert('early', early))
    records = connector.cycle()
    assert [record.key for record in records] == [key('late'), key('early')]
    assert [record.position for record in records] == [late, late]
    assert connector.store.cursor('alerts') == late
    connector.alerts.update('early', ts(-100))
    connector.alerts.now += 30
    connector.cycle()
    assert connector.posted() == [(key('late'), late), (key('early'), early),
                                  (key('early'), ts(-100))]


class _UpdatedWhileListed(FakeAlerts):
    '''Updates member a5 when the millisecond is first listed'''
    def query_alerts_v2(self, **parameters):
        if parameters['limit'] == 10000 and self.entities[key('a5')]['updated_timestamp'] \
                != ts(-10):
            self.update('a5', ts(-10))
        return super().query_alerts_v2(**parameters)


def test_a_millisecond_fuller_than_a_page_is_listed_until_a_pass_finds_nothing_new(connect):
    bucket = [alert(f'a{n}', ts(-300, n)) for n in range(7)]
    connector = connect(_UpdatedWhileListed(*bucket, alert('after', ts(-200))), page_size=3)
    for _ in range(4):
        connector.cycle()
    # the first page, then a listing of the millisecond, out of which a5 moved, that finds a3 to
    # a0, then a clean listing, after which the cursor leaves the millisecond
    assert connector.posted() == [(key(f'a{n}'), ts(-300, n)) for n in (6, 5, 4, 3, 2, 1, 0)] \
        + [(key('after'), ts(-200))]
    assert connector.store.cursor('alerts') == ts(-200)
    assert [(q['offset'], q['limit']) for q in connector.alerts.queries()
            if q['limit'] == 10000] == [(0, 10000)] * 2
    connector.alerts.now += 120
    connector.cycle()
    connector.cycle()
    [update] = connector.manager.posted[8:]
    assert (update['CreateTime'], update['PredID']) == (ts(-10), [message_id(key('a5'),
                                                                             ts(-300, 5))])


class _TwoReplicas(FakeAlerts):
    '''
    Queries alternate between two replicas that order the members of a millisecond in reverse of
    each other, which the sort allows
    '''
    def __init__(self, *entities):
        super().__init__(*entities)
        self.replicas = itertools.cycle([False, True])

    def query_alerts_v2(self, **parameters):
        result = super().query_alerts_v2(**{**parameters, 'offset': 0, 'limit': 10**6})
        ids = result['body']['resources']
        if next(self.replicas):
            ids = [i for _, same in itertools.groupby(
                ids, key=lambda i: _ms(self.entities[i]['updated_timestamp']))
                   for i in reversed(list(same))]
        offset, limit = parameters.get('offset', 0), parameters['limit']
        result['body']['resources'] = ids[offset:offset + limit]
        return result


def test_a_millisecond_is_left_only_after_every_member_was_delivered(connect):
    bucket = [alert(f'm{n}', ts(-300, n)) for n in range(7)]
    connector = connect(_TwoReplicas(*bucket, alert('after', ts(-200))), page_size=3)
    for _ in range(6):
        connector.cycle()
        connector.alerts.now += 30
    assert sorted(connector.posted()) == sorted([(key(f'm{n}'), ts(-300, n)) for n in range(7)]
                                                + [(key('after'), ts(-200))])


class _Incomplete(FakeAlerts):
    '''Lists a millisecond with meta.pagination.total changed by change'''
    def __init__(self, change, *entities):
        super().__init__(*entities)
        self.change = change

    def query_alerts_v2(self, **parameters):
        result = super().query_alerts_v2(**parameters)
        if parameters['limit'] == 10000:
            self.change(result['body'])
        return result


@pytest.mark.parametrize('change', [lambda body: body.pop('meta'),
                                    lambda body: body['meta']['pagination'].update(total=8)],
                         ids=['no-total', 'other-total'])
def test_a_millisecond_listed_short_of_its_total_is_delivered_but_not_left(connect, caplog,
                                                                            change):
    bucket = [alert(f'a{n}', ts(-300, n)) for n in range(7)]
    connector = connect(_Incomplete(change, *bucket, alert('after', ts(-200))), page_size=3)
    for _ in range(4):
        connector.cycle()
    assert sorted(connector.posted()) == sorted((key(f'a{n}'), ts(-300, n)) for n in range(7))
    assert connector.store.cursor('alerts') == ts(-300, 6)
    assert len([message for message in errors(caplog, logging.WARNING)
                if 'meta.pagination.total' in message]) == 1


def over_full_millisecond(connect, **options):
    '''A connector whose cycle is a poll alone, since 10000 conversions per cycle would be slow'''
    bucket = ts(-300)
    connector = connect(*({'composite_id': f'id{n}', 'updated_timestamp': bucket}
                          for n in range(10001)), start=bucket, page_size=5000, **options)
    connector.cycle = connector.source.poll
    return connector


def test_a_millisecond_of_more_than_10000_alerts_delivers_what_one_query_lists_and_stalls(
        connect, caplog):
    connector = over_full_millisecond(connect)
    records = connector.source.poll()
    assert len(records) == 10000 and all(record.raw is not None for record in records)
    assert [(q['offset'], q['limit']) for q in connector.alerts.queries()[2:]] == [(0, 10000)]
    assert connector.store.cursor('alerts') == ts(-300)
    assert stall_lines(caplog) == [('WARNING', f'the cursor is stalled at {ts(-300)}: 10001 '
                                    'alerts in its millisecond, more than the 10000 one query '
                                    'lists')]


def test_a_second_stalled_cycle_fetches_only_the_members_not_yet_seen(connect):
    bucket = ts(-300)
    connector = connect(*({'composite_id': f'id{n}', 'updated_timestamp': bucket}
                          for n in range(10001)), start=bucket, page_size=500,
                        converter=StubConverter(),
                        validator=SimpleNamespace(errors=lambda message: []))
    connector.cycle()
    assert len(connector.posted()) == 10000
    del connector.alerts.entities['id0']
    connector.alerts.now += 30
    before = len(connector.alerts.calls)
    connector.cycle()
    assert [(name, arg['limit'] if name == 'query_alerts_v2' else arg)
            for name, arg in connector.alerts.calls[before:]] == [
        ('query_alerts_v2', 500), ('query_alerts_v2', LIMIT), ('get_alerts_v2', ['id10000'])]
    assert connector.posted()[-1] == ('id10000', bucket)
    assert connector.store.cursor('alerts') == bucket


def stall_lines(caplog):
    return [(r.levelname, r.getMessage()) for r in caplog.records if 'stall' in r.getMessage()]


def short_total(connect, **options):
    bucket = [alert(f'a{n}', ts(-300, n)) for n in range(7)]
    fake = _Incomplete(lambda body: body['meta']['pagination'].update(total=8), *bucket,
                       alert('after', ts(-200)))
    return connect(fake, page_size=3, **options)


def deleted_page(connect, **options):
    connector = connect(alert('g1', ts(-300)), alert('g2', ts(-200)), alert('b', ts(-100)),
                        page_size=2, **options)
    connector.alerts.hidden |= {key('g1'), key('g2')}
    return connector


def errors_at(connector, caplog, offsets):
    '''The offsets, in seconds after the cycle that started the stall, of the cycles that logged
    an ERROR'''
    start = connector.alerts.now
    while not stall_lines(caplog):
        connector.cycle()
        connector.alerts.now += 300
        assert connector.alerts.now - start < 3000, 'the stall starts'
    assert [level for level, _ in stall_lines(caplog)] == ['WARNING']
    start = connector.alerts.now - 300
    logged = []
    for offset in offsets:
        connector.alerts.now = start + offset
        before = len(caplog.records)
        connector.cycle()
        if any(r.levelno == logging.ERROR and 'stall' in r.getMessage()
               for r in caplog.records[before:]):
            logged.append(offset)
    return logged


@pytest.mark.parametrize('prepare, cursor', [
    (over_full_millisecond, ts(-300)), (short_total, ts(-300, 6)), (deleted_page, ts(-3600))
], ids=['over-10000', 'short-total', 'deleted-page'])
@pytest.mark.parametrize('stall_error_seconds, offsets, logged', [
    (120, [60, 119, 120, 200, 240, 250, 360], [120, 240, 360]),
    (7200, [3600, 7199, 7200, 10799, 10800], [7200, 10800]),
], ids=['every-120', 'capped-at-3600'])
# pylint: disable-next=too-many-arguments, too-many-positional-arguments
def test_a_stall_logs_a_warning_then_an_error_each_stall_error_seconds(connect, caplog, prepare,
                                                                       cursor,
                                                                       stall_error_seconds,
                                                                       offsets, logged):
    connector = prepare(connect, stall_error_seconds=stall_error_seconds)
    assert errors_at(connector, caplog, offsets) == logged
    assert len(stall_lines(caplog)) == 1 + len(logged)
    assert all(f'for {offset} s' in line for offset, (_, line)
               in zip(logged, stall_lines(caplog)[1:]))
    assert connector.store.cursor('alerts') == cursor


def test_a_failed_cycle_during_a_stall_does_not_restart_its_clock(connect, caplog):
    connector = over_full_millisecond(connect, stall_error_seconds=120)
    connector.alerts.failures['query_alerts_v2'] = [None, None, 500]
    assert errors_at(connector, caplog, [60, 120]) == [120]


def test_a_cursor_move_ends_the_stall_with_one_info(connect, caplog):
    caplog.set_level(logging.INFO)
    connector = short_total(connect, stall_error_seconds=120)
    assert errors_at(connector, caplog, [120]) == [120]
    connector.alerts.change = lambda body: None
    connector.alerts.now += 100
    connector.cycle()
    connector.cycle()
    assert stall_lines(caplog)[2:] == [
        ('INFO', f'the cursor left the stall at {ts(-300)} after 220 s')]
    assert connector.store.cursor('alerts') == ts(-200)


class _Racing(FakeAlerts):
    '''Updates a between the query and the get'''
    def get_alerts_v2(self, composite_ids):
        if self.entities[key('a')]['updated_timestamp'] == ts(-200):
            self.update('a', ts(-30))
        return super().get_alerts_v2(composite_ids)


def test_an_alert_updated_after_the_query_is_deferred_until_the_window_reaches_it(connect):
    connector = connect(_Racing(alert('a', ts(-200)), alert('b', ts(-100))))
    [raced, later] = connector.cycle()
    assert (raced.revision, raced.raw, later.raw is not None) == (ts(-30), None, True)
    assert not connector.posted() and connector.store.cursor('alerts') == ts(-3600)
    connector.alerts.now += 60
    connector.cycle()
    connector.cycle()
    assert connector.posted() == [(key('b'), ts(-100)), (key('a'), ts(-30))]


def errors(caplog, level=logging.ERROR):
    return [record.getMessage() for record in caplog.records if record.levelno == level]


def test_an_id_missing_from_get_for_600_s_over_3_cycles_is_skipped_with_one_error(connect,
                                                                                  caplog):
    connector = connect(alert('a', ts(-300)), alert('gone', ts(-200)))
    connector.alerts.hidden.add(key('gone'))
    missing = SourceRecord(key('gone'), '', None, 'alerts', ts(-300))
    # misses 299 s apart, then a failed get 2 s later, which neither counts nor resets
    for step in (299, 299, 2):
        assert connector.cycle()[-1] == missing
        connector.alerts.now += step
    connector.alerts.failures['get_alerts_v2'] = [503]
    assert connector.cycle()[-1].raw is None
    for _ in range(3):
        assert [record.key for record in connector.cycle()] == [key('a')]
    assert [message for message in errors(caplog) if 'deleted' in message] == [
        f'key {key_ref(key("gone"))} missing from get_alerts_v2 for 600 s over 4 cycles, taken '
        'as deleted and skipped']
    assert key('gone') not in caplog.text
    assert connector.posted() == [(key('a'), ts(-300))]


NO_CONTENT = {'status_code': 200, 'headers': {}, 'body': {
    'errors': [{'message': 'No content was received for this request.'}], 'resources': []}}


# what FalconPy 1.6.6 returns for an empty JSON body, an empty body without Content-Type and an
# HTML body
@pytest.mark.parametrize('failed', [NO_CONTENT, b'', b'<html>oops</html>'],
                         ids=['no-content', 'empty', 'html'])
def test_a_get_answer_that_is_not_genuine_defers_and_counts_no_miss(connect, caplog, failed):
    connector = connect(alert('a', ts(-300)), alert('b', ts(-100)))
    connector.alerts.failures['get_alerts_v2'] = [failed] * 4
    for _ in range(4):
        assert [record.raw for record in connector.cycle()] == [None, None]
        connector.alerts.now += 300
    connector.cycle()
    assert connector.posted() == [(key('a'), ts(-300)), (key('b'), ts(-100))]
    assert 'deleted' not in caplog.text


def test_a_full_page_of_ids_taken_as_deleted_stalls_the_cursor(connect, caplog):
    connector = deleted_page(connect)
    for _ in range(6):
        connector.cycle()
        connector.alerts.now += 300
    assert not connector.posted()
    assert stall_lines(caplog) == [
        ('WARNING', f'the cursor is stalled at {ts(-3600)}: the 2 IDs of a full query_alerts_v2 '
                    'page are taken as deleted; a larger page_size moves past them'),
        ('ERROR', f'the cursor has been stalled at {ts(-3600)} for 900 s: the 2 IDs of a full '
                  'query_alerts_v2 page are taken as deleted; a larger page_size moves past them. '
                  f'To move it by hand, stop the connector and store a cursor at or after '
                  f'{ts(-3600, 10**6)}')]


class _NotFoundBody(FakeAlerts):
    '''
    Answers 404 with the alerts found in resources and one errors entry when a requested alert
    is missing: a synthetic body, TODO(verify) against a tenant (alertssource._fetch)
    '''
    def get_alerts_v2(self, composite_ids):
        result = super().get_alerts_v2(composite_ids)
        if self.hidden & set(composite_ids):
            return self._result(404, {**result['body'],
                                      'errors': [{'code': 404, 'message': 'not found'}]})
        return result


def test_a_404_naming_the_alerts_found_delivers_them_and_defers_the_missing_one(connect):
    connector = connect(_NotFoundBody(alert('a', ts(-300)), alert('gone', ts(-200)),
                                      alert('b', ts(-100))))
    connector.alerts.hidden.add(key('gone'))
    records = connector.cycle()
    assert connector.alerts.gets() == [[key('a'), key('gone'), key('b')]]
    assert [record.raw is None for record in records] == [False, True, False]
    assert connector.posted() == [(key('a'), ts(-300))]


class _AllOrNothing(FakeAlerts):
    '''Answers 404 with no entity when any requested alert is missing'''
    def get_alerts_v2(self, composite_ids):
        if self.hidden & set(composite_ids):
            self.calls.append(('get_alerts_v2', composite_ids))
            return self._result(404, {'resources': [], 'errors': [{'code': 404,
                                                                    'message': 'not found'}]})
        return super().get_alerts_v2(composite_ids)


def test_a_404_naming_no_alert_is_asked_again_one_id_at_a_time(connect):
    connector = connect(_AllOrNothing(alert('a', ts(-300)), alert('gone', ts(-200)),
                                      alert('b', ts(-100))))
    connector.alerts.hidden.add(key('gone'))
    records = connector.cycle()
    assert connector.alerts.gets() == [[key('a'), key('gone'), key('b')], [key('a')],
                                       [key('gone')], [key('b')]]
    assert [record.raw is None for record in records] == [False, True, False]


def test_a_failed_query_gives_no_record_and_logs_no_host(connect, caplog):
    connector = connect(alert('a', ts(-100)))
    connector.alerts.failures['query_alerts_v2'] = [500, None, 500]
    assert connector.cycle() == [] and connector.cycle() == []
    assert 'query_alerts_v2 answered 500' in caplog.text and HOST not in caplog.text
    connector.cycle()
    assert connector.posted() == [(key('a'), ts(-100))]


def test_a_failed_get_defers_its_chunk_and_fetches_no_later_one(connect):
    connector = connect(*(alert(f'{n:03}', ts(-1000 + n)) for n in range(250)))
    connector.alerts.failures['get_alerts_v2'] = [None, 500]
    records = connector.source.poll()
    assert [len(ids) for ids in connector.alerts.gets()] == [100, 100]
    assert [record.raw is None for record in records] == [False] * 100 + [True] * 150


def test_a_429_waits_a_growing_bounded_backoff_before_the_next_call(connect, caplog):
    connector = connect(alert('a', ts(-100)))
    connector.alerts.failures['query_alerts_v2'] = [429] * 7
    for _ in range(6):
        assert connector.cycle() == []
    connector.cycle()
    assert connector.slept == [2, 4, 8, 16, 32, 60, 60]
    assert connector.posted() == [(key('a'), ts(-100))]
    connector.cycle()
    assert connector.slept == [2, 4, 8, 16, 32, 60, 60]
    assert 'query_alerts_v2 answered 429, the next call waits 60 s' in caplog.text


@pytest.mark.parametrize('call, failures, cursor', [
    ('query_alerts_v2', [403], None),
    ('query_alerts_v2', [None, 403], ts(-3600)),
    ('get_alerts_v2', [None, 403], ts(-3600)),
], ids=['date-probe', 'window-query', 'second-get-chunk'])
def test_a_403_to_any_alerts_call_stops_with_its_scope_and_commits_nothing(connect, caplog, call,
                                                                           failures, cursor):
    connector = connect(*(alert(f'{n:03}', ts(-1000 + n)) for n in range(150)))
    connector.alerts.failures[call] = failures
    with pytest.raises(Forbidden) as refused:
        connector.cycle()
    assert str(refused.value) == f'{call} answered 403: failed; the API client needs the scope ' \
                                 'Alerts: READ'
    assert errors(caplog) == [f'{call} answered 403: failed']
    assert not connector.posted() and connector.store.cursor('alerts') == cursor
    assert connector.alerts.logins == 0


@pytest.mark.parametrize('token', [201, 401, 403])
def test_a_second_401_in_a_row_stops_once_a_new_token_got_a_verdict(connect, caplog, token):
    connector = connect(alert('a', ts(-100)))
    connector.alerts.failures['query_alerts_v2'] = [401, 401]
    connector.alerts.tokens = [token]
    # the Date probe, then the window query of the same cycle
    with pytest.raises(Forbidden) as refused:
        connector.cycle()
    assert str(refused.value) == (
        'query_alerts_v2 answered 401 twice in a row, with a new token requested in between '
        f'(the token request answered {token}): failed; the API client needs the scope '
        'Alerts: READ')
    assert connector.alerts.logins == 1
    assert [line for line in errors(caplog) if line.startswith('query_alerts_v2')] \
        == ['query_alerts_v2 answered 401: failed'] * 2


def test_any_other_answer_between_two_401s_ends_the_row(connect):
    connector = connect(alert('a', ts(-100)))
    connector.alerts.failures['query_alerts_v2'] = [401, None, 401, 429, 401, 500, 401]
    for _ in range(6):
        connector.cycle()
    assert connector.alerts.logins == 4
    assert connector.posted() == [(key('a'), ts(-100))]


@pytest.mark.parametrize('token', [429, 500])
def test_a_token_request_without_a_verdict_logs_an_error_and_stops_nothing(connect, caplog,
                                                                            token):
    connector = connect(alert('a', ts(-100)))
    connector.alerts.failures['query_alerts_v2'] = [401, 401]
    connector.alerts.tokens = [token]
    assert connector.cycle() == []
    assert connector.alerts.logins == 2
    assert errors(caplog) == [
        'query_alerts_v2 answered 401: failed',
        f"the CrowdStrike token request answered {token}: HTTPSConnectionPool(host='<host>', "
        'port=443): Read timed out. (read timeout=60); FalconPy requests a token again before '
        'the next call',
        'query_alerts_v2 answered 401: failed']
    assert HOST not in caplog.text
    connector.alerts.failures['query_alerts_v2'] = [401]
    with pytest.raises(Forbidden, match=r'\(the token request answered 201\)'):
        connector.cycle()


def test_start_now_is_the_first_date_header_minus_settle_and_survives_a_restart(tmp_path):
    alerts = FakeAlerts(alert('a', ts(-100)))
    with contextlib.closing(StateStore(tmp_path, 'scope')) as store:
        source = AlertsSource(alerts, store, fql='', start='now', page_size=500,
                              settle_seconds=60)
        assert not source.poll()
        assert store.cursor('alerts') == ts(-60)
    alerts.now += 600
    with contextlib.closing(StateStore(tmp_path, 'scope')) as store:
        AlertsSource(alerts, store, fql='', start='now', page_size=500, settle_seconds=60).poll()
        assert store.cursor('alerts') == ts(-60)
    assert alerts.queries()[0] == {'limit': 1}


CANARY_HOST = 'tenant-canary.example.test'
# what FalconPy 1.6.6 returns for a host that does not resolve, and two other connection errors
CONNECTION_ERRORS = [
    f"HTTPSConnectionPool(host='{CANARY_HOST}', port=443): Max retries exceeded with url: "
    f"/alerts/queries/alerts/v2?limit=1 (Caused by NameResolutionError(\"HTTPSConnection(host="
    f"'{CANARY_HOST}', port=443): Failed to resolve '{CANARY_HOST}' ([Errno -2] Name or service "
    "not known)\"))",
    f'HTTPSConnectionPool(host="{CANARY_HOST}", port=443): Read timed out. (read timeout=60)',
    f"Hostname mismatch, certificate is not valid for '{CANARY_HOST}'.",
]


@pytest.mark.parametrize('base_url', [f'https://{CANARY_HOST}/', CANARY_HOST.upper(),
                                      f'{CANARY_HOST}:443'], ids=['url', 'host', 'host-port'])
@pytest.mark.parametrize('message', CONNECTION_ERRORS, ids=['dns', 'timeout', 'certificate'])
def test_api_errors_mask_the_host_of_falcon_base_url(monkeypatch, base_url, message):
    monkeypatch.setenv('FALCON_BASE_URL', base_url)
    text = api_errors({'status_code': 500, 'body': {'errors': [{'message': message}]}})
    assert '<host>' in text and 'canary' not in text.lower()


def test_a_date_header_with_the_unknown_zone_minus_0000_is_utc(monkeypatch):
    monkeypatch.setenv('TZ', 'UTC-2')  # a host 2 hours east of UTC
    time.tzset()
    try:
        date = email.utils.formatdate(NOW, usegmt=True).replace('GMT', '-0000')
        assert date_ns({'headers': {'Date': date}}) == NOW * 10**9
    finally:
        monkeypatch.undo()
        time.tzset()


class _NoDate(FakeAlerts):
    '''Answers without a Date header'''
    def _result(self, status, body):
        return {**super()._result(status, body), 'headers': {}}


def test_an_answer_without_a_date_header_gives_no_record_and_logs_an_error(connect, caplog):
    connector = connect(_NoDate(alert('a', ts(-100))))
    assert connector.cycle() == []
    assert [record.levelno for record in caplog.records] == [logging.ERROR]
    assert 'Date header' in caplog.text


@pytest.mark.parametrize('text', ['2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z',
                                  '2026-11-04T24:00:00Z'])
def test_an_impossible_date_is_no_timestamp(text):
    assert epoch_ns(text) is None


DELIVERED, SEEN, DEFERRED = Delivered('id'), Skipped('seen'), Deferred('HTTP 503')


@pytest.mark.parametrize('batch_size, page_size, outcomes, moved, expected', [
    (10, 10, [DELIVERED] * 10, True, True),
    (12, 10, [DELIVERED] * 2 + [SEEN] * 10, True, True),
    (9, 10, [DELIVERED] * 9, True, False),
    (10, 10, [DELIVERED] * 9 + [DEFERRED], True, False),
    (10, 10, [DEFERRED], False, False),
    (10, 10, [SEEN] * 10, False, False),
    (0, 10, [], False, False),
], ids=['full-page', 'listed-millisecond', 'short-page', 'deferred', 'all-deferred',
        'stalled', 'empty'])
def test_the_next_cycle_starts_at_once_only_after_a_full_page_that_moved_the_cursor(
        batch_size, page_size, outcomes, moved, expected):
    assert more_to_read(batch_size, page_size, outcomes, moved) == expected
