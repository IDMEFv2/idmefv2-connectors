# pylint: disable=missing-function-docstring, missing-class-docstring, too-few-public-methods
'''
Tests for the read-only tenant probe, with a fake FalconPy Alerts object
'''
import copy
import json
from pathlib import Path
import pytest
from . import probe

BASIC = json.loads((Path(__file__).parent / 'testdata' / 'alert-epp-basic.json')
                   .read_text(encoding='utf-8'))
DATE = 'Mon, 02 Nov 2026 10:00:00 GMT'
SENSITIVE = ['ws-0142', 'example.test', '192.0.2.41', '198.51.100.23', '00-00-5e', 'renee',
             'renée', 'toolbar_setup', 'S-1-5-21', '52b08380', '6c519d8d', '1753092471a6',
             'e576f3bc', '7d03e2b3', '7446641789']


def entity(n: int, updated: str, **changes) -> dict:
    record = copy.deepcopy(BASIC)
    record.update(composite_id=f'{BASIC["composite_id"]}{n}', updated_timestamp=updated, **changes)
    return record


ENTITIES = [entity(1, '2026-11-02T09:59:30.500000000Z', status='closed', severity=80),
            entity(2, '2026-11-02T09:58:00.123456789Z'),
            entity(3, '2026-11-02T09:58:00.123456789Z', device={'hostname': 'ws-0142'})]


class Alerts:
    '''query_alerts_v2 and get_alerts_v2 only, so any other call fails the test'''
    def __init__(self, entities, later=(), meta=None):
        self.entities = {e['composite_id']: e for e in entities}
        self.later, self.queries, self.meta = list(later), [], meta or {}

    def query_alerts_v2(self, **parameters):
        self.queries.append(parameters)
        fql = parameters.get('filter', '')
        if "updated_timestamp:>='" in fql and "updated_timestamp:<='" in fql:
            ids = []  # nanosecond comparison
        elif "updated_timestamp:'" in fql:
            ids = [i for i, e in self.entities.items() if f"'{e['updated_timestamp']}'" in fql]
        else:
            if "updated_timestamp:>='" in fql and self.later:
                self.entities.update({e['composite_id']: e for e in self.later.pop(0)})
            ids = list(self.entities)
        return {'status_code': 200, 'body': {'resources': ids, 'meta': self.meta},
                'headers': {'date': DATE, 'X-Ratelimit-Limit': '6000'}}

    def get_alerts_v2(self, composite_ids):
        assert len(composite_ids) <= 100
        return {'status_code': 200, 'headers': {},
                'body': {'resources': [self.entities[i] for i in composite_ids]}}


def run(capsys, alerts, *argv) -> str:
    assert probe.main(['--limit', '10', *argv], alerts=alerts) == 0
    return capsys.readouterr().out


def test_the_report_keeps_no_tenant_value(capsys):
    out = run(capsys, Alerts(ENTITIES))
    assert [value for value in SENSITIVE if value in out] == []
    assert '| `device.hostname` | 100% | str 3 | `a{2}-9{4}.a{7}.a{4}` (2), `a{2}-9{4}` (1) |' \
        in out
    assert '| `device.local_ip` | 67% |' in out
    assert '| `user_name` | 100% | str 3 | `a{5}` (3) |' in out


def test_vocabulary_values_and_api_facts_are_reported(capsys):
    out = run(capsys, Alerts(ENTITIES))
    assert '| `status` | 100% | str 3 | `"new"` (2), `"closed"` (1) |' in out
    assert '| [80, null] | 1 |' in out and '| [30, null] | 2 |' in out
    assert '| ["CSTA0004", "Machine Learning", "CST0000", "Potentially Unwanted Program"] | 3 |' \
        in out
    assert '`Date` header: True; X-Ratelimit-Limit 6000' in out
    assert '0 inversions in 2 neighbour pairs, 0 within one millisecond' in out
    assert 'ties: 1 groups, largest 2' in out
    assert 'exact filter: status 200, record found True' in out
    assert 'v+1ns <= t <= v filter: status 200, record found False' in out
    assert 'v+1ms <= t <= v filter: status 200, record found False' in out
    assert '| Date header - updated_timestamp | 3 | 29.500 | 119.877 | 119.877 | 119.877 | 0 |' \
        in out


def test_only_the_two_read_operations_are_called(capsys):
    alerts = Alerts(ENTITIES)
    run(capsys, alerts)
    assert [q.get('sort') for q in alerts.queries] == \
        ['updated_timestamp|desc', None, None, None, None]
    assert all("product:'epp'" in q['filter'] for q in alerts.queries)


def test_the_product_census_counts_product_values_with_no_filter(capsys):
    alerts = Alerts([*ENTITIES, entity(5, '2026-11-02T09:57:00Z', product='idp'),
                     entity(6, '2026-11-02T09:57:00Z', product=None)])
    out = run(capsys, alerts, '--product-census')
    assert 'filter' not in alerts.queries[0] and alerts.queries[0]['limit'] == 10
    census = out.split('## product, census with no filter')[1].split('## Fields')[0]
    assert census.strip().splitlines()[2:] == ['| `"epp"` | 3 |', '| `"idp"` | 1 |',
                                               '| `null` | 1 |']
    assert '5 entities.' in out
    assert [value for value in SENSITIVE if value in out] == []


def test_redact_total_gives_the_order_of_magnitude_only(capsys):
    meta = {'pagination': {'offset': 0, 'limit': 10, 'total': 1234}}
    assert '"total": 1234' in run(capsys, Alerts(ENTITIES, meta=meta), '--product-census')
    out = run(capsys, Alerts(ENTITIES, meta=meta), '--product-census', '--redact-total')
    assert out.count('"total": "[10^3, 10^4)"') == 2 and '1234' not in out
    assert [probe.magnitude(n) for n in (0, 9, 10)] == ['0', '[10^0, 10^1)', '[10^1, 10^2)']


def test_inversions_report_their_step_and_age(capsys):
    alerts = Alerts([entity(1, '2026-11-02T09:59:00.000000000Z'),
                     entity(2, '2026-11-02T09:59:00.000400000Z'),
                     entity(3, '2026-11-02T09:58:00.000000000Z'),
                     entity(4, '2026-11-02T09:58:02.500000000Z')])
    out = run(capsys, alerts)
    assert '2 inversions in 3 neighbour pairs, 1 within one millisecond, largest step ' \
        '2.500000000 s, age' in out
    assert '| 2 | 60.000 | 60.000 | 117.500 | 117.500 | 0 |' in out


def test_watch_measures_the_lag_of_revisions_that_appear():
    alerts = Alerts(ENTITIES[:1], later=[[entity(4, '2026-11-02T09:59:45.250000000Z')]])
    lags = probe.Probe(alerts, '').watch(60, 30, sleep=lambda _: None)
    assert lags == [29.5, 14.75]


@pytest.mark.parametrize('value, expected', [
    ('ws-0142.example.test', 'a{2}-9{4}.a{7}.a{4}'),
    ('renée', 'a{5}'),
    ('2026-10-28T09:20:11.987654321Z', '9999-99-99T99:99:99.999999999Z'),
    (BASIC['composite_id'], 'hex{32}:a{3}:hex{32}:9{10}-9{4}-9{8}'),
    (5702, 'int:4d'), (True, 'true'), (None, 'null'),
])
def test_shape_keeps_the_format_only(value, expected):
    assert probe.shape(value) == expected


def test_nanosecond_timestamps_round_trip_with_carry():
    assert probe.rfc3339(probe.epoch_ns('2026-10-28T09:20:11.999999999Z') + 1) \
        == '2026-10-28T09:20:12.000000000Z'
    assert probe.epoch_ns('2026-10-28T09:20:11Z') % 10**9 == 0
    assert probe.epoch_ns('2026-10-28T09:20:11+00:00') is None


def test_an_api_error_is_reported_without_the_tenant_host(capsys):
    class Down(Alerts):
        def query_alerts_v2(self, **parameters):
            self.queries.append(parameters)
            return {'status_code': 500, 'headers': {}, 'body': {'resources': [], 'errors': [
                {'message': "HTTPSConnectionPool(host='api.tenant.example', port=443): url\n"
                            'https://api.tenant.example/alerts refused'}]}}
    out = run(capsys, Down([]))
    assert 'status 500' in out and 'refused' in out
    assert 'tenant.example' not in out


def test_missing_credentials_are_named_not_shown(capsys, monkeypatch):
    monkeypatch.setenv('FALCON_CLIENT_ID', 'client-id-value')
    monkeypatch.delenv('FALCON_CLIENT_SECRET', raising=False)
    monkeypatch.delenv('FALCON_BASE_URL', raising=False)
    with pytest.raises(SystemExit):
        probe.main([])
    err = capsys.readouterr().err
    assert 'FALCON_CLIENT_SECRET, FALCON_BASE_URL' in err and 'client-id-value' not in err
