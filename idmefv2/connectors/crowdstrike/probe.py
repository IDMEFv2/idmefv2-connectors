'''
Read-only probe of the Falcon Alerts API v2, run once against a tenant before the mapping changes

It calls query_alerts_v2 and get_alerts_v2 only, and prints a Markdown report of anonymized
statistics: per field path, the presence rate, the JSON types and masked format examples. Only
the values of CrowdStrike vocabulary fields (VOCABULARY) are printed verbatim. Credentials come
from FALCON_CLIENT_ID, FALCON_CLIENT_SECRET and FALCON_BASE_URL and are never printed.
--product-census adds a pass with no filter that keeps only the count of each product value, and
--redact-total reports meta.pagination.total as its order of magnitude.

    python -m idmefv2.connectors.crowdstrike.probe --limit 500 [--watch 600] [--product-census]
        [--redact-total] > report.md
'''
import argparse
import collections
import json
import os
import re
import sys
import time
from .alertssource import RFC3339, api_errors, date_ns, epoch_ns, header, rfc3339

# leaf keys whose values are CrowdStrike vocabulary, not tenant data
VOCABULARY = frozenset({
    'alleged_filetype', 'confidence', 'data_domains', 'ioc_source', 'ioc_type', 'objective',
    'pattern_disposition', 'pattern_disposition_description', 'pattern_id', 'platform',
    'platform_name', 'product', 'resolution', 'scenario', 'severity', 'severity_name',
    'show_in_ui', 'source_products', 'source_vendors', 'status', 'tactic', 'tactic_id',
    'technique', 'technique_id', 'type',
})
TIMESTAMPS = ('timestamp', 'created_timestamp', 'updated_timestamp', 'crawled_timestamp')
_TOKEN = re.compile(r'[0-9a-f]{16,}|[^\W\d_]+|\d+|\s+|.', re.S)


def shape(value) -> str:
    '''A format example that keeps no content: letters a, digits 9, long hex runs hex'''
    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return f'{type(value).__name__}:{len(str(abs(int(value))))}d'
    if RFC3339.fullmatch(value):
        return re.sub(r'\d', '9', value)
    parts = []
    for token in _TOKEN.findall(value):
        if re.fullmatch('[0-9a-f]{16,}', token):
            parts.append(f'hex{{{len(token)}}}')
        elif token.isdigit():
            parts.append(f'9{{{len(token)}}}')
        elif token.isspace():
            parts.append(' ')
        elif token.isalpha():
            parts.append(f'a{{{len(token)}}}')
        else:
            parts.append(token if token.isascii() else '?')
    text = ''.join(parts)
    return text if len(text) <= 60 else text[:60] + '…'


def magnitude(total: int) -> str:
    '''A count as its order of magnitude, so the report does not give the tenant's alert volume'''
    return f'[10^{len(str(total)) - 1}, 10^{len(str(total))})' if total > 0 else '0'


def _key(key: str) -> str:
    return key if re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', key) else '<key>'


class Stats:  # pylint: disable=too-few-public-methods
    '''Field statistics over the fetched entities, with no tenant value kept outside VOCABULARY'''
    def __init__(self):
        self.entities = 0
        self.present = collections.Counter()
        self.types = collections.defaultdict(collections.Counter)
        self.examples = collections.defaultdict(collections.Counter)
        self.pairs = collections.defaultdict(collections.Counter)
        self.deltas = collections.defaultdict(list)

    def add(self, entity: dict, date: int | None):
        '''Counts one entity, fetched with the given Date header'''
        self.entities += 1
        paths = set()
        self._walk(entity, '', paths)
        self.present.update(paths)
        self.pairs['severity, severity_name'][(entity.get('severity'),
                                               entity.get('severity_name'))] += 1
        self.pairs['tactic_id, tactic, technique_id, technique'][tuple(
            entity.get(key) for key in ('tactic_id', 'tactic', 'technique_id', 'technique'))] += 1
        times = {key: epoch_ns(entity.get(key)) for key in TIMESTAMPS}
        times['Date header'] = date
        for later, earlier in (('created_timestamp', 'timestamp'),
                               ('updated_timestamp', 'created_timestamp'),
                               ('crawled_timestamp', 'updated_timestamp'),
                               ('Date header', 'updated_timestamp')):
            if times[later] is not None and times[earlier] is not None:
                self.deltas[f'{later} - {earlier}'].append((times[later] - times[earlier]) / 1e9)

    def _walk(self, value, path: str, paths: set):
        if path:
            paths.add(path)
            self.types[path][type(value).__name__] += 1
        if isinstance(value, dict):
            for key, item in value.items():
                self._walk(item, f'{path}.{_key(key)}' if path else _key(key), paths)
        elif isinstance(value, list):
            for item in value:
                self._walk(item, path + '[]', paths)
        elif path.split('.')[-1].removesuffix('[]') in VOCABULARY:
            self.examples[path][json.dumps(value, ensure_ascii=False)] += 1
        else:
            self.examples[path][shape(value)] += 1


class Probe:
    '''The read path of the connector, query_alerts_v2 then get_alerts_v2, and the report lines'''
    def __init__(self, alerts, fql: str, redact_total: bool = False):
        self.alerts, self.fql, self.lines, self.redact_total = alerts, fql, [], redact_total

    def pagination(self, body: dict) -> str:
        '''meta.pagination as JSON, with total as its order of magnitude when redact_total is set'''
        pagination = body.get('meta', {}).get('pagination')
        if self.redact_total and isinstance(pagination, dict) and 'total' in pagination:
            total = pagination['total']
            pagination = {**pagination, 'total': magnitude(total) if isinstance(total, int)
                          and not isinstance(total, bool) else 'redacted'}
        return json.dumps(pagination)

    def query(self, extra: str, **parameters) -> dict:
        '''query_alerts_v2 with the user filter ANDed to extra'''
        fql = f'({self.fql})+{extra}' if self.fql and extra else self.fql or extra
        return self.alerts.query_alerts_v2(filter=fql, **parameters)

    def get(self, ids: list[str]) -> tuple[list[dict], collections.Counter]:
        '''get_alerts_v2 in chunks of 100, with the count of each status code'''
        entities, statuses = [], collections.Counter()
        for start in range(0, len(ids), 100):
            result = self.alerts.get_alerts_v2(composite_ids=ids[start:start + 100])
            statuses[result['status_code']] += 1
            entities += result.get('body', {}).get('resources') or []
            if result['status_code'] >= 300:
                self.lines.append(f'- get_alerts_v2 error {result["status_code"]}: '
                                  f'{api_errors(result)}')
        return entities, statuses

    def sample(self, limit: int, stats: Stats) -> list[dict]:  # pylint: disable=too-many-locals
        '''The newest alerts in query order, counted into stats, and the API facts they show'''
        result = self.query('', sort='updated_timestamp|desc', limit=limit)
        status, body = result['status_code'], result.get('body', {})
        say = self.lines.append
        say(f'- query_alerts_v2 status {status}, filter `{self.fql}`, sort '
            f'`updated_timestamp|desc`, limit {limit}' + (f', errors: {api_errors(result)}'
                                                         if status >= 300 else ''))
        say(f'- response header names: {", ".join(sorted(result.get("headers", {})))}')
        say(f'- `Date` header: {header(result, "Date") is not None}; X-Ratelimit-Limit '
            f'{header(result, "X-Ratelimit-Limit")}, X-Ratelimit-Remaining '
            f'{header(result, "X-Ratelimit-Remaining")}')
        say(f'- meta.pagination: {self.pagination(body)}')
        ids = body.get('resources') or []
        entities, statuses = self.get(ids)
        by_id = {entity.get('composite_id'): entity for entity in entities}
        in_order = [e.get('composite_id') for e in entities] == [i for i in ids if i in by_id]
        say(f'- get_alerts_v2 in chunks of 100: {len(ids)} IDs, statuses {dict(statuses)}, '
            f'{len(ids) - len(by_id.keys() & set(ids))} IDs not returned, entities returned in '
            f'the requested order: {in_order}')
        date = date_ns(result)
        for entity in entities:
            stats.add(entity, date)
        updated = [epoch_ns(by_id[i].get('updated_timestamp')) for i in ids if i in by_id]
        updated = [ns for ns in updated if ns is not None]
        inverted = [(a, b) for a, b in zip(updated, updated[1:]) if a < b]
        say(f'- query order against updated_timestamp desc: {len(inverted)} inversions in '
            f'{max(len(updated) - 1, 0)} neighbour pairs, '
            f'{sum(a // 10**6 == b // 10**6 for a, b in inverted)} within one millisecond, '
            f'largest step {max((b - a for a, b in inverted), default=0) / 1e9:.9f} s, age at '
            f'the Date header of the later revision of each inverted pair, s: '
            f'{_quantiles([(date - b) / 1e9 for _, b in inverted] if date else [])}')
        ties = collections.Counter(updated)
        say(f'- updated_timestamp ties: {sum(n > 1 for n in ties.values())} groups, largest '
            f'{max(ties.values(), default=0)}')
        return [by_id[i] for i in ids if i in by_id]

    def census(self, limit: int) -> collections.Counter:
        '''Count of each product value over the newest alerts, fetched with no filter'''
        result = self.alerts.query_alerts_v2(sort='updated_timestamp|desc', limit=limit)
        status, body = result['status_code'], result.get('body', {})
        ids = body.get('resources') or []
        entities, statuses = self.get(ids)
        self.lines.append(f'- product census, no filter: query_alerts_v2 status {status}, '
                          f'meta.pagination {self.pagination(body)}, {len(ids)} IDs, get_alerts_v2 '
                          f'statuses {dict(statuses)}' + (f', errors: {api_errors(result)}'
                                                          if status >= 300 else ''))
        return collections.Counter(json.dumps(entity.get('product'), ensure_ascii=False)
                                   for entity in entities)

    def precision(self, entities: list[dict]):
        '''Whether the exact filter finds a record, and whether >= v+1ns still finds it'''
        target = next((e for e in entities
                       if re.search(r'\.\d{4,9}Z$', e.get('updated_timestamp') or '')), None)
        if target is None:
            self.lines.append('- FQL precision: no updated_timestamp with sub-millisecond digits')
            return
        value, key = target['updated_timestamp'], target['composite_id']
        ranges = ((f'v+{unit} <= t <= v', f"updated_timestamp:>='{rfc3339(epoch_ns(value) + ns)}'"
                   f"+updated_timestamp:<='{value}'") for unit, ns in (('1ns', 1), ('1us', 10**3),
                                                                      ('1ms', 10**6)))
        for label, extra in (('exact', f"updated_timestamp:'{value}'"), *ranges):
            result = self.query(extra, limit=100)
            found = key in (result.get('body', {}).get('resources') or [])
            self.lines.append(f'- FQL precision, {label} filter: status {result["status_code"]}, '
                              f'record found {found}')

    def watch(self, seconds: float, interval: float, sleep=time.sleep) -> list[float]:
        '''Visibility lag: Date header of the first poll that sees a revision, minus its time'''
        start = date_ns(self.query('', sort='updated_timestamp|desc', limit=1))
        if start is None:
            self.lines.append('- watch: no Date header, lag not measured')
            return []
        seen, lags = set(), []
        for _ in range(max(1, int(seconds // interval))):
            sleep(interval)
            result = self.query(f"updated_timestamp:>='{rfc3339(start)}'",
                                sort='updated_timestamp|asc', limit=500)
            date = date_ns(result)
            for entity in self.get(result.get('body', {}).get('resources') or [])[0]:
                revision = (entity.get('composite_id'), entity.get('updated_timestamp'))
                updated = epoch_ns(revision[1])
                if revision not in seen and updated is not None and date is not None:
                    seen.add(revision)
                    lags.append((date - updated) / 1e9)
        return lags


def _quantiles(values: list[float]) -> str:
    if not values:
        return '| 0 | | | | | |'
    values = sorted(values)
    def at(q):
        return f'{values[round(q * (len(values) - 1))]:.3f}'
    return (f'| {len(values)} | {at(0)} | {at(0.5)} | {at(0.9)} | {at(1)} | '
            f'{sum(v < 0 for v in values)} |')


def report(stats: Stats, lines: list[str], lags: list[float] | None, interval: float,
           products: collections.Counter | None = None) -> str:
    '''The Markdown report'''
    out = ['# Falcon Alerts API probe', '', f'{stats.entities} entities.', '', '## API', '',
           *lines, '', '## Time differences in seconds', '',
           '| difference | n | min | p50 | p90 | max | negative |', '|---|---|---|---|---|---|---|']
    out += [f'| {name} {_quantiles(values)}' for name, values in sorted(stats.deltas.items())]
    if lags is not None:
        out.append(f'| visibility lag, poll every {interval:g} s {_quantiles(lags)}')
    for name, counter in stats.pairs.items():
        out += ['', f'## {name}', '', '| values | count |', '|---|---|']
        out += [f'| {json.dumps(list(key), ensure_ascii=False)} | {n} |'
                for key, n in counter.most_common()]
    if products is not None:
        out += ['', '## product, census with no filter', '', '| value | count |', '|---|---|']
        out += [f'| `{value}` | {n} |' for value, n in products.most_common()]
    out += ['', '## Fields', '', '| path | present | types | examples (count) |',
            '|---|---|---|---|']
    for path in sorted(stats.types):
        examples = ', '.join(f'`{example}` ({n})' for example, n in
                             stats.examples[path].most_common(20 if path.split('.')[-1]
                                                              .removesuffix('[]') in VOCABULARY
                                                              else 3))
        out.append(f'| `{path}` | {stats.present[path] / max(stats.entities, 1):.0%} | '
                   f'{", ".join(f"{t} {n}" for t, n in stats.types[path].most_common())} | '
                   f'{examples} |')
    return '\n'.join(out) + '\n'


def main(argv=None, alerts=None) -> int:
    '''Runs the probe, with a FalconPy Alerts object built from the environment by default'''
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n', maxsplit=1)[0].strip())
    parser.add_argument('--limit', type=int, default=500, help='alerts to fetch, 1 to 10000')
    parser.add_argument('--filter', default="product:'epp'", help='FQL filter')
    parser.add_argument('--watch', type=float, default=0, help='seconds to measure the lag')
    parser.add_argument('--interval', type=float, default=30, help='seconds between polls')
    parser.add_argument('--product-census', action='store_true',
                        help='count product values over --limit alerts fetched with no filter')
    parser.add_argument('--redact-total', action='store_true',
                        help='report meta.pagination.total as its order of magnitude')
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= 10000:
        parser.error('--limit takes 1 to 10000')
    if alerts is None:
        missing = [name for name in ('FALCON_CLIENT_ID', 'FALCON_CLIENT_SECRET', 'FALCON_BASE_URL')
                   if not os.environ.get(name)]
        if missing:
            parser.error(f'set {", ".join(missing)}')
        from falconpy import Alerts  # pylint: disable=import-outside-toplevel
        alerts = Alerts(client_id=os.environ['FALCON_CLIENT_ID'],
                        client_secret=os.environ['FALCON_CLIENT_SECRET'],
                        base_url=os.environ['FALCON_BASE_URL'])
    probe, stats = Probe(alerts, args.filter, args.redact_total), Stats()
    products = probe.census(args.limit) if args.product_census else None
    entities = probe.sample(args.limit, stats)
    probe.precision(entities)
    lags = probe.watch(args.watch, args.interval) if args.watch else None
    sys.stdout.write(report(stats, probe.lines, lags, args.interval, products))
    return 0


if __name__ == '__main__':
    sys.exit(main())
