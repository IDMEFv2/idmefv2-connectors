'''
Generates names.csv, the streams mode table from a tactic or technique name to its ID, from the
MITRE ATT&CK Enterprise STIX bundle and the name and ID pairs observed in received.jsonl stores
and in the Markdown reports of probe.py. names.csv is never edited by hand: run this again and
commit its output. A run also reads the observed rows of the names.csv it replaces, because
their inputs are not in this repository, so a run with the bundle alone keeps them. A row turns
into an ATT&CK row once ATT&CK gives its key the same ID, and another ID is a contradiction.

Usage:
    python3 -I make_names.py ATTACK_BUNDLE [RECEIVED ...] [REPORT ...]

ATTACK_BUNDLE is the Enterprise ATT&CK STIX bundle, each RECEIVED a received.jsonl store, one
JSON line per IDMEFv2 message with the message in body_base64, and each REPORT a .md report of
probe.py.

Prints counts and provenance only. Exit code 1, with nothing written, on a contradiction or an
input it cannot read.
'''
import base64
import collections
import csv
import hashlib
import io
import itertools
import json
import re
import sys
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple

# (tactic name, technique name); the technique is '' in a tactic's own key
NameKey = tuple[str, str]
# an Alerts API entity and its mitre_attack[] entries
ALERT_KEYS = ('tactic', 'tactic_id', 'technique', 'technique_id')
# an EppDetectionSummaryEvent's MitreAttack[] entries
# TODO(verify) TacticID and TechniqueID, which no CrowdStrike document of the event names
STREAM_KEYS = ('Tactic', 'TacticID', 'Technique', 'TechniqueID')
RAW_ATTACHMENT = 'RawAlert'  # crowdstrikeconverter.RAW_ATTACHMENT, which a script cannot import
# the ID forms an observed row may have, so a tenant-specific name never reaches the table
OBSERVED_ID = re.compile(r'TA\d{4}|T\d{4}(\.\d{3})?|CSTA\d{4}|CST\d{4}')
COLUMNS = ('tactic', 'technique', 'id', 'source')
# probe.py's table of the Alerts API (tactic_id, tactic, technique_id, technique) quadruples
PROBE_TABLE = ('## tactic_id, tactic, technique_id, technique', '', '| values | count |',
               '|---|---|')
_PROBE_ROW = re.compile(r'\| (\[.*\]) \| \d+ \|')


class Contradiction(ValueError):
    '''Two sources give one name key two IDs'''


class Observed(NamedTuple):
    '''One name and ID pair of an input file'''
    key: NameKey
    id: str
    source: str  # the file name, which a contradiction names


def nonempty(value) -> str | None:
    '''value when it is a non-empty str, else None: what counts as a present name or ID'''
    return value if isinstance(value, str) and value else None


def name_pairs(entries: Iterable, keys: tuple[str, str, str, str]
               ) -> Iterator[tuple[NameKey, str]]:
    '''
    The (key, ID) pairs the entries state. keys names the tactic, tactic ID, technique and
    technique ID fields. A tactic pair needs the tactic name and ID; a technique pair the tactic
    name, the technique name and its ID. Shared by the generator and categories.stream_attack, so
    "a pair" means one thing.
    '''
    for entry in entries:
        if isinstance(entry, dict):
            tactic, tactic_id, technique, technique_id = (nonempty(entry.get(k)) for k in keys)
            if tactic and tactic_id:
                yield (tactic, ''), tactic_id
            if tactic and technique and technique_id:
                yield (tactic, technique), technique_id


def raw_pairs(raw: dict) -> Iterator[tuple[NameKey, str]]:
    '''The pairs of one RawAlert content: an Alerts API entity, or a stream record, whose top
    level has names only'''
    if 'composite_id' in raw:
        return name_pairs([raw, *(raw.get('mitre_attack') or [])], ALERT_KEYS)
    return name_pairs(raw['event'].get('MitreAttack') or [], STREAM_KEYS)


def store_raws(lines: Iterable[str]) -> Iterator[dict]:
    '''The RawAlert content of each message of a received.jsonl store'''
    for line in lines:
        message = json.loads(base64.b64decode(json.loads(line)['body_base64']))
        for attachment in message.get('Attachment', []):
            if attachment.get('Name') == RAW_ATTACHMENT:
                yield json.loads(attachment['Content'])


def report_pairs(text: str) -> Iterator[tuple[NameKey, str]]:
    '''The pairs of the PROBE_TABLE rows of a probe.py report; ValueError without exactly one
    such table or on a row that is not a quadruple and a count'''
    lines = text.splitlines()
    starts = [n for n in range(len(lines)) if tuple(lines[n:n + len(PROBE_TABLE)]) == PROBE_TABLE]
    if len(starts) != 1:
        raise ValueError(f'{len(starts)} tactic tables, not 1')
    for line in itertools.takewhile(bool, lines[starts[0] + len(PROBE_TABLE):]):
        match = _PROBE_ROW.fullmatch(line)
        quadruple = json.loads(match[1]) if match else None
        if not (isinstance(quadruple, list) and len(quadruple) == 4):
            raise ValueError('a row of the tactic table is not a quadruple and a count')
        yield from name_pairs([dict(zip(('tactic_id', 'tactic', 'technique_id', 'technique'),
                                        quadruple))], ALERT_KEYS)


def collection(bundle: dict) -> dict:
    '''The bundle's x-mitre-collection object; ValueError unless it holds exactly one'''
    found = [o for o in bundle['objects'] if o.get('type') == 'x-mitre-collection']
    if len(found) != 1:
        raise ValueError(f'{len(found)} x-mitre-collection objects, not 1')
    return found[0]


def _attack_id(obj: dict) -> str | None:
    return next((ref.get('external_id') for ref in obj.get('external_references', [])
                 if ref.get('source_name') == 'mitre-attack'), None)


def attack_ids(bundle: dict) -> tuple[dict[NameKey, tuple[str, bool]], int]:
    '''
    Returns:
        (ids, left_out): the key -> (ID, retired) of the tactics and techniques with a
            mitre-attack ID, a technique once per mitre-attack kill chain phase. A key takes the
            ID of the live object that holds it, and the ID of a retired (revoked or deprecated)
            object only when no live object holds it. left_out counts the keys that two IDs of
            the same standing give, which ids leaves out.
    '''
    objects = [o for o in bundle['objects']
               if o.get('type') in ('x-mitre-tactic', 'attack-pattern') and _attack_id(o)]
    tactics = {o['x_mitre_shortname']: o['name'] for o in objects if o['type'] == 'x-mitre-tactic'}
    seen = {False: collections.defaultdict(set), True: collections.defaultdict(set)}
    for obj in objects:
        keys = [(obj['name'], '')] if obj['type'] == 'x-mitre-tactic' else \
            [(tactics[phase['phase_name']], obj['name']) for phase in
             obj.get('kill_chain_phases', []) if phase.get('kill_chain_name') == 'mitre-attack']
        for key in keys:
            seen[bool(obj.get('revoked') or obj.get('x_mitre_deprecated'))][key].add(
                _attack_id(obj))
    candidates = {**{key: (found, True) for key, found in seen[True].items()},
                  **{key: (found, False) for key, found in seen[False].items()}}
    ids = {key: (*found, retired) for key, (found, retired) in candidates.items()
           if len(found) == 1}
    return ids, len(candidates) - len(ids)


def build(attack: dict[NameKey, tuple[str, bool]], version: str, observed: Iterable[Observed],
          header: str) -> str:
    '''
    Returns:
        str: names.csv: '# ' + header, the COLUMNS line, then one row per key sorted by key. An
            ATT&CK row's source is 'ATT&CK <version>', with ' retired' for a retired object; an
            observed row's 'observed'.

    Raises:
        Contradiction: observed and ATT&CK, or two observed pairs, give one key two IDs
    '''
    rows = {key: (attack_id, f'ATT&CK {version}{" retired" if retired else ""}')
            for key, (attack_id, retired) in attack.items()}
    sources = {}  # the input of each observed row, which a contradiction names
    for pair in sorted(observed, key=lambda o: (o.source, o.key, o.id)):
        if pair.key not in rows:
            rows[pair.key], sources[pair.key] = (pair.id, 'observed'), pair.source
        elif rows[pair.key][0] != pair.id:
            first = f'observed {sources[pair.key]}' if pair.key in sources else rows[pair.key][1]
            raise Contradiction(f'contradiction: tactic {pair.key[0]!r}, technique '
                                f'{pair.key[1]!r}: {first} gives '
                                f'{rows[pair.key][0]}, observed {pair.source} gives {pair.id}')
    out = io.StringIO()
    out.write(f'# {header}\n')
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow(COLUMNS)
    writer.writerows((*key, *rows[key]) for key in sorted(rows))
    return out.getvalue()


def _observed(paths: list[Path], out: Path) -> tuple[list[Observed], collections.Counter]:
    '''The pairs of the stores and probe reports, those of another ID form left out, then the
    observed rows out already holds, and counts'''
    observed, counts = [], collections.Counter()
    for path in sorted(paths):
        try:
            if path.suffix == '.md':
                counts['reports'] += 1
                pairs = list(report_pairs(path.read_text(encoding='utf-8')))
            else:
                counts['stores'] += 1
                with path.open(encoding='utf-8') as lines:
                    raws = list(store_raws(lines))
                counts['records'] += len(raws)
                pairs = [p for r in raws for p in raw_pairs(r)]
        except (ValueError, KeyError, TypeError) as e:
            raise ValueError(f'{path.name} is unreadable: {type(e).__name__} {e}') from e
        counts['pairs'] += len(pairs)
        for key, found in pairs:
            if OBSERVED_ID.fullmatch(found):
                observed.append(Observed(key, found, path.name))
            else:
                counts['other forms'] += 1
    previous = kept(out)
    counts['kept'] = len(previous)
    return observed + previous, counts


def kept(path: Path) -> list[Observed]:
    '''The observed rows of the names.csv at path, none when it does not exist'''
    if not path.exists():
        return []
    reader = csv.DictReader(path.read_text(encoding='utf-8').splitlines()[1:])
    if tuple(reader.fieldnames or ()) != COLUMNS:
        raise ValueError(f'{path.name} is unreadable: its columns are not {",".join(COLUMNS)}')
    return [Observed((row['tactic'], row['technique']), row['id'], path.name)
            for row in reader if row['source'] == 'observed']


def main(argv: list[str], out: Path = Path(__file__).with_name('names.csv')) -> int:
    '''Writes out from the bundle argv[0], the stores and reports argv[1:] and the observed rows
    out already holds; prints counts'''
    if not argv:
        print(__doc__)
        return 2
    data = Path(argv[0]).read_bytes()
    bundle = json.loads(data)
    meta = collection(bundle)
    provenance = f'{meta["name"]} {meta["x_mitre_version"]}, modified {meta["modified"]}, ' \
        f'sha256 {hashlib.sha256(data).hexdigest()}'
    attack, left_out = attack_ids(bundle)
    kinds = collections.Counter('retired' if retired else 'technique' if technique else 'tactic'
                                for (_, technique), (_, retired) in attack.items())
    print(provenance)
    print(f'ATT&CK: {kinds["tactic"]} tactics, {kinds["technique"]} live technique keys, '
          f'{kinds["retired"]} retired keys no live object holds, {left_out} keys left out '
          'because two objects give them two IDs')
    try:
        observed, counts = _observed([Path(arg) for arg in argv[1:]], out)
        text = build(attack, meta['x_mitre_version'], observed,
                     f'generated by make_names.py from {provenance}, and the observed pairs each '
                     'row names; do not edit')
    except ValueError as e:  # a Contradiction, or an input it cannot read
        print(e)
        return 1
    out.write_text(text, encoding='utf-8')
    print(f'{out.name}: {counts["kept"]} observed rows kept')
    rows = text.count('\n') - 2
    distinct = {(o.key, o.id) for o in observed}
    print(f'observed: {counts["stores"]} stores with {counts["records"]} records, '
          f'{counts["reports"]} probe reports; {counts["pairs"]} pairs, '
          f'{counts["other forms"]} of another ID form left out, {len(distinct)} distinct: '
          f'{sum(key in attack for key, _ in distinct)} already in ATT&CK, '
          f'{rows - len(attack)} added')
    print(f'{out.name}: {rows} rows')
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
