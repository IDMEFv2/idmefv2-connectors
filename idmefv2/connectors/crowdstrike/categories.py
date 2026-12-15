'''
The Category table (categories.csv) and its lookup, and the streams mode table from a tactic or
technique name to its ID (names.csv, which make_names.py generates)
'''
import csv
import re
from collections import ChainMap
from collections.abc import Mapping
from pathlib import Path
from .make_names import STREAM_KEYS, NameKey, name_pairs, nonempty

_HERE = Path(__file__).parent
with open(_HERE / 'categories.csv', encoding='utf-8', newline='') as _f:
    CATEGORIES = {row['key']: row['category'] for row in csv.DictReader(_f)}
with open(_HERE / 'names.csv', encoding='utf-8', newline='') as _f:
    _f.readline()  # the provenance line of make_names.py
    # the key is the pair, because a technique name alone is ambiguous
    NAMES = {(row['tactic'], row['technique']): row['id'] for row in csv.DictReader(_f)}

FALLBACK = 'Other.Undetermined'  # draft-09 C.2 rank 143

_ATTACK_ID = re.compile(r'TA\d{4}|T\d{4}(\.\d{3})?')
_SUB_TECHNIQUE = re.compile(r'^(T\d{4})\.\d{3}$')


def _strings(entries: list, keys: tuple[str, ...]) -> list[str]:
    values = (entry.get(key) for entry in entries if isinstance(entry, dict) for key in keys)
    return list(dict.fromkeys(value for value in values if value and isinstance(value, str)))


def _source_ids(raw: dict) -> list[str]:
    # mitre_attack[] entry keys as the Elastic sample has them (product fcs)
    return _strings([raw, *(raw.get('mitre_attack') or [])], ('technique_id', 'tactic_id'))


def category_for(raw: dict) -> str:
    '''
    Args:
        raw (dict): an Alerts API entity

    Returns:
        str: the category of the first key found in categories.csv, trying technique_id,
            its parent technique, tactic_id, then the same for each mitre_attack[] entry;
            FALLBACK when none is found
    '''
    keys = (key for source_id in _source_ids(raw)
            for key in (source_id, _SUB_TECHNIQUE.sub(r'\1', source_id)))
    # TODO(verify) CST0000, named only by the Elastic sample
    return next((CATEGORIES[key] for key in keys if key in CATEGORIES), FALLBACK)


def alt_category(raw: dict) -> list[str]:
    '''
    Args:
        raw (dict): an Alerts API entity

    Returns:
        list[str]: every source ID of category_for, once, as ATT&CK:<id> for an ATT&CK ID
            and CrowdStrike:<id> otherwise
    '''
    return [f'{"ATT&CK" if _ATTACK_ID.fullmatch(source_id) else "CrowdStrike"}:{source_id}'
            for source_id in _source_ids(raw)]


def stream_attack(event: dict, names: Mapping[NameKey, str] = NAMES
                  ) -> tuple[dict, list[NameKey]]:
    '''
    Args:
        event (dict): the event object of an EppDetectionSummaryEvent

    Returns:
        (attack, unknown): attack is the Alerts API shape of the event's tactics and techniques,
            {'technique_id', 'tactic_id', 'mitre_attack': [{'technique_id', 'tactic_id'}, ...]},
            from event.Technique and event.Tactic, then one entry per MitreAttack[] entry, so that
            category_for, alt_category and Analyzer.Method read it as an Alerts API entity. A
            MitreAttack[] entry's own TechniqueID or TacticID wins; a name takes the ID that
            MitreAttack[] gives the same name key, else the ID of names. unknown lists, once each
            and in lookup order, the name keys that got no ID.
    '''
    entries = [entry for entry in event.get('MitreAttack') or [] if isinstance(entry, dict)]
    known = ChainMap(dict(name_pairs(entries, STREAM_KEYS)), names)
    unknown = []

    def slot(own: str | None, key: NameKey | None) -> str | None:
        if own or key is None:
            return own
        if (found := known.get(key)) is None and key not in unknown:
            unknown.append(key)
        return found

    def ids(entry: dict, own: dict) -> dict:
        tactic, technique = nonempty(entry.get('Tactic')), nonempty(entry.get('Technique'))
        return {'technique_id': slot(nonempty(own.get('TechniqueID')),
                                     (tactic or '', technique) if technique else None),
                'tactic_id': slot(nonempty(own.get('TacticID')), (tactic, '') if tactic else None)}

    # no source names a TacticID or TechniqueID at the top level of the event
    return {**ids(event, {}), 'mitre_attack': [ids(entry, entry) for entry in entries]}, unknown


def stream_alt_category(attack: dict, unknown: list[NameKey]) -> list[str]:
    '''
    Returns:
        list[str]: alt_category(attack), then CrowdStrike:<name> for each unknown key, its
            technique name, or its tactic name for a tactic key, so a name with no ID stays in the
            message
    '''
    return list(dict.fromkeys([*alt_category(attack), *(f'CrowdStrike:{technique or tactic}'
                                                         for tactic, technique in unknown)]))
