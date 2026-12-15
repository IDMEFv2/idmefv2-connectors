# pylint: disable=missing-function-docstring
'''
Tests for the Category table and its lookup
'''
import csv
import json
import re
from pathlib import Path
import pytest
from .categories import FALLBACK, alt_category, category_for, stream_alt_category, stream_attack
from .make_names import COLUMNS, OBSERVED_ID
from .schema import DEFAULT_SCHEMA

HERE = Path(__file__).parent
with open(HERE / 'categories.csv', encoding='utf-8', newline='') as f:
    ROWS = list(csv.DictReader(f))
NAMES_LINES = (HERE / 'names.csv').read_text(encoding='utf-8').splitlines()
NAME_ROWS = list(csv.reader(NAMES_LINES[1:]))
NAME_IDS = {(tactic, technique): found for tactic, technique, found, _ in NAME_ROWS[1:]}
# (TacticID, Tactic, TechniqueID, Technique) quadruples of CrowdStrike detections
QUADRUPLES = [('TA0002', 'Execution', 'T1059', 'Command and Scripting Interpreter'),
              ('TA0003', 'Persistence', 'T1505.003', 'Web Shell'),
              ('CSTA0001', 'Malware', 'CST0001', 'Malicious File'),
              ('TA0011', 'Command and Control', 'T1105', 'Ingress Tool Transfer'),
              ('CSTA0004', 'Machine Learning', 'CST0007', 'Sensor-based ML'),
              ('CSTA0004', 'Machine Learning', 'CST0008', 'Cloud-based ML')]
C2 = set(json.loads(DEFAULT_SCHEMA.read_text(encoding='utf-8'))
         ['definitions']['categoryEnum']['enum'])
KEY_KINDS = {
    'mitre_technique': (r'T\d{4}', 'attack'),
    'mitre_tactic': (r'TA\d{4}', 'attack'),
    'cs_technique_id': (r'CST\d{4}', 'cs-unverified'),
    'cs_tactic_id': (r'CSTA\d{4}', 'cs-unverified'),
}


def test_every_category_and_the_fallback_are_c2_keywords():
    assert [row['key'] for row in ROWS if row['category'] not in C2] == []
    assert FALLBACK == 'Other.Undetermined'
    assert FALLBACK in C2


@pytest.mark.parametrize('row', ROWS, ids=lambda row: row['key'])
def test_status_follows_the_key_kind(row):
    pattern, status = KEY_KINDS[row['key_kind']]
    assert re.fullmatch(pattern, row['key'])
    assert row['status'] == status


def test_keys_are_unique():
    assert len({row['key'] for row in ROWS}) == len(ROWS)


@pytest.mark.parametrize('raw, category', [
    ({'technique_id': 'T1562.008', 'tactic_id': 'TA0005'}, 'Sabotage.Tampering'),
    ({'technique_id': 'T1078', 'tactic_id': 'TA0005'}, 'Access.Compromise'),
    ({'technique_id': 'T9999', 'tactic_id': 'TA0005'}, 'Malware.Other'),
    ({'tactic_id': 'TA0005', 'mitre_attack': [{'technique_id': 'T1486'}]}, 'Malware.Other'),
    ({'technique_id': 'T9999.001', 'mitre_attack': [{'technique_id': 'T1486.001'}]},
     'Malware.Ransomware'),
    ({'mitre_attack': [{'technique_id': 'T9999', 'tactic_id': 'TA0040'},
                       {'technique_id': 'T1486'}]}, 'Sabotage.Other'),
    ({'technique_id': 'CST0000', 'tactic_id': 'CSTA0004'}, 'Malware.Adware'),
    ({'technique_id': 'CST0001', 'tactic_id': 'CSTA0001'}, 'Malware.Other'),
    ({'technique_id': 'CST9999', 'tactic_id': 'CSTA9999'}, 'Other.Undetermined'),
    ({}, 'Other.Undetermined'),
    ({'technique_id': 'T1059', 'tactic_id': 'TA0002'}, 'Malware.Other'),
    ({'technique_id': 'T1204.002', 'tactic_id': 'TA0002'}, 'Malware.Other'),
], ids=['parent-before-tactic', 'technique-before-tactic', 'tactic', 'tactic-before-mitre',
        'mitre-parent', 'mitre-tactic-before-next-entry', 'crowdstrike-ids',
        'crowdstrike-malware-tactic', 'unmapped', 'none', 't1059', 't1204-parent'])
def test_category_is_the_first_hit_in_lookup_order(raw, category):
    assert category_for(raw) == category


def test_alt_category_lists_each_source_id_once_in_lookup_order():
    raw = {'technique_id': 'T1562.008', 'tactic_id': 'TA0005',
           'mitre_attack': [{'technique_id': 'T1562.008', 'tactic_id': 'TA0005'},
                            {'technique_id': 'CST0002', 'tactic_id': 'TA0112'}]}
    assert alt_category(raw) == ['ATT&CK:T1562.008', 'ATT&CK:TA0005',
                                 'CrowdStrike:CST0002', 'ATT&CK:TA0112']


@pytest.mark.parametrize('source_id, alt', [
    ('TA0005', 'ATT&CK:TA0005'),
    ('T1562', 'ATT&CK:T1562'),
    ('T1562.008', 'ATT&CK:T1562.008'),
    ('CSTA0004', 'CrowdStrike:CSTA0004'),
    ('T1562.08', 'CrowdStrike:T1562.08'),
    ('TA00051', 'CrowdStrike:TA00051'),
])
def test_alt_category_prefixes_attack_ids_only(source_id, alt):
    assert alt_category({'technique_id': source_id}) == [alt]


NAMES = {('Malware', ''): 'CSTA0001', ('Malware', 'Malicious File'): 'CST0001',
         ('Execution', ''): 'TA0002', ('Execution', 'Malicious File'): 'T1204.002'}


def ids(technique_id, tactic_id, *entries):
    return {'technique_id': technique_id, 'tactic_id': tactic_id,
            'mitre_attack': [{'technique_id': t, 'tactic_id': a} for t, a in entries]}


@pytest.mark.parametrize('event, attack, unknown', [
    ({'Tactic': 'Malware', 'Technique': 'Malicious File',
      'MitreAttack': [{'Tactic': 'Malware', 'TacticID': 'CSTA0009', 'Technique': 'Malicious File',
                       'TechniqueID': 'CST0009'}]},
     ids('CST0009', 'CSTA0009', ('CST0009', 'CSTA0009')), []),
    ({'Tactic': 'Execution', 'Technique': 'Malicious File',
      'MitreAttack': [{'Tactic': 'Execution', 'Technique': 'Malicious File'}]},
     ids('T1204.002', 'TA0002', ('T1204.002', 'TA0002')), []),
    ({'Tactic': 'Malware', 'Technique': 'Unlisted',
      'MitreAttack': [{'Tactic': 'Malware', 'Technique': 'Unlisted', 'TechniqueID': 'CST0002'},
                      {'Tactic': 'Unlisted Tactic', 'Technique': 'Unlisted'}, 'not a dict']},
     ids('CST0002', 'CSTA0001', ('CST0002', 'CSTA0001'), (None, None)),
     [('Unlisted Tactic', 'Unlisted'), ('Unlisted Tactic', '')]),
    ({'Technique': 'Malicious File', 'Tactic': 7, 'MitreAttack': None},
     ids(None, None), [('', 'Malicious File')]),
    ({'TechniqueID': 'CST0001', 'TacticID': 'CSTA0001'}, ids(None, None), []),
    ({}, ids(None, None), []),
], ids=['own-ids-win', 'names-through-the-table', 'name-from-mitre-attack-then-unknown',
        'technique-without-tactic', 'top-level-ids-are-not-read', 'empty'])
def test_stream_attack_takes_own_ids_then_the_events_pairs_then_the_table(event, attack,
                                                                         unknown):
    assert stream_attack(event, NAMES) == (attack, unknown)


def test_stream_alt_category_gives_ids_as_alerts_mode_then_unknown_names():
    attack = ids('T1059', 'TA0002', ('T1059', 'TA0002'), ('CST0001', None))
    assert stream_alt_category(attack, [('Execution', 'Unlisted'), ('Unlisted Tactic', ''),
                                        ('Other', 'Unlisted')]) == [
        'ATT&CK:T1059', 'ATT&CK:TA0002', 'CrowdStrike:CST0001', 'CrowdStrike:Unlisted',
        'CrowdStrike:Unlisted Tactic']

def test_names_csv_names_attack_20_0_and_its_sha256():
    assert NAMES_LINES[0] == (
        '# generated by make_names.py from Enterprise ATT&CK 20.0, modified '
        '2026-10-13T17:53:10.145Z, sha256 '
        '81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352, and the observed '
        'pairs each row names; do not edit')


def test_names_rows_are_in_the_generator_order_once_each():
    assert tuple(NAME_ROWS[0]) == COLUMNS
    keys = [tuple(row[:2]) for row in NAME_ROWS[1:]]
    assert keys == sorted(set(keys))


def test_each_names_row_has_an_id_of_its_kind_and_source():
    def fits(technique, found, source):
        kind = r'T\d{4}(\.\d{3})?|CST\d{4}' if technique else r'TA\d{4}|CSTA\d{4}'
        if source.startswith('ATT&CK'):
            return source in ('ATT&CK 20.0', 'ATT&CK 20.0 retired') and \
                re.fullmatch(kind, found) and not found.startswith('CS')
        return source == 'observed' and re.fullmatch(kind, found) and OBSERVED_ID.fullmatch(found)

    assert [row for row in NAME_ROWS[1:] if not fits(*row[1:])] == []


def test_each_technique_row_has_its_tactic_row():
    assert {tactic for tactic, technique in NAME_IDS if technique} <= \
        {tactic for tactic, technique in NAME_IDS if not technique}


@pytest.mark.parametrize('tactic_id, tactic, technique_id, technique', QUADRUPLES)
def test_the_crowdstrike_vocabulary_has_its_ids_in_names_csv(tactic_id, tactic, technique_id,
                                                             technique):
    assert (NAME_IDS[(tactic, '')], NAME_IDS[(tactic, technique)]) == (tactic_id, technique_id)


def test_a_name_crowdstrike_reuses_resolves_by_its_tactic():
    assert (NAME_IDS[('Malware', 'Malicious File')], NAME_IDS[('Execution', 'Malicious File')]) \
        == ('CST0001', 'T1204.002')


def test_a_key_attack_gives_two_techniques_is_not_in_names_csv():
    assert ('Resource Development', 'Malware') not in NAME_IDS


def test_a_retired_attack_id_keeps_the_key_no_live_object_holds():
    assert ['Stealth', 'Impair Defenses', 'T1562', 'ATT&CK 20.0 retired'] in NAME_ROWS
