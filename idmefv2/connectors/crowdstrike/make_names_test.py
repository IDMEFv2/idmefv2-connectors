# pylint: disable=missing-function-docstring
'''
Tests for make_names, on a synthetic ATT&CK bundle and synthetic stores and probe reports
'''
import base64
import hashlib
import json
import pytest
from . import make_names
from .crowdstrikeconverter import RAW_ATTACHMENT

COLLECTION = {'type': 'x-mitre-collection', 'name': 'Enterprise ATT&CK', 'x_mitre_version': '9.9',
              'modified': '2026-01-01T00:00:00.000Z'}


def ref(attack_id):
    return [{'source_name': 'capec', 'external_id': 'CAPEC-1'},
            {'source_name': 'mitre-attack', 'external_id': attack_id}]


def tactic(attack_id, name, shortname):
    return {'type': 'x-mitre-tactic', 'name': name, 'x_mitre_shortname': shortname,
            'external_references': ref(attack_id)}


def technique(attack_id, name, *phases, **flags):
    return {'type': 'attack-pattern', 'name': name, 'external_references': ref(attack_id),
            'kill_chain_phases': [{'kill_chain_name': 'mitre-attack', 'phase_name': phase}
                                  for phase in phases], **flags}


TACTICS = [tactic('TA0002', 'Execution', 'execution'),
           tactic('TA0003', 'Persistence', 'persistence'),
           tactic('TA0042', 'Resource Development', 'resource-development')]


def bundle(*objects):
    return {'type': 'bundle', 'objects': [COLLECTION, *TACTICS, *objects]}


def ids(*objects):
    return make_names.attack_ids(bundle(*objects))


def test_a_live_tactic_and_technique_give_one_row_per_kill_chain_phase():
    assert ids(technique('T1053', 'Scheduled Task/Job', 'execution', 'persistence')) == ({
        ('Execution', ''): ('TA0002', False), ('Persistence', ''): ('TA0003', False),
        ('Resource Development', ''): ('TA0042', False),
        ('Execution', 'Scheduled Task/Job'): ('T1053', False),
        ('Persistence', 'Scheduled Task/Job'): ('T1053', False)}, 0)


def test_a_retired_object_keeps_a_key_only_no_live_object_holds():
    attack, left_out = ids(
        technique('T1562', 'Impair Defenses', 'execution', revoked=True),
        technique('T1562.001', 'Disable or Modify Tools', 'execution', x_mitre_deprecated=True),
        technique('T1685', 'Disable or Modify Tools', 'execution'),
        technique('T1600', 'Old Name', 'persistence', revoked=True),
        technique('T1601', 'Old Name', 'persistence', revoked=True))
    assert {key: value for key, value in attack.items() if key[1]} == {
        ('Execution', 'Impair Defenses'): ('T1562', True),
        ('Execution', 'Disable or Modify Tools'): ('T1685', False)}
    assert left_out == 1  # two retired IDs for ('Persistence', 'Old Name')


def test_an_object_without_an_attack_id_is_left_out():
    unnamed = {**technique('T0000', 'Unnamed', 'execution'), 'external_references': []}
    assert ('Execution', 'Unnamed') not in ids(unnamed)[0]


def test_a_key_two_live_techniques_share_is_left_out_and_counted():
    attack, left_out = ids(technique('T1587.001', 'Malware', 'resource-development'),
                           technique('T1588.001', 'Malware', 'resource-development'),
                           technique('T1059', 'Malware', 'execution'))
    assert ('Resource Development', 'Malware') not in attack and left_out == 1
    assert attack[('Execution', 'Malware')] == ('T1059', False)


ATTACK = {('Execution', ''): ('TA0002', False),
          ('Execution', 'Malicious File'): ('T1204.002', False),
          ('Execution', 'Impair Defenses'): ('T1562', True)}


def build(*observed):
    return make_names.build(ATTACK, '9.9', [make_names.Observed(*o) for o in observed], 'header')


def rows(text):
    return text.splitlines()[2:]


def test_the_output_is_the_header_then_rows_sorted_by_key():
    assert build((('Malware', 'Malicious File'), 'CST0001', 'b.jsonl'),
                 (('Malware', ''), 'CSTA0001', 'b.jsonl')) == (
        '# header\n'
        'tactic,technique,id,source\n'
        'Execution,,TA0002,ATT&CK 9.9\n'
        'Execution,Impair Defenses,T1562,ATT&CK 9.9 retired\n'
        'Execution,Malicious File,T1204.002,ATT&CK 9.9\n'
        'Malware,,CSTA0001,observed\n'
        'Malware,Malicious File,CST0001,observed\n')


def test_an_observed_pair_attack_lacks_is_added_as_observed():
    assert rows(build((('Malware', ''), 'CSTA0001', 'b.jsonl'),
                      (('Malware', ''), 'CSTA0001', 'report.md'),
                      (('Malware', ''), 'CSTA0001', 'a.jsonl')))[-1] == \
        'Malware,,CSTA0001,observed'


def test_an_observed_pair_attack_holds_adds_nothing():
    assert build((('Execution', ''), 'TA0002', 'a.jsonl'),
                 (('Execution', 'Impair Defenses'), 'T1562', 'a.jsonl')) == build()


@pytest.mark.parametrize('observed', [
    [(('Execution', 'Malicious File'), 'CST0001', 'b.jsonl')],
    [(('Malware', ''), 'CSTA0001', 'a.jsonl'), (('Malware', ''), 'CSTA0002', 'b.jsonl')],
], ids=['observed-and-attack', 'two-observed'])
def test_one_key_given_two_ids_is_a_contradiction(observed):
    with pytest.raises(make_names.Contradiction, match=r"^contradiction: tactic "
                       r"'(Execution|Malware)', technique '(Malicious File|)': "
                       r"(ATT&CK 9\.9|observed a\.jsonl) gives "
                       r'(T1204.002|CSTA0001), observed b\.jsonl gives '
                       r'(CST0001|CSTA0002)$'):
        build(*observed)


def test_name_pairs_needs_the_tactic_name_for_a_technique_and_skips_non_strings():
    entries = [{'tactic': 'Malware', 'tactic_id': 'CSTA0001', 'technique': 'Malicious File',
                'technique_id': 'CST0001'},
               {'tactic': '', 'tactic_id': 'TA0002', 'technique': 'Orphan', 'technique_id': 'T1'},
               {'tactic': 'Execution', 'tactic_id': 7, 'technique': ['x'], 'technique_id': 'T2'},
               'not a dict', None]
    assert list(make_names.name_pairs(entries, make_names.ALERT_KEYS)) == [
        (('Malware', ''), 'CSTA0001'), (('Malware', 'Malicious File'), 'CST0001')]


def test_raw_pairs_reads_an_alert_entity_with_its_mitre_attack_and_a_stream_records_list():
    alert = {'composite_id': 'k', 'tactic': 'Execution', 'tactic_id': 'TA0002',
             'mitre_attack': [{'tactic': 'Persistence', 'tactic_id': 'TA0003',
                               'technique': 'Web Shell', 'technique_id': 'T1505.003'}]}
    stream = {'event': {'Tactic': 'Malware', 'TacticID': 'CSTA9999',
                        'MitreAttack': [{'Tactic': 'Malware', 'TacticID': 'CSTA0001',
                                         'Technique': 'Malicious File', 'TechniqueID': 'CST0001'}]}}
    assert list(make_names.raw_pairs(alert)) == [
        (('Execution', ''), 'TA0002'), (('Persistence', ''), 'TA0003'),
        (('Persistence', 'Web Shell'), 'T1505.003')]
    # the top level of a stream event has names only, so its keys are not read
    assert list(make_names.raw_pairs(stream)) == [
        (('Malware', ''), 'CSTA0001'), (('Malware', 'Malicious File'), 'CST0001')]
    assert not list(make_names.raw_pairs({'event': {}}))


def received(*raws):
    '''A received.jsonl line per raw, its body a message with the raw as RawAlert'''
    def line(raw):
        body = json.dumps({'Attachment': [{'Name': 'File'}, {
            'Name': RAW_ATTACHMENT, 'Content': json.dumps(raw)}]}).encode()
        return json.dumps({'time': 't', 'status': 200, 'errors': [],
                           'sha256': hashlib.sha256(body).hexdigest(),
                           'body_base64': base64.b64encode(body).decode()})
    return ''.join(line(raw) + '\n' for raw in raws)


def test_store_raws_decodes_the_raw_alert_of_each_received_line():
    raws = [{'composite_id': 'a'}, {'event': {}}]
    assert list(make_names.store_raws(received(*raws).splitlines())) == raws
    assert make_names.RAW_ATTACHMENT == RAW_ATTACHMENT


REPORT = '''# Falcon Alerts API probe

## severity, severity_name

| values | count |
|---|---|
| [30, "Low"] | 4 |

## tactic_id, tactic, technique_id, technique

| values | count |
|---|---|
| ["CSTA0001", "Malware", "CST0001", "Malicious File"] | 2 |
| ["TA0005", "Defense Evasion", null, null] | 1 |

## Fields
'''


def test_report_pairs_reads_the_tactic_table_of_a_probe_report():
    assert list(make_names.report_pairs(REPORT)) == [
        (('Malware', ''), 'CSTA0001'), (('Malware', 'Malicious File'), 'CST0001'),
        (('Defense Evasion', ''), 'TA0005')]


@pytest.mark.parametrize('report', [
    REPORT.replace('## tactic_id', '## tactic'),
    REPORT + REPORT[REPORT.index('## tactic_id'):],
    REPORT.replace('| 2 |', '|'),
    REPORT.replace('"Malicious File"]', '"Malicious File", "x"]'),
], ids=['no-table', 'two-tables', 'no-count', 'five-values'])
def test_a_probe_report_without_one_readable_tactic_table_is_an_error(report):
    with pytest.raises(ValueError):
        list(make_names.report_pairs(report))


@pytest.mark.parametrize('count', [0, 2])
def test_collection_needs_exactly_one_collection_object(count):
    with pytest.raises(ValueError, match=f'{count} x-mitre-collection objects'):
        make_names.collection({'objects': [COLLECTION] * count})


def run(tmp_path, *inputs):
    '''main on the synthetic bundle and inputs, {name: text}; (exit code, output or None)'''
    paths = [tmp_path / 'bundle.json']
    paths[0].write_text(json.dumps(bundle(technique('T1204.002', 'Malicious File', 'execution'))),
                        encoding='utf-8')
    for name, text in inputs:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        paths.append(path)
    out = tmp_path / 'names.csv'
    code = make_names.main([str(path) for path in paths], out)
    return code, out.read_text(encoding='utf-8') if out.exists() else None


def test_main_writes_the_attack_rows_and_the_observed_ones_of_the_stores_and_reports(
        tmp_path, capsys):
    store = received({'composite_id': 'k', 'tactic': 'Malware', 'tactic_id': 'CSTA0001',
                      'technique': 'Custom', 'technique_id': 'custom-rule-7'})
    code, text = run(tmp_path, ('a/received.jsonl', store), ('report.md', REPORT))
    digest = hashlib.sha256((tmp_path / 'bundle.json').read_bytes()).hexdigest()
    assert code == 0
    assert text.splitlines()[0] == (
        f'# generated by make_names.py from Enterprise ATT&CK 9.9, modified '
        f'2026-01-01T00:00:00.000Z, sha256 {digest}, and the observed pairs each row names; do '
        'not edit')
    # custom-rule-7 is of another ID form, so the name Custom stays out
    assert rows(text) == ['Defense Evasion,,TA0005,observed',
                          'Execution,,TA0002,ATT&CK 9.9',
                          'Execution,Malicious File,T1204.002,ATT&CK 9.9',
                          'Malware,,CSTA0001,observed',
                          'Malware,Malicious File,CST0001,observed',
                          'Persistence,,TA0003,ATT&CK 9.9',
                          'Resource Development,,TA0042,ATT&CK 9.9']
    printed = capsys.readouterr().out
    assert 'Custom' not in printed and 'Malware' not in printed
    assert printed.splitlines()[-2:] == [
        'observed: 1 stores with 1 records, 1 probe reports; 5 pairs, 1 of another ID form left '
        'out, 3 distinct: 0 already in ATT&CK, 3 added', 'names.csv: 7 rows']


def test_a_run_with_the_bundle_alone_keeps_the_observed_rows_of_the_file_it_replaces(tmp_path):
    store = received({'composite_id': 'k', 'tactic': 'Malware', 'tactic_id': 'CSTA0001'})
    code, first = run(tmp_path, ('a/received.jsonl', store), ('report.md', REPORT))
    assert code == 0 and 'Malware,,CSTA0001,observed' in rows(first)
    assert run(tmp_path) == (0, first)


def test_a_kept_row_and_an_input_that_give_one_key_two_ids_are_a_contradiction(tmp_path, capsys):
    (tmp_path / 'names.csv').write_text('# header\ntactic,technique,id,source\n'
                                        'Malware,,CSTA0002,observed\n', encoding='utf-8')
    assert run(tmp_path, ('report.md', REPORT))[0] == 1
    assert capsys.readouterr().out.splitlines()[-1] == (
        "contradiction: tactic 'Malware', technique '': observed names.csv gives CSTA0002, "
        'observed report.md gives CSTA0001')
    assert (tmp_path / 'names.csv').read_text(encoding='utf-8').endswith('CSTA0002,observed\n')


@pytest.mark.parametrize('inputs, printed', [
    ([('report.md',
       REPORT.replace('"CST0001"', '"T1204.002"').replace('Malware', 'Execution'))],
     "contradiction: tactic 'Execution', technique '': ATT&CK 9.9 gives TA0002, observed "
     'report.md gives CSTA0001'),
    ([('report.md', '# no table\n')], 'report.md is unreadable: ValueError 0 tactic tables, not 1'),
    ([('a/received.jsonl', '{"time": "t"}\n')],
     "received.jsonl is unreadable: KeyError 'body_base64'"),
], ids=['contradiction', 'report', 'store'])
def test_main_writes_nothing_and_exits_1_on_a_contradiction_or_an_unreadable_input(
        tmp_path, capsys, inputs, printed):
    assert run(tmp_path, *inputs) == (1, None)
    assert capsys.readouterr().out.splitlines()[-1] == printed
