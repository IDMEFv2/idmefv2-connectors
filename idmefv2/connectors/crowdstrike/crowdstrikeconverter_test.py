# pylint: disable=missing-function-docstring
'''
Tests for the CrowdStrike Falcon to IDMEFv2 converter
'''
import copy
import hashlib
import json
import logging
import uuid
from pathlib import Path
import pytest
from .crowdstrikeconverter import (NAME_WARNINGS, NAMESPACE, PRIORITY_BANDS, RAW_ATTACHMENT,
                                   REVISION_FIELDS, CrowdStrikeConverter, Settings, alert_record,
                                   content_fingerprint, key_ref, message_id, prune,
                                   stream_record, vocabulary)
from . import crowdstrikeconverter
from .schema import Validator

TESTDATA = Path(__file__).parent / 'testdata'


def load(name):
    return json.loads((TESTDATA / name).read_text(encoding='utf-8'))


BASIC = load('alert-epp-basic.json')
MITRE = load('alert-epp-mitre.json')
MAC = load('alert-epp-mac.json')
CONTAINER = load('alert-epp-container.json')
STREAM = load('stream-epp-basic.json')
CID = BASIC['cid']
SETTINGS = Settings(organisation_name='$Example Org', organisation_id='FR-000000000',
                    entity_id='entity-default', entity_name='Default Entity',
                    entities={CID: ('customer-a', 'Customer A')})
RECORDS = {
    'alert-epp-basic': alert_record(BASIC),
    'alert-epp-mitre': alert_record(MITRE),
    'alert-epp-mac': alert_record(MAC),
    'stream-epp-basic': stream_record(STREAM, '3'),
    'stream-epp-container': stream_record(load('stream-epp-container.json'), '0'),
}


def convert(record, settings=SETTINGS):
    converted, message = CrowdStrikeConverter(settings).convert(record)
    assert converted
    return message


def alert(**changes):
    '''The basic alert with fields replaced, or removed when given None'''
    raw = {**BASIC, **changes}
    return convert(alert_record({k: v for k, v in raw.items() if v is not None}))


def entity_id(name):
    return str(uuid.uuid5(NAMESPACE, name))


def raw_attachment(raw):
    content = json.dumps(raw, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return {'Name': 'RawAlert', 'ContentType': 'application/json', 'ContentEncoding': 'json',
            'Content': content, 'Size': len(content.encode('utf-8')),
            'Hash': ['sha256:' + hashlib.sha256(content.encode('utf-8')).hexdigest()]}


ANALYZER = {'Name': 'crowdstrike-falcon', 'Model': 'CrowdStrike Falcon', 'Category': ['END.EDR']}


def test_namespace_derives_from_the_repository_url():
    assert NAMESPACE == uuid.uuid5(uuid.NAMESPACE_URL,
                                   'https://github.com/IDMEFv2/idmefv2-connectors#crowdstrike')
    assert str(NAMESPACE) == '3c0195e3-cb82-54c6-9cd8-cfeac693c344'
    assert message_id('a', 'b') == str(uuid.uuid5(
        uuid.UUID('3c0195e3-cb82-54c6-9cd8-cfeac693c344'), 'a\nb'))


def test_envelopes_carry_key_and_revision():
    assert RECORDS['alert-epp-basic'] == {'key': BASIC['composite_id'],
                                          'revision': BASIC['updated_timestamp'], 'raw': BASIC}
    assert RECORDS['stream-epp-basic'] == {'key': STREAM['event']['CompositeId'],
                                           'revision': '3:482113', 'raw': STREAM}


def test_one_detection_in_both_modes_gets_two_message_ids():
    '''An alerts revision is updated_timestamp and a stream revision is <partition>:<offset>,
    so a process per mode would send each detection twice; the modes are exclusive'''
    entity, event = alert_record(BASIC), stream_record(STREAM, '0')
    assert entity['key'] == event['key']
    assert message_id(entity['key'], entity['revision']) != message_id(event['key'],
                                                                       event['revision'])
    assert convert(entity)['ID'] != convert(event)['ID']


@pytest.mark.parametrize('name', RECORDS)
def test_fixture_converts_to_a_valid_deterministic_message(name):
    record = RECORDS[name]
    before = copy.deepcopy(record)
    message = convert(record)
    assert not Validator().errors(message)
    assert convert(record) == message
    assert record == before
    assert uuid.UUID(message['ID']).version == 5
    assert message['ID'] == message_id(record['key'], record['revision'])


@pytest.mark.parametrize('name', RECORDS)
def test_raw_attachment_hash_matches_its_content(name):
    attachment = convert(RECORDS[name])['Attachment'][0]
    assert attachment['Name'] == 'RawAlert'
    assert json.loads(attachment['Content']) == RECORDS[name]['raw']
    content = attachment['Content'].encode('utf-8')
    assert attachment['Hash'] == ['sha256:' + hashlib.sha256(content).hexdigest()]
    assert attachment['Size'] == len(content)


def test_basic_alert_maps_every_row():
    composite_id, device_id = BASIC['composite_id'], BASIC['device']['device_id']
    assert convert(RECORDS['alert-epp-basic']) == {
        'Version': '2.D.V09',
        'ID': message_id(composite_id, '2026-10-28T09:20:11.987654321Z'),
        'OrganisationName': '$Example Org',
        'OrganisationId': 'FR-000000000',
        'EntityId': 'customer-a',
        'EntityName': 'Customer A',
        'CreateTime': '2026-10-28T09:20:11.987654321Z',
        'StartTime': '2026-10-28T09:13:58.402Z',
        'Type': ['Cyber'],
        'Category': ['Malware.Adware'],
        'AltCategory': ['CrowdStrike:CST0000', 'CrowdStrike:CSTA0004'],
        'Priority': 'Low',
        'Status': ['Incident'],
        'Description': 'A file classified as a potentially unwanted program was written to disk.',
        'Note': 'Prevention, file quarantined.',
        'Ref': ['https://falcon.example.test/activity-v2/detections/' + composite_id],
        'AltNames': [composite_id],
        'Analyzer': {'ID': entity_id('analyzer:' + CID), **ANALYZER, 'Method': ['AI']},
        'Sensor': [{'ID': entity_id('sensor:' + device_id), 'Name': device_id,
                    'Hostname': 'ws-0142.example.test', 'IP': '192.0.2.41',
                    'Model': 'CrowdStrike Falcon Sensor 7.20.19304.0'}],
        'Target': [{'ID': entity_id('device:' + device_id), 'Hostname': 'ws-0142.example.test',
                    'IP': '192.0.2.41', 'Category': ['IT.Endpoints'], 'User': 'renée',
                    'Note': 'Windows / Windows 11', 'Attachment': ['File']}],
        'Attachment': [raw_attachment(BASIC),
                       {'Name': 'File', 'FileName': 'toolbar_setup.exe',
                        'Hash': ['sha256:' + BASIC['sha256']], 'Note': BASIC['filepath']}],
    }


def test_attack_ids_give_their_category_and_the_default_entity():
    message = convert(RECORDS['alert-epp-mitre'])
    assert message['Category'] == ['Sabotage.Tampering']
    assert message['AltCategory'] == ['ATT&CK:T1562.008', 'ATT&CK:TA0005']
    assert (message['Priority'], message['Status']) == ('High', ['Open'])
    assert 'Method' not in message['Analyzer']
    assert (message['EntityId'], message['EntityName']) == ('entity-default', 'Default Entity')


def test_unmapped_ids_give_the_fallback_category():
    message = alert(technique_id='CST0099', tactic_id='CSTA0099')
    assert message['Category'] == ['Other.Undetermined']
    assert message['AltCategory'] == ['CrowdStrike:CST0099', 'CrowdStrike:CSTA0099']
    assert 'Method' not in message['Analyzer']


def test_stream_event_maps_every_row():
    event, agent_id = STREAM['event'], STREAM['event']['AgentId']
    assert convert(RECORDS['stream-epp-basic']) == {
        'Version': '2.D.V09',
        'ID': message_id(event['CompositeId'], '3:482113'),
        'OrganisationName': '$Example Org',
        'OrganisationId': 'FR-000000000',
        'EntityId': 'customer-a',
        'EntityName': 'Customer A',
        'CreateTime': '2026-10-28T09:20:11.987Z',
        'Type': ['Cyber'],
        'Category': ['Malware.Adware'],
        'AltCategory': ['CrowdStrike:CST0000', 'CrowdStrike:CSTA0004'],
        'Priority': 'Low',
        'Description': 'A file classified as a potentially unwanted program was written to disk.',
        'Note': 'Prevention, file quarantined.',
        'Ref': [event['FalconHostLink']],
        'AltNames': [event['CompositeId']],
        'Analyzer': {'ID': entity_id('analyzer:' + CID), **ANALYZER, 'Method': ['AI']},
        'Sensor': [{'ID': entity_id('sensor:' + agent_id), 'Name': agent_id,
                    'Hostname': 'ws-0142.example.test', 'IP': '192.0.2.41'}],
        'Target': [{'ID': entity_id('device:' + agent_id), 'Hostname': 'ws-0142.example.test',
                    'IP': '192.0.2.41', 'Category': ['IT.Endpoints'], 'User': 'renée',
                    'Attachment': ['File']}],
        'Attachment': [raw_attachment(STREAM),
                       {'Name': 'File', 'FileName': 'toolbar_setup.exe',
                        'Hash': ['sha256:' + event['SHA256String']], 'Note': event['FilePath']}],
    }


# CSTA0004 in alert-epp-basic, alert-epp-mac and stream-epp-basic's MitreAttack[]
@pytest.mark.parametrize('name, method', [
    ('alert-epp-mitre', None), ('alert-epp-basic', ['AI']), ('alert-epp-mac', ['AI']),
    ('stream-epp-basic', ['AI']), ('stream-epp-container', None)])
def test_method_is_set_for_the_machine_learning_tactic_only(name, method):
    assert convert(RECORDS[name])['Analyzer'].get('Method') == method


def same_in_both_modes(message):
    return message['Category'], message.get('AltCategory'), message['Analyzer'].get('Method')


@pytest.mark.parametrize('record, stream', [(RECORDS['alert-epp-basic'], 'stream-epp-basic'),
                                            (alert_record(CONTAINER), 'stream-epp-container')],
                         ids=['ids-in-the-event', 'names-only'])
def test_one_detection_gets_the_same_category_in_both_modes(record, stream):
    assert record['key'] == RECORDS[stream]['key']
    assert same_in_both_modes(convert(record)) == same_in_both_modes(convert(RECORDS[stream]))


# (TacticID, Tactic, TechniqueID, Technique) quadruples of CrowdStrike detections
@pytest.mark.parametrize('tactic_id, tactic, technique_id, technique', [
    ('TA0002', 'Execution', 'T1059', 'Command and Scripting Interpreter'),
    ('TA0003', 'Persistence', 'T1505.003', 'Web Shell'),
    ('CSTA0001', 'Malware', 'CST0001', 'Malicious File'),
    ('TA0011', 'Command and Control', 'T1105', 'Ingress Tool Transfer'),
    ('CSTA0004', 'Machine Learning', 'CST0007', 'Sensor-based ML'),
    ('CSTA0004', 'Machine Learning', 'CST0008', 'Cloud-based ML')])
def test_the_crowdstrike_vocabulary_gives_the_same_category_in_both_modes(tactic_id, tactic,
                                                                          technique_id,
                                                                          technique):
    names = {'Tactic': tactic, 'Technique': technique, 'PatternID': 1}
    ids = {'TacticID': tactic_id, 'TechniqueID': technique_id}
    messages = [alert(tactic=tactic, tactic_id=tactic_id, technique=technique,
                      technique_id=technique_id)] + [
        convert(stream_record({**STREAM, 'event': {**STREAM['event'], **names,
                                                   'MitreAttack': [{**names, **entry}]}}, '3'))
        for entry in (ids, {})]
    assert [same_in_both_modes(message) for message in messages[1:]] == \
        [same_in_both_modes(messages[0])] * 2


def unknown_names(**names):
    '''A stream record of the basic event with these top-level names and no MitreAttack[]'''
    return stream_record({**STREAM, 'event': {**STREAM['event'], 'MitreAttack': [], **names}},
                         '3')


def warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelname == 'WARNING']


def test_an_unknown_stream_name_warns_once_per_name_and_counts_every_record(caplog):
    converter = CrowdStrikeConverter(SETTINGS)
    record = unknown_names(Tactic='Invented Tactic', Technique='Invented Technique')
    messages = [converter.convert(record)[1] for _ in range(3)]
    ref = key_ref(STREAM['event']['CompositeId'])
    assert warnings(caplog) == [
        f"stream technique 'Invented Technique' of tactic 'Invented Tactic' has no ID in its "
        f'event or names.csv, so it is only in AltCategory; key {ref}, logged once per name',
        f"stream tactic 'Invented Tactic' has no ID in its event or names.csv, so it is only in "
        f'AltCategory; key {ref}, logged once per name']
    assert converter.counters == {'name_unknown': 3}
    assert {(m['Category'][0], *m['AltCategory']) for m in messages} == {
        ('Other.Undetermined', 'CrowdStrike:Invented Technique', 'CrowdStrike:Invented Tactic')}
    assert 'Method' not in messages[0]['Analyzer']


def test_an_unknown_technique_under_a_known_tactic_keeps_the_tactic_category(caplog):
    message = convert(unknown_names(Tactic='Persistence', Technique='Invented Technique'))
    assert (message['Category'], message['AltCategory']) == \
        (['Access.Backdoor'], ['ATT&CK:TA0003', 'CrowdStrike:Invented Technique'])
    assert len(warnings(caplog)) == 1


def test_the_unknown_names_logged_stop_after_name_warnings_with_one_last_warning(monkeypatch,
                                                                                 caplog):
    monkeypatch.setattr(crowdstrikeconverter, 'NAME_WARNINGS', 2)
    converter = CrowdStrikeConverter(SETTINGS)
    for n in (1, 2, 1, 3, 4):
        converter.convert(unknown_names(Tactic=f'Tactic {n}', Technique=None))
    assert warnings(caplog)[2:] == ['2 stream names had no ID; later ones are not logged']
    assert (len(warnings(caplog)), converter.counters) == (3, {'name_unknown': 5})
    assert NAME_WARNINGS == 256


@pytest.mark.parametrize('name', RECORDS)
def test_data_is_never_set(name):
    assert 'Data' not in convert(RECORDS[name])['Analyzer']


@pytest.mark.parametrize('epoch_ms, create_time', [
    (0, '1970-01-01T00:00:00.000Z'),
    (1793179211007, '2026-10-28T09:20:11.007Z'),
])
def test_stream_create_time_is_rfc3339_utc_with_milliseconds(epoch_ms, create_time):
    raw = {**STREAM, 'metadata': {**STREAM['metadata'], 'eventCreationTime': epoch_ms}}
    assert convert(stream_record(raw, '0'))['CreateTime'] == create_time


@pytest.mark.parametrize('record', [
    {'key': 'k', 'revision': 'r', 'raw': {'composite_id': 'k', 'updated_timestamp': 'r',
                                          'product': 'epp'}},
    {'key': 'k', 'revision': 'p:1', 'raw': {'metadata': {'eventType': 'EppDetectionSummaryEvent',
                                                          'eventCreationTime': 0},
                                             'event': {'CompositeId': 'k'}}},
], ids=['alert', 'stream'])
def test_absent_source_fields_give_absent_attributes(record):
    message = convert(record, Settings())
    expected = {'Version': '2.D.V09', 'ID': message_id('k', record['revision']), 'Type': ['Cyber'],
                'Category': ['Other.Undetermined'], 'AltNames': ['k'],
                'Analyzer': ANALYZER,
                'Attachment': [raw_attachment(record['raw'])]}
    assert {k: v for k, v in message.items() if k != 'CreateTime'} == expected


def test_prune_drops_empty_values_and_keeps_zero_and_false():
    assert prune({'a': None, 'b': '', 'c': [], 'd': {}, 'e': 0, 'f': False,
                  'g': [None, '', 0, {'h': None}], 'i': {'j': [''], 'k': 0.0}}) \
        == {'e': 0, 'f': False, 'g': [0], 'i': {'k': 0.0}}


@pytest.mark.parametrize('severity, priority', [
    (0, 'Info'), (19, 'Info'), (20, 'Low'), (39, 'Low'), (40, 'Medium'), (59, 'Medium'),
    (60, 'High'), (79, 'High'), (80, 'Critical'), (100, 'Critical'),
    (None, None), (-1, None), (101, None),
])
def test_severity_bands_give_the_priority(severity, priority):
    assert alert(severity=severity).get('Priority') == priority


def test_invalid_severity_gives_no_priority_one_warning_and_one_count(caplog):
    converter = CrowdStrikeConverter(SETTINGS)
    values = [101, -1, '50', True, 50.5]
    records = [alert_record({**BASIC, 'severity': value}) for value in values]
    records.append(stream_record({**STREAM, 'event': {**STREAM['event'], 'Severity': 101}}, '3'))
    for record in records:
        converted, message = converter.convert(record)
        assert converted and 'Priority' not in message
    assert STREAM['event']['CompositeId'] == BASIC['composite_id']
    ref = key_ref(BASIC['composite_id'])
    assert [r.getMessage() for r in caplog.records if r.levelname == 'WARNING'] == [
        f'severity {value} of key {ref} is not an integer from 0 to 100, Priority left out'
        for value in ('101', '-1', "'50'", 'True', '50.5', '101')]
    assert converter.counters == {'severity_invalid': len(records)}


@pytest.mark.parametrize('severity', [None, 0, 100])
def test_absent_or_valid_severity_gives_no_warning_and_no_count(severity, caplog):
    converter = CrowdStrikeConverter(SETTINGS)
    raw = {k: v for k, v in {**BASIC, 'severity': severity}.items() if v is not None}
    assert converter.convert(alert_record(raw))[0]
    assert not [r for r in caplog.records if r.levelname == 'WARNING']
    assert converter.counters['severity_invalid'] == 0


@pytest.mark.parametrize('status, idmef_status', [
    ('new', ['Incident']), ('in_progress', ['Open']), ('reopened', ['Open']),
    ('closed', ['Closed']), (None, None),
])
def test_status_table_gives_the_status(status, idmef_status):
    assert alert(status=status).get('Status') == idmef_status


def test_unknown_status_is_left_out_and_logged_once_per_value(caplog):
    for status in ('not-a-status-1', 'not-a-status-1', 'not-a-status-2'):
        assert 'Status' not in alert(status=status)
    assert [r.getMessage() for r in caplog.records if r.levelname == 'WARNING'] == [
        "status 'not-a-status-1' has no IDMEFv2 Status, left out",
        "status 'not-a-status-2' has no IDMEFv2 Status, left out",
    ]


def test_an_invalid_severity_or_status_is_logged_escaped_and_cut_to_64(caplog):
    for value in ['ninety\n\x1b[31m', 'x' * 1000, ['a', 'list'], {'a': 'dict'}]:
        message = alert(severity=value, status=value)
        assert 'Priority' not in message and 'Status' not in message
    lines = [r.getMessage() for r in caplog.records if r.levelname == 'WARNING']
    assert len(lines) == 8
    for line in lines:
        assert '\n' not in line and '\x1b' not in line and 'x' * 64 not in line
    assert "status 'ninety\\n\\x1b[31m' has no IDMEFv2 Status, left out" in lines
    assert "status ['a', 'list'] has no IDMEFv2 Status, left out" in lines


def test_a_key_is_logged_as_its_reference_and_named_at_debug(caplog):
    caplog.set_level(logging.DEBUG)
    key = BASIC['composite_id']
    ref = key_ref(key)
    assert ref == key_ref(key) == hashlib.sha256(key.encode()).hexdigest()[:16]
    assert key not in ' '.join(r.getMessage() for r in caplog.records if r.levelno > logging.DEBUG)
    assert f'key {ref} is {key}' in caplog.messages


@pytest.mark.parametrize('name', RECORDS)
def test_the_fingerprint_changes_with_every_field_but_the_revision_fields(name):
    message = convert(RECORDS[name])
    fingerprint = content_fingerprint(message)
    assert len(fingerprint) == 64 and fingerprint == content_fingerprint(message)
    for field in message.keys() - {'Attachment'}:
        same = content_fingerprint({**message, field: 'changed'}) == fingerprint
        assert same == (field in REVISION_FIELDS), field
    assert content_fingerprint({**message, 'PredID': ['x'], 'ReportTime': 'now'}) == fingerprint
    for n, attachment in enumerate(message['Attachment']):
        attachments = [*message['Attachment']]
        attachments[n] = {**attachment, 'Content': 'changed'}
        same = content_fingerprint({**message, 'Attachment': attachments}) == fingerprint
        assert same == (attachment['Name'] == RAW_ATTACHMENT), attachment['Name']


def test_missing_device_gives_no_sensor_and_a_target_holding_the_user():
    message = alert(device=None)
    assert not Validator().errors(message)
    assert 'Sensor' not in message
    assert message['Target'] == [{'Category': ['IT.Endpoints'], 'User': 'renée',
                                  'Attachment': ['File']}]


def test_missing_device_and_user_give_no_target():
    message = alert(device=None, user_name=None)
    assert not Validator().errors(message)
    assert 'Target' not in message


@pytest.mark.parametrize('sha256', ['0' * 64, BASIC['sha256'][:-1], BASIC['sha256'] + '0',
                                    'g' * 64, '', None])
def test_file_attachment_needs_a_real_sha256(sha256):
    message = alert(sha256=sha256)
    assert not Validator().errors(message)
    assert [a['Name'] for a in message['Attachment']] == ['RawAlert']
    assert 'Attachment' not in message['Target'][0]


@pytest.mark.parametrize('record', [
    alert_record(load('alert-fcs.json')),
    {'key': 'k', 'revision': 'r', 'raw': {'product': 'epp'}},
    {'key': 'k', 'revision': 'p:1', 'raw': {'metadata': {'eventType': 'NotAnEppEvent'},
                                             'event': {'CompositeId': 'k'}}},
], ids=['fcs', 'no-composite-id', 'other-event-type'])
def test_other_records_are_declined(record):
    assert CrowdStrikeConverter(SETTINGS).convert(record) == (False, record)


def test_the_packaged_schema_accepts_every_value_the_converter_can_emit():
    assert [name for _, name in PRIORITY_BANDS] == ['Critical', 'High', 'Medium', 'Low', 'Info']
    Validator().require(vocabulary(SETTINGS))



def _at(message, path):
    for key in path:
        message = message.get(key) if isinstance(message, dict) else None
    return message


def test_the_startup_vocabulary_holds_every_enumerated_value_the_fixtures_convert_to():
    probes = vocabulary(SETTINGS)
    messages = [convert(record) for record in RECORDS.values()]
    for path in [('Category',), ('Priority',), ('Status',), ('Type',), ('Analyzer', 'Category'),
                 ('Analyzer', 'Method'), ('Analyzer', 'Model')]:
        probed = {json.dumps(_at(probe, path)) for probe in probes}
        for value in (_at(message, path) for message in messages):
            assert value is None or json.dumps(value) in probed, (path, value)
