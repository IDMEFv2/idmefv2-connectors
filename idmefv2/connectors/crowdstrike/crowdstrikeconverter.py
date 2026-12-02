'''
The CrowdStrike Falcon to IDMEFv2 draft-09 converter.

It converts a record {"key": str, "revision": str, "raw": dict}, where raw is an Alerts API
entity (alert_record) or an EppDetectionSummaryEvent (stream_record).
'''
import datetime
import functools
import hashlib
import json
import logging
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from ..jsonconverter import ChainJSONConverter, JSONConverter
from .categories import (CATEGORIES, FALLBACK, alt_category, category_for, stream_alt_category,
                         stream_attack)

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL,
                       'https://github.com/IDMEFv2/idmefv2-connectors#crowdstrike')

# severity floor and Priority, draft-09 5.2 Table 4
PRIORITY_BANDS = (
    (80, 'Critical'),  # rank 5
    (60, 'High'),  # rank 4
    (40, 'Medium'),  # rank 3
    (20, 'Low'),  # rank 2
    (0, 'Info'),  # rank 1
)
# draft-09 5.2 Table 3
STATUSES = {
    'new': 'Incident',  # rank 1
    'in_progress': 'Open',  # rank 2
    'reopened': 'Open',  # rank 2
    'closed': 'Closed',  # rank 3
}
_TYPE = ['Cyber']  # draft-09 5.2 Table 1 rank 0
_ANALYZER = {
    'Model': 'CrowdStrike Falcon',
    'Category': ['END.EDR'],  # draft-09 C.3 rank 22, product epp
}
_AI_TACTIC = 'CSTA0004'  # tactic Machine Learning, technique Cloud-based ML
_TARGET_CATEGORY = ['IT.Endpoints']  # draft-09 C.7 rank 19
_TARGET_ENTITIES = {'Hostname', 'IP', 'User', 'Locator'}
_SHA256 = re.compile(r'[0-9a-fA-F]{64}')
RAW_ATTACHMENT = 'RawAlert'
# the fields that change with each revision, not with the alert: ID names the revision
# (draft-09 3.3.10), PredID the delivered chain, CreateTime is updated_timestamp (alerts) or
# eventCreationTime (streams), ReportTime (draft-09 l.1468) is not emitted yet
REVISION_FIELDS = frozenset({'ID', 'PredID', 'CreateTime', 'ReportTime'})

NAME_WARNINGS = 256  # distinct stream names without an ID that a converter logs

_logger = logging.getLogger(__name__)
_unknown_statuses = set()


def message_id(key: str, revision: str) -> str:
    '''
    Returns:
        str: the UUIDv5 of one revision of one detection
    '''
    return str(uuid.uuid5(NAMESPACE, key + '\n' + revision))


def message_content(message: dict) -> dict:
    '''
    Returns:
        dict: the message without REVISION_FIELDS and without the RAW_ATTACHMENT entry of
            Attachment. Every other field is content, a field a later converter version adds
            included.
    '''
    content = {k: v for k, v in message.items() if k not in REVISION_FIELDS}
    content['Attachment'] = [a for a in message.get('Attachment', [])
                             if a.get('Name') != RAW_ATTACHMENT]
    return content


def content_fingerprint(message: dict) -> str:
    '''
    Returns:
        str: the SHA-256 (hex) of message_content(message) as sorted, compact, ASCII-escaped JSON
    '''
    # ASCII escapes encode any str, an unpaired surrogate included
    return hashlib.sha256(json.dumps(message_content(message), sort_keys=True,
                                     separators=(',', ':')).encode('ascii')).hexdigest()


def key_ref(key: str) -> str:
    '''
    Returns:
        str: the first 16 hex digits of the key's SHA-256, which log lines at INFO and above
            show instead of the key. Logs at DEBUG which key it stands for.
    '''
    ref = hashlib.sha256(key.encode('utf-8', 'surrogatepass')).hexdigest()[:16]
    _logger.debug('key %s is %s', ref, key)
    return ref


def shown(value) -> str:
    '''A source value in a log line: escaped by repr, so no control character, then cut to 64'''
    return repr(value)[:64]


def alert_record(raw: dict) -> dict:
    '''
    Returns:
        dict: the record of an Alerts API entity
    '''
    return {'key': raw['composite_id'], 'revision': raw['updated_timestamp'], 'raw': raw}


def stream_record(raw: dict, partition: str) -> dict:
    '''
    Returns:
        dict: the record of an event read from an Event Streams partition
    '''
    return {'key': raw['event']['CompositeId'],
            'revision': f'{partition}:{raw["metadata"]["offset"]}', 'raw': raw}


@dataclass(frozen=True)
class Settings:
    '''
    The configuration values a message carries. entities maps a CID to (EntityId, EntityName).
    '''
    version: str = '2.D.V09'
    analyzer_name: str = 'crowdstrike-falcon'
    organisation_name: str | None = None
    organisation_id: str | None = None
    entity_id: str | None = None
    entity_name: str | None = None
    entities: dict[str, tuple[str, str]] = field(default_factory=dict)

    def entity(self, cid: str | None) -> tuple[str | None, str | None]:
        '''
        Returns:
            tuple: (EntityId, EntityName) of the CID
        '''
        return self.entities.get(cid, (self.entity_id, self.entity_name))


def prune(value):
    '''
    Returns:
        the value without None, empty strings, empty lists and empty dicts, at any depth
    '''
    empty = (None, '', [], {})
    if isinstance(value, dict):
        pruned = {k: prune(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v not in empty}
    if isinstance(value, list):
        return [v for v in map(prune, value) if v not in empty]
    return value


def _get(obj, *path):
    for key in path:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj


def _at(*path) -> tuple:
    '''A template call reading path in the raw record, None when absent'''
    return (_get, '$.raw', *path)


def _const(value):
    '''A template call returning value, which a template must not parse as a JSONPath'''
    return lambda: value


def _entity_uuid(prefix: str, value: str | None) -> str | None:
    return str(uuid.uuid5(NAMESPACE, prefix + value)) if value else None


def _priority(counters: Counter, key: str, severity) -> str | None:
    if isinstance(severity, int) and not isinstance(severity, bool) and 0 <= severity <= 100:
        return next(name for floor, name in PRIORITY_BANDS if severity >= floor)
    if severity is not None:
        counters['severity_invalid'] += 1
        _logger.warning('severity %s of key %s is not an integer from 0 to 100, Priority left '
                        'out', shown(severity), key_ref(key))
    return None


def _method(tactic_id) -> list[str] | None:
    return ['AI'] if tactic_id == _AI_TACTIC else None  # draft-09 C.5 rank 1


def _status(value) -> list[str] | None:
    status = STATUSES.get(value) if isinstance(value, str) else None
    if status:
        return [status]
    if value is not None and (text := shown(value)) not in _unknown_statuses:
        _unknown_statuses.add(text)
        _logger.warning('status %s has no IDMEFv2 Status, left out', text)
    return None


def _rfc3339_ms(epoch_ms: int | None) -> str | None:
    if epoch_ms is None:
        return None
    seconds, ms = divmod(epoch_ms, 1000)
    time = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return f'{time:%Y-%m-%dT%H:%M:%S}.{ms:03d}Z'


def _target(target: dict) -> dict | None:
    '''The target, None when it names no impacted entity'''
    return target if prune(target).keys() & _TARGET_ENTITIES else None


def _sensor_model(agent_version) -> str | None:
    return f'CrowdStrike Falcon Sensor {agent_version}' if agent_version else None


def _platform_note(platform_name, os_version) -> str:
    return ' / '.join(part for part in (platform_name, os_version) if part)


def _file_hash(sha256) -> list[str] | None:
    if isinstance(sha256, str) and _SHA256.fullmatch(sha256) and sha256.strip('0'):
        return ['sha256:' + sha256]
    return None


def _file_attachment(filename, sha256, filepath) -> dict | None:
    hashes = _file_hash(sha256)
    if not hashes:
        return None
    return {'Name': 'File', 'FileName': filename, 'Hash': hashes, 'Note': filepath}


def _target_attachment(sha256) -> list[str] | None:
    return ['File'] if _file_hash(sha256) else None


def _raw_attachment(raw: dict) -> dict:
    content = json.dumps(raw, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    data = content.encode('utf-8')
    return {
        'Name': RAW_ATTACHMENT,
        'ContentType': 'application/json',
        'ContentEncoding': 'json',  # draft-09 5.7 l.2154
        'Content': content,
        'Size': len(data),
        'Hash': ['sha256:' + hashlib.sha256(data).hexdigest()],
    }


def _common(settings: Settings, cid: tuple) -> dict:
    '''The template part both record shapes share; cid reads the record's CID'''
    return {
        'Version': _const(settings.version),
        'ID': (message_id, '$.key', '$.revision'),
        'OrganisationName': _const(settings.organisation_name),
        'OrganisationId': _const(settings.organisation_id),
        'EntityId': (lambda c: settings.entity(c)[0], cid),
        'EntityName': (lambda c: settings.entity(c)[1], cid),
        'Type': _TYPE,
    }


def vocabulary(settings: Settings) -> list[dict]:
    '''
    Returns:
        list[dict]: one message per value of a schema enumeration the converter can emit, for the
            startup check Validator.require
    '''
    def probe(**fields):
        return {'Version': settings.version, 'ID': message_id('probe', '0'),
                'CreateTime': '2026-01-01T00:00:00Z', 'Analyzer': {}, **fields}

    sha256 = '0' * 63 + '1'
    return ([probe(Category=[category]) for category in sorted({*CATEGORIES.values(), FALLBACK})]
            + [probe(Priority=name) for _, name in PRIORITY_BANDS]
            + [probe(Status=[status]) for status in sorted(set(STATUSES.values()))]
            + [probe(Type=_TYPE,
                     Analyzer={**_ANALYZER, 'Method': _method(_AI_TACTIC)},
                     Target=[{'Category': _TARGET_CATEGORY,
                              'Attachment': _target_attachment(sha256)}],
                     Attachment=[_raw_attachment({}), _file_attachment('f', sha256, 'p')])])


class _AlertConverter(JSONConverter):
    def __init__(self, settings: Settings, counters: Counter):
        cid = _at('cid')
        # SAMPLE: a field name whose only public source is the Elastic integration's sample
        device_id = _at('device', 'device_id')  # SAMPLE
        hostname = _at('device', 'hostname')  # SAMPLE
        local_ip = _at('device', 'local_ip')  # SAMPLE
        sha256 = _at('sha256')  # SAMPLE
        super().__init__({
            **_common(settings, cid),
            'CreateTime': _at('updated_timestamp'),
            'StartTime': _at('timestamp'),
            'Category': (lambda raw: [category_for(raw)], '$.raw'),
            'AltCategory': (alt_category, '$.raw'),
            'Priority': (functools.partial(_priority, counters), '$.key', _at('severity')),
            'Status': (_status, _at('status')),
            'Description': _at('description'),
            'Note': _at('pattern_disposition_description'),  # SAMPLE
            'Ref': [_at('falcon_host_link')],  # SAMPLE
            'AltNames': [_at('composite_id')],
            'Analyzer': {
                'ID': (_entity_uuid, 'analyzer:', cid),
                'Name': _const(settings.analyzer_name),
                **_ANALYZER,
                'Method': (_method, _at('tactic_id')),
            },
            'Sensor': [{
                'ID': (_entity_uuid, 'sensor:', device_id),
                'Name': device_id,
                'Hostname': hostname,
                'IP': local_ip,
                'Model': (_sensor_model, _at('device', 'agent_version')),  # SAMPLE
            }],
            'Target': [(_target, {
                'ID': (_entity_uuid, 'device:', device_id),
                'Hostname': hostname,
                'IP': local_ip,
                'Category': _TARGET_CATEGORY,
                'User': _at('user_name'),  # SAMPLE
                'Note': (_platform_note, _at('device', 'platform_name'),  # SAMPLE
                         _at('device', 'os_version')),  # SAMPLE
                'Attachment': (_target_attachment, sha256),
            })],
            'Attachment': [
                (_raw_attachment, '$.raw'),
                (_file_attachment, _at('filename'), sha256, _at('filepath')),  # SAMPLE
            ],
        })

    def filter(self, src: dict) -> bool:
        raw = src.get('raw')
        return isinstance(raw, dict) and 'composite_id' in raw and raw.get('product') == 'epp'


class _StreamConverter(JSONConverter):
    def __init__(self, settings: Settings, counters: Counter):
        self._counters, self._warned = counters, set()  # per instance, so tests stay independent
        # every stream field name below comes from samples or CrowdStrike code only
        agent_id = _at('event', 'AgentId')
        hostname = _at('event', 'Hostname')
        local_ip = _at('event', 'LocalIP')
        sha256 = _at('event', 'SHA256String')
        super().__init__({
            **_common(settings, _at('metadata', 'customerIDString')),
            'CreateTime': (_rfc3339_ms, _at('metadata', 'eventCreationTime')),
            'Category': (lambda attack: [category_for(attack)], '$.attack'),
            'AltCategory': (stream_alt_category, '$.attack', '$.unknown'),
            # TODO(verify) the scale
            'Priority': (functools.partial(_priority, counters), '$.key', _at('event', 'Severity')),
            'Description': _at('event', 'Description'),
            'Note': _at('event', 'PatternDispositionDescription'),
            'Ref': [_at('event', 'FalconHostLink')],
            'AltNames': [_at('event', 'CompositeId')],
            'Analyzer': {
                'ID': (_entity_uuid, 'analyzer:', _at('metadata', 'customerIDString')),
                'Name': _const(settings.analyzer_name),
                **_ANALYZER,
                'Method': (_method, (_get, '$.attack', 'tactic_id')),
            },
            'Sensor': [{
                'ID': (_entity_uuid, 'sensor:', agent_id),
                'Name': agent_id,
                'Hostname': hostname,
                'IP': local_ip,
            }],
            'Target': [(_target, {
                'ID': (_entity_uuid, 'device:', agent_id),
                'Hostname': hostname,
                'IP': local_ip,
                'Category': _TARGET_CATEGORY,
                'User': _at('event', 'UserName'),
                'Attachment': (_target_attachment, sha256),
            })],
            'Attachment': [
                (_raw_attachment, '$.raw'),
                (_file_attachment, _at('event', 'FileName'), sha256, _at('event', 'FilePath')),
            ],
        })

    def filter(self, src: dict) -> bool:
        return _get(src, 'raw', 'metadata', 'eventType') == 'EppDetectionSummaryEvent'

    def convert(self, src: dict) -> tuple[bool, dict]:
        '''Resolves the event's names once, warns once per name without an ID and counts the
        record, then fills the template with the result as attack and unknown'''
        if not self.filter(src):
            return (False, src)
        attack, unknown = stream_attack(_get(src, 'raw', 'event') or {})
        if unknown:
            self._counters['name_unknown'] += 1
        for name in unknown:
            if name in self._warned or len(self._warned) > NAME_WARNINGS:
                continue
            self._warned.add(name)
            if len(self._warned) > NAME_WARNINGS:
                _logger.warning('%d stream names had no ID; later ones are not logged',
                                NAME_WARNINGS)
                continue
            tactic, technique = name
            what = f'technique {shown(technique)} of tactic {shown(tactic)}' if technique \
                else f'tactic {shown(tactic)}'
            _logger.warning('stream %s has no ID in its event or names.csv, so it is only in '
                            'AltCategory; key %s, logged once per name', what, key_ref(src['key']))
        return super().convert({**src, 'attack': attack, 'unknown': unknown})


class CrowdStrikeConverter(ChainJSONConverter):
    '''
    Converts an Alerts API entity with product epp or an EppDetectionSummaryEvent and declines
    any other record. counters['severity_invalid'] counts the records whose severity was
    present but not an integer from 0 to 100, counters['name_unknown'] the stream records with a
    tactic or technique name that has no ID.
    '''
    def __init__(self, settings: Settings):
        self.counters = Counter()
        super().__init__(_AlertConverter(settings, self.counters),
                         _StreamConverter(settings, self.counters))

    def convert(self, src: dict) -> tuple[bool, dict]:
        converted, message = super().convert(src)
        return (converted, prune(message) if converted else message)
