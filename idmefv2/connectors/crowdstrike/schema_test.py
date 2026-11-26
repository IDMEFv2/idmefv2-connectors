# pylint: disable=missing-function-docstring, redefined-outer-name
'''
Tests for the packaged draft-09 schema and the validator
'''
import hashlib
import json
import pytest
from .schema import DEFAULT_SCHEMA, Validator


@pytest.fixture
def narrow(tmp_path):
    '''A validator whose schema takes one Category value and holds a $ref that does not resolve'''
    path = tmp_path / 'narrow.schema.json'
    path.write_text(json.dumps({
        '$schema': 'http://json-schema.org/draft-04/schema#',
        'properties': {'Category': {'items': {'enum': ['Malware.Other']}},
                       'Sensor': {'$ref': '#/definitions/undefined'}}}), encoding='utf-8')
    return Validator(path)


def test_the_packaged_schema_is_the_pinned_official_file():
    assert hashlib.sha256(DEFAULT_SCHEMA.read_bytes()).hexdigest() == \
        '8ca47c4966b91c7db45443afe50f205dac9850906460aa4d236e99b639dbbda2'


def test_an_unresolvable_ref_is_an_error_not_an_exception(narrow):
    assert narrow.errors({'Sensor': []}) == \
        [f'$: unresolvable $ref /definitions/undefined in {narrow.path}']


def test_require_names_every_rejected_probe(narrow):
    narrow.require([{}, {'Category': ['Malware.Other']}])
    with pytest.raises(ValueError) as excinfo:
        narrow.require([{}, {'Category': ['Theft.Data']}, {'Sensor': []}])
    assert 'rejects 2 probe message(s)' in str(excinfo.value)
    assert 'Theft.Data' in str(excinfo.value)
    assert 'Sensor' in str(excinfo.value)
