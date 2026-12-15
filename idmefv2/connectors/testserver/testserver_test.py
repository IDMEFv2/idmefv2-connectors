# pylint: disable=missing-function-docstring
'''
Tests for the test server
'''
import json
from pathlib import Path
import sys
import threading
import pytest
import requests
from .__main__ import make_server, parse_options

HERE = Path(__file__).parent


@pytest.fixture(name='post')
def fixture_post(monkeypatch):
    servers = []

    def post(body, *args):
        monkeypatch.setattr(sys, 'argv', ['testserver', '--port', '0', *args])
        httpd = make_server(parse_options())
        servers.append(httpd)
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        return requests.post(f'http://127.0.0.1:{httpd.server_port}/', data=body, timeout=10)

    yield post
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture(name='schema')
def fixture_schema(tmp_path):
    path = tmp_path / 'schema.json'
    path.write_text(json.dumps({
        '$schema': 'http://json-schema.org/draft-04/schema#',
        'type': 'object',
        'properties': {
            'Category': {'enum': ['good']},
            'Data': {'type': 'array', 'items': {'$ref': '#/definitions/missing'}},
        },
    }), encoding='utf-8')
    return str(path)


def test_schema_accepts_with_200_and_empty_body(post, schema):
    response = post(json.dumps({'Category': 'good'}), '--schema', schema)
    assert response.status_code == 200
    assert response.content == b''


def test_schema_rejects_with_400_and_the_error(post, schema):
    response = post(json.dumps({'Category': 'not-a-category'}), '--schema', schema)
    assert response.status_code == 400
    assert 'not-a-category' in response.text


def test_schema_unresolvable_ref_is_a_400(post, schema):
    response = post(json.dumps({'Data': ['x']}), '--schema', schema)
    assert response.status_code == 400
    assert 'missing' in response.text


def test_schema_rejects_a_body_that_is_not_json_with_400(post, schema):
    assert post(b'not json', '--schema', schema).status_code == 400


def test_without_schema_validates_with_the_idmefv2_library(post):
    valid = (HERE / 'idmefv2.valid.json').read_bytes()
    invalid = (HERE / 'idmefv2.invalid.json').read_bytes()
    assert post(valid).status_code == 200
    response = post(invalid)
    assert response.status_code == 500
    assert response.text == "Additional properties are not allowed ('foo' was unexpected)\n"


def test_tls_key_needs_tls_cert(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['testserver', '--tls-key', 'server.key'])
    with pytest.raises(SystemExit):
        parse_options()
