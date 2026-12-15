# pylint: disable=missing-function-docstring, missing-class-docstring, too-few-public-methods
'''
Tests for the base connector: the [idmefv2] keys and the result of alert()
'''
from argparse import Namespace
import logging
import pytest
import requests
from . import connector
from .configuration import Configuration
from .idmefv2client import RetryPolicy, TLSOptions

URL = 'https://manager.localhost/'


class _Connector(connector.Connector):
    def run(self):
        pass


class _Converter:
    def __init__(self, converted=True):
        self.converted = converted

    def convert(self, alert):
        return self.converted, {'Alert': alert}


class _Client:
    '''Answers post() with a status code, or raises an exception'''
    def __init__(self, outcome):
        self.outcome, self.posted = outcome, []

    def post(self, message, **_):
        self.posted.append(message)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        response = requests.Response()
        response.status_code = self.outcome
        return response


def make(tmp_path, keys='', converter=None, manager_url=URL):
    path = tmp_path / 'connector.conf'
    path.write_text(f'[idmefv2]\nurl = {manager_url}\n{keys}', encoding='utf-8')
    return _Connector('test', Configuration(Namespace(conf_file=str(path))),
                      converter or _Converter())


@pytest.fixture(name='built')
def fixture_built(monkeypatch):
    '''The arguments of every IDMEFv2Client the connector builds'''
    calls = []
    monkeypatch.setattr(connector, 'IDMEFv2Client', lambda *args, **kwargs: calls.append(
        (args, kwargs)))
    return calls


@pytest.mark.parametrize('keys', [
    'login = admin\npassword = secret\nverify = false\n',
    'login = admin\npassword = secret\nverify = false\n'
    'cert =\nkey =\nca =\napproved_peers =\nproxy =\ntimeout =\nretry_attempts =\n',
], ids=['absent', 'empty'])
def test_without_the_new_keys_the_client_is_built_as_before(tmp_path, built, keys):
    make(tmp_path, keys)
    assert built == [((URL,), {'login': 'admin', 'password': 'secret', 'verify': False,
                               'tls': None, 'retry': None, 'proxy': None, 'timeout': 1.0})]


def test_tls_proxy_timeout_and_retry_keys_build_the_client(tmp_path, built, monkeypatch):
    monkeypatch.setenv('IDMEFV2_TLS_KEY_PASSWORD', 'secret')
    make(tmp_path, 'cert = client.pem\nkey = client.key\nca = ca.pem\n'
                   f"approved_peers = {':'.join(['AB'] * 32)}\n  {'cd' * 32}\n"
                   'proxy = http://proxy.localhost:3128\ntimeout = 10\nretry_attempts = 8\n')
    tls = TLSOptions(cert_file='client.pem', key_file='client.key', ca_file='ca.pem',
                     key_password='secret', approved_peers=frozenset({'ab' * 32, 'cd' * 32}))
    assert built == [((URL,), {'login': None, 'password': None, 'verify': True, 'tls': tls,
                               'retry': RetryPolicy(8), 'proxy': 'http://proxy.localhost:3128',
                               'timeout': 10.0})]


@pytest.mark.parametrize('keys', [
    'ca = ca.pem\n',
    'cert = client.pem\nkey = client.key\n',
    'cert = client.pem\nca = ca.pem\napproved_peers = abcd\n',
], ids=['no-cert', 'no-ca', 'short-fingerprint'])
def test_invalid_tls_keys_are_refused(tmp_path, built, keys):
    with pytest.raises(ValueError):
        make(tmp_path, keys)
    assert not built


@pytest.mark.parametrize('key, value', [
    ('timeout', '0'), ('timeout', '-1'), ('timeout', 'nan'), ('timeout', 'inf'),
    ('timeout', 'soon'),
    ('retry_attempts', '0'), ('retry_attempts', '21'), ('retry_attempts', '2.5'),
    ('retry_attempts', 'many'),
])
def test_out_of_range_timeout_and_retry_attempts_are_refused(tmp_path, built, key, value):
    with pytest.raises(ValueError, match=rf'^\[idmefv2\] {key} '):
        make(tmp_path, f'{key} = {value}\n')
    assert not built


def test_the_bounds_of_timeout_and_retry_attempts_are_accepted(tmp_path, built):
    make(tmp_path, 'timeout = 0.001\nretry_attempts = 20\n')
    make(tmp_path, 'retry_attempts = 1\n')
    assert [(kwargs['timeout'], kwargs['retry']) for _, kwargs in built] == [
        (0.001, RetryPolicy(20)), (1.0, RetryPolicy(1))]


@pytest.mark.parametrize('status', [200, 202])
def test_alert_is_true_when_the_manager_acknowledges(tmp_path, status):
    c = make(tmp_path)
    c.idmefv2_client = _Client(status)
    assert c.alert('{"k": 1}') is True
    assert c.idmefv2_client.posted == [{'Alert': {'k': 1}}]


def test_alert_is_false_and_logged_when_the_send_fails(tmp_path, caplog):
    c = make(tmp_path)
    c.idmefv2_client = _Client(requests.ConnectionError('refused'))
    assert c.alert('{"k": 1}') is False
    assert 'POST failed with error refused' in caplog.text


@pytest.mark.parametrize('status, reason', [(301, 'Moved Permanently'), (302, 'Found'),
                                            (307, 'Temporary Redirect'), (400, 'Bad Request'),
                                            (503, 'Service Unavailable')])
def test_alert_is_false_and_logged_on_any_response_outside_2xx(tmp_path, caplog, manager, status,
                                                               reason):
    manager.replies.append((status, {'Location': '/elsewhere'}))
    c = make(tmp_path, manager_url=f'http://admin:s3cret@127.0.0.1:{manager.server_port}/')
    assert c.alert('{"k": 1}') is False
    assert [(seen['method'], seen['path']) for seen in manager.seen] == [('POST', '/')]
    [error] = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert str(status) in error.getMessage() and reason in error.getMessage()
    assert 's3cret' not in caplog.text


def test_alert_is_false_when_nothing_is_converted(tmp_path):
    c = make(tmp_path, converter=_Converter(converted=False))
    c.idmefv2_client = _Client(200)
    assert c.alert({'k': 1}) is False
    assert not c.idmefv2_client.posted
