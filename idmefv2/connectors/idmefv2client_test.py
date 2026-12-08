# pylint: disable=missing-function-docstring, missing-class-docstring
'''
Tests for the IDMEFv2 client against in-process HTTP servers, with the test PKI of testdata/tls
'''
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
import pytest
import requests
from .idmefv2client import IDMEFv2Client, RetryPolicy, TLSOptions
from .testserver.__main__ import make_server, parse_options

PKI = Path(__file__).parent / 'testdata' / 'tls'
FAR_FUTURE, PAST = 'Fri, 31 Dec 9999 23:59:59 GMT', 'Thu, 01 Jan 1970 00:00:00 GMT'
MESSAGE = {'Version': '2.D.V09', 'ID': '09db946e-673e-49af-b4b2-a8cd9da58de6'}
VALID_MESSAGE = (Path(__file__).parent / 'testserver' / 'idmefv2.valid.json').read_bytes()
TLS13_SUITES = {'TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256',
                'TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_8_SHA256'}


class _Server(ThreadingHTTPServer):
    def __init__(self, handler, tls, replies):
        super().__init__(('127.0.0.1', 0), handler)
        self.tls, self.seen, self.replies = tls, [], list(replies)

    def handle_error(self, request, client_address):
        pass  # refused handshakes and dropped connections are what the tests provoke


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _reply(self, body: bytes):
        tls = (self.connection.version(), self.connection.cipher()[0]) if self.server.tls else None
        self.server.seen.append({'method': self.command, 'path': self.path, 'body': body,
                                 'headers': self.headers, 'peer': self.client_address, 'tls': tls})
        status, headers = self.server.replies.pop(0) if self.server.replies else (200, {})
        if status is None:  # answer after the client timeout
            time.sleep(0.5)
            status = 200
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):  # pylint: disable=invalid-name
        self._reply(self.rfile.read(int(self.headers['Content-Length'])))

    def do_GET(self):  # pylint: disable=invalid-name
        self._reply(b'')

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass


class _CutBody(_Handler):
    '''Closes the connection in the middle of the first response body'''
    def do_POST(self):
        if self.server.seen:
            super().do_POST()
            return
        self.server.seen.append(self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(200)
        self.send_header('Content-Length', '10')
        self.end_headers()
        self.wfile.write(b'ab')
        self.close_connection = True


class _Tunnel(BaseHTTPRequestHandler):
    '''A CONNECT proxy'''
    def do_CONNECT(self):  # pylint: disable=invalid-name
        self.server.seen.append(self.path)
        host, port = self.path.rsplit(':', 1)
        upstream = socket.create_connection((host, int(port)))
        self.send_response(200)
        self.end_headers()
        threading.Thread(target=_pump, args=(upstream, self.connection), daemon=True).start()
        _pump(self.connection, upstream)

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass


def _pump(source: socket.socket, sink: socket.socket):
    with contextlib.suppress(OSError):  # either side may close first
        while data := source.recv(65536):
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)


@pytest.fixture(autouse=True, name='localhost')
def fixture_localhost(monkeypatch):
    '''Every *.localhost name is the loopback address (RFC 6761), whatever the host resolver says'''
    resolve = socket.getaddrinfo
    monkeypatch.setattr(socket, 'getaddrinfo', lambda host, *args, **kwargs: resolve(
        '127.0.0.1' if host.endswith('localhost') else host, *args, **kwargs))


@pytest.fixture(name='serve')
def fixture_serve():
    servers = []

    def serve(cert='server', tls=True, tls_max=None, replies=(), handler=_Handler):
        httpd = _Server(handler, tls, replies)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(PKI / f'{cert}.pem', PKI / f'{cert}.key')
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(PKI / 'ca.pem')
            if tls_max is not None:
                context.maximum_version = tls_max
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(httpd)
        return httpd

    yield serve
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def url(httpd, host='localhost', scheme='https'):
    return f'{scheme}://{host}:{httpd.server_port}/'


def tls_client(server_url, *, proxy=None, retry=None, timeout=1.0, **tls):
    options = {'cert_file': str(PKI / 'client.pem'), 'key_file': str(PKI / 'client.key'),
               'ca_file': str(PKI / 'ca.pem')} | tls
    return IDMEFv2Client(server_url, tls=TLSOptions(**options), proxy=proxy, retry=retry,
                         timeout=timeout)


def policy(slept, attempts=3):
    '''A RetryPolicy recording its waits, with random() at its top: each wait is base * 2**n'''
    return RetryPolicy(attempts, sleep=slept.append, random=lambda: 1.0)


def closed_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def test_mutual_tls_13_post_is_acknowledged(serve):
    httpd = serve()
    response = tls_client(url(httpd)).post(MESSAGE)
    assert response.status_code == 200
    [seen] = httpd.seen
    assert json.loads(seen['body']) == MESSAGE
    version, cipher = seen['tls']
    assert version == 'TLSv1.3'
    assert cipher in TLS13_SUITES


def test_tls_trusts_only_the_configured_ca(serve):
    client = tls_client(url(serve()))
    assert client.post(MESSAGE).status_code == 200
    # session.verify = True would load the CA bundle of requests into this context
    context = client._session.adapters['https://']._ssl_context  # pylint: disable=protected-access
    assert context.cert_store_stats()['x509_ca'] == 1


def test_tls_options_need_a_client_certificate():
    with pytest.raises(TypeError, match='cert_file'):
        TLSOptions(ca_file=str(PKI / 'ca.pem'))  # pylint: disable=missing-kwoa


def test_the_client_key_may_be_in_the_certificate_file(serve, tmp_path):
    chain = tmp_path / 'client-and-key.pem'
    chain.write_bytes((PKI / 'client.pem').read_bytes() + (PKI / 'client.key').read_bytes())
    assert tls_client(url(serve()), cert_file=str(chain), key_file=None).post(MESSAGE).ok


def test_an_encrypted_client_key_is_opened_with_its_password(serve):
    options = {'key_file': str(PKI / 'client.encrypted.key'), 'key_password': 'test-only'}
    assert tls_client(url(serve()), **options).post(MESSAGE).status_code == 200
    assert 'test-only' not in repr(TLSOptions(ca_file='ca.pem', cert_file='client.pem',
                                              key_password='test-only'))


@pytest.mark.parametrize('cert, host, tls_max, reason', [
    ('server', 'localhost', ssl.TLSVersion.TLSv1_2, 'VERSION'),
    ('wildcard', 'a.lo.localhost', None, 'wildcard DNS-ID'),
    ('cnonly', 'localhost', None, 'Hostname mismatch'),
    ('server', 'other.localhost', None, 'Hostname mismatch'),
    ('other-server', 'localhost', None, 'CERTIFICATE_VERIFY_FAILED'),
], ids=['tls12-only', 'wildcard', 'cn-only', 'wrong-host', 'unknown-ca'])
def test_the_tls_policy_refuses_the_server_before_the_body_is_sent(serve, cert, host, tls_max,
                                                                  reason):
    httpd = serve(cert=cert, tls_max=tls_max)
    with pytest.raises(requests.exceptions.SSLError, match=reason):
        tls_client(url(httpd, host)).post(MESSAGE)
    assert not httpd.seen


def test_approved_peers_pin_the_server_certificate(serve):
    httpd = serve()
    pem = (PKI / 'server.pem').read_text(encoding='ascii')
    approved = frozenset({hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()})
    assert tls_client(url(httpd), approved_peers=approved).post(MESSAGE).status_code == 200
    with pytest.raises(requests.exceptions.SSLError, match='approved_peers'):
        tls_client(url(httpd), approved_peers=frozenset({'00' * 32})).post(MESSAGE)
    assert len(httpd.seen) == 1


def test_tls_ignores_the_environment_proxy_and_ca_bundle(serve, monkeypatch):
    for name in ('NO_PROXY', 'no_proxy'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('HTTPS_PROXY', f'http://127.0.0.1:{closed_port()}')
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', str(PKI / 'other-ca.pem'))
    assert tls_client(url(serve())).post(MESSAGE).status_code == 200
    with pytest.raises(requests.exceptions.SSLError, match='CERTIFICATE_VERIFY_FAILED'):
        tls_client(url(serve(cert='other-server'))).post(MESSAGE)


def test_tls_goes_through_the_explicit_http_proxy_under_the_same_policy(serve):
    httpd, wildcard, proxy = serve(), serve(cert='wildcard'), serve(tls=False, handler=_Tunnel)
    proxy_url = url(proxy, '127.0.0.1', 'http')
    assert tls_client(url(httpd), proxy=proxy_url).post(MESSAGE).status_code == 200
    assert proxy.seen == [f'localhost:{httpd.server_port}']
    assert httpd.seen[0]['tls'][0] == 'TLSv1.3'
    with pytest.raises(requests.exceptions.SSLError, match='wildcard DNS-ID'):
        tls_client(url(wildcard, 'a.lo.localhost'), proxy=proxy_url).post(MESSAGE)
    with pytest.raises(requests.exceptions.SSLError, match='approved_peers'):
        tls_client(url(httpd), proxy=proxy_url, approved_peers=frozenset({'00' * 32})).post(MESSAGE)
    assert not wildcard.seen
    assert len(httpd.seen) == 1


@pytest.mark.parametrize('proxy, scheme', [
    ('https://user:s3cret@proxy.localhost:3128', 'https'),
    ('socks5://user:s3cret@proxy.localhost:1080', 'socks5'),
    ('user:s3cret@proxy.localhost:3128', ''),
], ids=['https', 'socks5', 'no-scheme'])
def test_tls_refuses_a_proxy_that_is_not_http(proxy, scheme):
    with pytest.raises(ValueError, match=f"scheme '{scheme}'") as error:
        tls_client('https://localhost/', proxy=proxy)
    assert 's3cret' not in str(error.value)


def test_posts_reuse_one_tcp_connection(serve):
    httpd = serve()
    client = tls_client(url(httpd))
    for _ in range(3):
        client.post(MESSAGE)
    assert len(httpd.seen) == 3
    assert len({seen['peer'] for seen in httpd.seen}) == 1


def test_tls_never_follows_a_redirect(serve):
    httpd = serve(replies=[(302, {'Location': '/elsewhere'})] * 2)
    client = tls_client(url(httpd))
    assert client.post(MESSAGE, allow_redirects=False).status_code == 302
    assert client.post(MESSAGE).status_code == 302
    assert [seen['method'] for seen in httpd.seen] == ['POST', 'POST']


@pytest.mark.parametrize('verify, scheme', [(False, 'https'), (True, 'http')])
def test_tls_refuses_an_unverified_or_cleartext_configuration(verify, scheme):
    with pytest.raises(ValueError) as error:
        IDMEFv2Client(f'{scheme}://admin:s3cret@localhost/', verify=verify,
                      tls=TLSOptions(ca_file=str(PKI / 'ca.pem'), cert_file=str(PKI / 'client.pem'),
                                     key_file=str(PKI / 'client.key')))
    assert 's3cret' not in str(error.value)


def test_without_options_the_request_is_unchanged_but_accepts_json(serve):
    httpd = serve(tls=False, replies=[(200, {}), (200, {}), (503, {})])
    client = IDMEFv2Client(url(httpd, scheme='http'))
    assert client.post(MESSAGE).status_code == 200
    assert client.post(json.dumps(MESSAGE)).status_code == 200
    with pytest.raises(requests.HTTPError):
        client.post(MESSAGE)
    assert [(seen['method'], seen['path'], seen['headers']['Content-Type'],
             seen['headers']['Accept'], json.loads(seen['body'])) for seen in httpd.seen] == [
        ('POST', '/', 'application/json', 'application/json', MESSAGE)] * 3


@pytest.mark.parametrize('replies, waits', [
    ([(408, {})], [1.0]),
    ([(429, {})], [1.0]),
    ([(429, {'Retry-After': '2'})], [2.0]),
    ([(429, {'Retry-After': '60'})], [60.0]),
    ([(503, {'Retry-After': PAST})], [0.0]),
    ([(503, {'Retry-After': 'soon'})], [1.0]),
    ([(503, {'Retry-After': '\u00b2'})], [1.0]),
    ([(500, {})], [1.0]),
    ([(503, {}), (503, {})], [1.0, 2.0]),
], ids=['408', '429', '429-retry-after', '429-retry-after-at-cap', '503-http-date-past',
        '503-retry-after-invalid', '503-retry-after-not-ascii', '500', '503-503'])
def test_transient_failures_are_retried_until_acknowledged(serve, replies, waits):
    httpd, slept = serve(replies=replies), []
    assert tls_client(url(httpd), retry=policy(slept)).post(MESSAGE).status_code == 200
    assert slept == waits
    assert len(httpd.seen) == len(waits) + 1


@pytest.mark.parametrize('status, retry_after', [(429, '61'), (503, FAR_FUTURE)],
                         ids=['429-seconds', '503-http-date'])
def test_a_retry_after_beyond_the_cap_makes_the_response_final(serve, status, retry_after):
    httpd, slept = serve(replies=[(status, {'Retry-After': retry_after})]), []
    with pytest.raises(requests.HTTPError) as error:
        tls_client(url(httpd), retry=policy(slept)).post(MESSAGE)
    assert error.value.response.status_code == status
    assert not slept
    assert len(httpd.seen) == 1


def test_retry_stops_at_the_last_attempt(serve):
    httpd, slept = serve(replies=[(503, {})] * 3), []
    with pytest.raises(requests.HTTPError) as error:
        tls_client(url(httpd), retry=policy(slept)).post(MESSAGE)
    assert error.value.response.status_code == 503
    assert slept == [1.0, 2.0]
    assert len(httpd.seen) == 3


@pytest.mark.parametrize('status', [400, 404])
def test_other_4xx_are_never_retried(serve, status):
    httpd, slept = serve(replies=[(status, {})]), []
    with pytest.raises(requests.HTTPError) as error:
        tls_client(url(httpd), retry=policy(slept)).post(MESSAGE)
    assert error.value.response.status_code == status
    assert not slept
    assert len(httpd.seen) == 1


@pytest.mark.parametrize('status', [503, 429])
def test_backoff_doubles_up_to_the_cap_with_jitter(serve, status):
    httpd, slept = serve(replies=[(status, {})] * 5), []
    retry = RetryPolicy(6, base=0.5, cap=3.0, sleep=slept.append, random=lambda: 0.0)
    assert tls_client(url(httpd), retry=retry).post(MESSAGE).status_code == 200
    assert slept == [0.25, 0.5, 1.0, 1.5, 1.5]


def test_network_and_tls_errors_are_retried_then_raised(serve):
    for server_url, error in [
            (f'https://localhost:{closed_port()}/', requests.ConnectionError),
            (url(serve(cert='wildcard'), 'a.lo.localhost'), requests.exceptions.SSLError)]:
        slept = []
        with pytest.raises(error):
            tls_client(server_url, retry=policy(slept)).post(MESSAGE)
        assert slept == [1.0, 2.0]


def test_a_response_cut_in_its_body_is_retried(serve):
    httpd, slept = serve(handler=_CutBody), []
    assert tls_client(url(httpd), retry=policy(slept)).post(MESSAGE).status_code == 200
    assert slept == [1.0]
    assert len(httpd.seen) == 2


def test_a_timeout_is_retried(serve):
    httpd, slept = serve(replies=[(None, {})]), []
    assert tls_client(url(httpd), retry=policy(slept), timeout=0.2).post(MESSAGE).status_code == 200
    assert slept == [1.0]


def test_the_backoff_of_a_late_attempt_is_the_cap():
    assert RetryPolicy(2000, cap=60.0, random=lambda: 1.0).delay(1999) == 60.0


def test_retry_needs_one_attempt():
    with pytest.raises(ValueError):
        RetryPolicy(0)


@pytest.fixture(name='testserver')
def fixture_testserver(monkeypatch):
    '''The testserver of this package, serving mutual TLS 1.3 with the test PKI'''
    monkeypatch.setattr(sys, 'argv', ['testserver', '--port', '0', '--tls-cert',
                                      str(PKI / 'server.pem'), '--tls-key', str(PKI / 'server.key'),
                                      '--tls-ca', str(PKI / 'ca.pem')])
    httpd = make_server(parse_options())
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_the_tls_testserver_takes_mutual_tls_13_over_persistent_http11(testserver):
    accepted, accept = [], testserver.get_request
    testserver.get_request = lambda: accepted.append(1) or accept()
    client = tls_client(url(testserver))
    responses = [client.post(VALID_MESSAGE) for _ in range(3)]
    assert [response.status_code for response in responses] == [200] * 3
    assert responses[0].raw.version == 11
    assert len(accepted) == 1
    with pytest.raises(requests.ConnectionError):  # no client certificate
        requests.post(url(testserver), data=VALID_MESSAGE, verify=str(PKI / 'ca.pem'), timeout=5)
    tls12 = ssl.create_default_context(cafile=str(PKI / 'ca.pem'))
    tls12.minimum_version = ssl.TLSVersion.TLSv1_2
    tls12.maximum_version = ssl.TLSVersion.TLSv1_2
    tls12.load_cert_chain(PKI / 'client.pem', PKI / 'client.key')
    with socket.create_connection(('127.0.0.1', testserver.server_port)) as sock:
        with pytest.raises(ssl.SSLError, match='VERSION'):
            tls12.wrap_socket(sock, server_hostname='localhost')


def test_an_idle_client_does_not_block_the_tls_testserver(testserver):
    with socket.create_connection(('127.0.0.1', testserver.server_port)):  # sends no ClientHello
        response = tls_client(url(testserver), timeout=2.0).post(VALID_MESSAGE)
    assert response.status_code == 200
