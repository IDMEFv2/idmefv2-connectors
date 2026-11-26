'''
A HTTP client POSTing IDMEFv2 messages and logging response

The tls option applies the TLS rules of draft-lehmann-idmefv2-https-transport-07, section 4.5.
'''
import dataclasses
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import random
import ssl
import time
from typing import Callable, Union
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter


@dataclasses.dataclass(frozen=True, kw_only=True)
class TLSOptions:
    '''
    Mutual TLS 1.3 options:
        - ca_file: CA certificates (PEM) validating the server, replacing the default ones
        - cert_file: client certificate chain (PEM), required since transport-07 4.5.3 asks for
          mutual authentication
        - key_file: private key of cert_file (PEM), if not in cert_file
        - key_password: password of an encrypted key_file
        - approved_peers: lowercase SHA-256 hex fingerprints of the approved server leaf
          certificates; empty means CA validation only
    '''
    ca_file: str
    cert_file: str
    key_file: str | None = None
    key_password: str | None = dataclasses.field(default=None, repr=False)
    approved_peers: frozenset[str] = frozenset()


# 408 Request Timeout, 429 Too Many Requests, 5xx: the same message may be accepted later
_TRANSIENT = frozenset({408, 429, *range(500, 600)})


def _retry_after(value: str | None) -> float | None:
    '''Seconds to wait from a Retry-After header, delay-seconds or HTTP-date (RFC 9110 10.2.3)'''
    if value is None:
        return None
    try:
        if value.isdigit():
            return float(value)
        return (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
    except (TypeError, ValueError):
        return None


@dataclasses.dataclass(frozen=True)
class RetryPolicy:
    '''
    Retries of post() on 408, 429, 5xx, network, TLS and timeout errors; other 4xx are never
    retried:
        - attempts: tries in total, at least 1
        - base, cap: after try n (from 0), wait min(cap, base * 2**n) seconds scaled by a random
          factor in [0.5, 1), or the Retry-After value of the response; a Retry-After above cap
          ends the retries, so the client never sends before the server allows it
        - sleep, random: time.sleep and random.random, replaceable in tests
    '''
    attempts: int
    base: float = 1.0
    cap: float = 60.0
    sleep: Callable[[float], None] = time.sleep
    random: Callable[[], float] = random.random

    def __post_init__(self):
        if self.attempts < 1:
            raise ValueError(f'attempts must be at least 1, got {self.attempts}')

    def delay(self, n: int, retry_after: str | None = None) -> float:
        '''Seconds to wait after try n (from 0); a Retry-After value is not capped'''
        seconds = _retry_after(retry_after)
        if seconds is None:
            # 2**64 times any sane base passes any sane cap; 2**1024 overflows a float
            return min(self.cap, self.base * 2 ** min(n, 64)) * (0.5 + self.random() / 2)
        return max(0.0, seconds)


def _policy_socket(approved_peers: frozenset[str]) -> type[ssl.SSLSocket]:
    '''
    An SSLSocket class closing the connection after the handshake, before any request byte,
    when the server certificate breaks transport-07 4.5.4: a wildcard DNS-ID, or not approved
    '''
    # SSLSocket itself leaves dup and the *msg methods unimplemented
    class PolicySocket(ssl.SSLSocket):  # pylint: disable=abstract-method
        '''SSLSocket checking the server certificate against transport-07 4.5.4'''
        def do_handshake(self, block=False):
            super().do_handshake(block)
            wildcards = [name for kind, name in self.getpeercert().get('subjectAltName', ())
                         if kind == 'DNS' and '*' in name]
            if wildcards:
                reason = f'wildcard DNS-ID {wildcards[0]} (transport-07 4.5.4)'
            elif approved_peers and hashlib.sha256(
                    self.getpeercert(binary_form=True)).hexdigest() not in approved_peers:
                reason = 'server certificate not in approved_peers (transport-07 4.5.4)'
            else:
                return
            self.close()
            raise ssl.SSLCertVerificationError(reason)
    return PolicySocket


def _ssl_context(tls: TLSOptions) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS 1.3 only offers AEAD suites with ephemeral key exchange, which meets transport-07 4.5.2
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # transport-07 4.5.1
    context.check_hostname = True  # DNS-ID against the URL host, transport-07 4.5.4
    context.hostname_checks_common_name = False  # no CN-ID, transport-07 4.5.3
    context.load_verify_locations(tls.ca_file)
    context.load_cert_chain(tls.cert_file, tls.key_file, tls.key_password)  # transport-07 4.5.3
    context.sslsocket_class = _policy_socket(tls.approved_peers)
    return context


class _TLSAdapter(HTTPAdapter):
    '''
    Uses one SSLContext for every connection, direct or through a proxy
    '''
    def __init__(self, ssl_context: ssl.SSLContext):
        self._ssl_context = ssl_context
        super().__init__(max_retries=0)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, ssl_context=self._ssl_context, **kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        return super().proxy_manager_for(proxy, ssl_context=self._ssl_context, **proxy_kwargs)


# pylint: disable=too-few-public-methods
class IDMEFv2Client:
    '''
    Class storing client configuration and sending IDMEFv2 messages
    '''
    # pylint: disable=too-many-arguments
    def __init__(self, url: str, login : str = None, password : str = None, verify : bool = True,
                 *, tls: TLSOptions | None = None, retry: RetryPolicy | None = None,
                 proxy: str | None = None, timeout: float = 1.0):
        '''
        Args:
            tls (TLSOptions): mutual TLS 1.3 per transport-07 4.5; needs an https URL, verify
                left True and an http:// proxy if any. The environment (HTTPS_PROXY,
                REQUESTS_CA_BUNDLE, .netrc) is ignored and redirects are never followed.
            retry (RetryPolicy): retries of post(); without it, post() tries once
            proxy (str): proxy URL for http and https, overriding the environment
            timeout (float): connect and read timeout of one request, in seconds
        '''
        self._url = url
        self._retry = retry or RetryPolicy(1)
        self._timeout = timeout
        # a redirect is no acknowledgement, and could lead to plain http (transport-07 4.3, 4.5.1)
        self._follow_redirects = tls is None
        # request-level, because an environment proxy would override session.proxies
        self._proxies = {'http': proxy, 'https': proxy} if proxy else None
        # no HTTP/2 (transport-07 4.3 SHOULD), because requests speaks HTTP/1.1;
        # add it when a Manager needs HTTP/2
        self._session = requests.Session()
        self._session.headers['Accept'] = 'application/json'
        if login is not None and password is not None:
            self._session.auth = (login, password)
        self._session.verify = verify
        if tls is not None:
            if verify is not True:
                raise ValueError('tls needs verify left True; give the CA in TLSOptions.ca_file')
            # no URL in the messages: it may carry user information
            if not url.lower().startswith('https://'):
                raise ValueError('tls needs an https URL')
            if proxy:
                scheme = urlsplit(proxy).scheme if '://' in proxy else ''
                # an https proxy wraps the TLS hop in TLS, which skips PolicySocket
                # (transport-07 4.5.4)
                if scheme != 'http':
                    raise ValueError(f"tls needs an http:// proxy, got scheme '{scheme}'")
            self._session.mount('https://', _TLSAdapter(_ssl_context(tls)))
            # verify=True would also load the CA bundle of requests into the TLS context
            self._session.verify = tls.ca_file
            self._session.trust_env = False

    def post(self, idmefv2: Union[str, bytes, dict], *, allow_redirects: bool = True
             ) -> requests.Response:
        '''
        Sends a IDMEFv2 message as a HTTP POST request to server configured in constructor

        Args:
            idmefv2 (dict): the IDMEFv2 message, supposed to be valid
            allow_redirects (bool): False returns a 3xx response instead of following it;
                always False with tls

        Returns:
            requests.Response: the response

        Raises:
            requests.HTTPError: on a 4xx or 5xx response, after the retries
            requests.RequestException: on a network or TLS error, after the retries
        '''
        kwargs = {'timeout' : self._timeout, 'proxies': self._proxies,
                  'allow_redirects': allow_redirects and self._follow_redirects}
        if isinstance(idmefv2, dict):
            kwargs ['json'] = idmefv2
        else:
            kwargs ['data'] = idmefv2
            kwargs['headers'] = {'Content-Type':'application/json'}
        for n in range(self._retry.attempts - 1):
            try:
                r = self._session.post(self._url, **kwargs)
            # SSLError is a ConnectionError; ChunkedEncodingError is a response cut by the network
            except (requests.ConnectionError, requests.Timeout,
                    requests.exceptions.ChunkedEncodingError):
                delay = self._retry.delay(n)
            else:
                if r.status_code not in _TRANSIENT:
                    break
                delay = self._retry.delay(n, r.headers.get('Retry-After'))
                if delay > self._retry.cap:
                    break
            self._retry.sleep(delay)
        else:  # the last try, or the only one: its error or response is final
            r = self._session.post(self._url, **kwargs)
        r.raise_for_status()
        return r
