'''
Base connector
'''
import abc
from argparse import ArgumentParser
import json
import logging
import math
import os
import re
import sys
from typing import Union
import requests
from .configuration import Configuration
from .idmefv2client import IDMEFv2Client, RetryPolicy, TLSOptions
from .jsonconverter import JSONConverter
from .filetailer import FileTailer

class ConnectorArgumentParser(ArgumentParser):
    '''
    Base class for connector command line argument parsing:
        - add -c/--conf option to give configuration file
    '''
    def __init__(self, name: str):
        description = f"Launch the {name.capitalize()} to IDMEFv2 connector"
        super().__init__(description=description)
        self.add_argument('-c', '--conf', help='give configuration file', dest='conf_file',
                          required=True)

def _idmefv2_client(cfg: Configuration) -> IDMEFv2Client:
    '''
    Creates the IDMEFv2 HTTP client from the [idmefv2] section, where an empty key is absent.
    The password of the TLS key comes from the IDMEFV2_TLS_KEY_PASSWORD environment variable.
    '''
    def option(key):
        return cfg.get('idmefv2', key, fallback=None) or None

    tls = None
    if any(option(key) for key in ('cert', 'key', 'ca', 'approved_peers')):
        if not (option('cert') and option('ca')):
            raise ValueError('[idmefv2] TLS needs both cert and ca')
        peers = frozenset(peer.replace(':', '').lower()
                          for peer in (option('approved_peers') or '').split())
        if not all(re.fullmatch('[0-9a-f]{64}', peer) for peer in peers):
            raise ValueError('[idmefv2] approved_peers takes SHA-256 fingerprints, 64 hex digits')
        tls = TLSOptions(cert_file=option('cert'), key_file=option('key'), ca_file=option('ca'),
                         key_password=os.environ.get('IDMEFV2_TLS_KEY_PASSWORD'),
                         approved_peers=peers)
    timeout = option('timeout') or '1.0'
    try:
        seconds = float(timeout)
    except ValueError:
        seconds = math.nan
    if not 0 < seconds < math.inf:
        raise ValueError(f'[idmefv2] timeout takes seconds above 0, got {timeout}')
    retry_attempts = option('retry_attempts')
    # 20 tries already wait up to 14 minutes with the default backoff
    if retry_attempts and not (retry_attempts.isdecimal() and 1 <= int(retry_attempts) <= 20):
        raise ValueError(f'[idmefv2] retry_attempts takes an integer from 1 to 20, '
                         f'got {retry_attempts}')
    return IDMEFv2Client(cfg.get('idmefv2', 'url'),
                         login=cfg.get('idmefv2', 'login', fallback=None),
                         password=cfg.get('idmefv2', 'password', fallback=None),
                         verify=cfg.getboolean('idmefv2', 'verify', fallback=True),
                         tls=tls,
                         retry=RetryPolicy(int(retry_attempts)) if retry_attempts else None,
                         proxy=option('proxy'),
                         timeout=seconds)

class Connector(abc.ABC):
    '''
    Base class for connectors
    '''

    def __init__(self, name: str, cfg: Configuration, converter: JSONConverter):
        '''
        Main function:
            - set logging level
            - creates the IDMEFv2 HTTP client
        '''
        level = cfg.get('logging', 'level', fallback='INFO')
        log_file = cfg.get('logging', 'file', fallback=None)
        if log_file is not None:
            logging.basicConfig(level=level, filename=log_file)
        else:
            logging.basicConfig(level=level)
        self.logger = logging.getLogger(name + '-connector')
        self.logger.info("%s connector started", name)
        self.idmefv2_client = _idmefv2_client(cfg)
        self.converter = converter

    def alert(self, a: Union[str, bytes, dict]) -> bool:
        '''
        Process an alert:
            - converts parameter to JSON
            - call converter
            - if alert was converted, send it to IDMEFv2 server

        Args:
            a (Union[str,bytes,dict]): the origin alert

        Returns:
            bool: True when the IDMEFv2 server acknowledged the converted alert with a 2xx;
                False when the converter declined the alert or when the send failed
        '''
        self.logger.debug("received %s", a)
        if isinstance(a, (str, bytes)):
            alert = json.loads(a)
        else:
            alert = a
        (converted, idmefv2_alert) = self.converter.convert(alert)
        if converted:
            self.logger.info("sending IDMEFv2 alert %s", str(idmefv2_alert))
            try:
                # a redirect is no acknowledgement, and following it turns the POST into a GET
                response = self.idmefv2_client.post(idmefv2_alert, allow_redirects=False)
            except requests.HTTPError as e:
                response = e.response
            except requests.RequestException as e:
                self.logger.error('POST failed with error %s', str(e))
                return False
            if 200 <= response.status_code < 300:
                return True
            # not str(HTTPError), whose URL may carry user information
            self.logger.error('POST failed with status %d %s', response.status_code,
                              response.reason)
        return False

    @abc.abstractmethod
    def run(self):
        '''
        Connector loop, implemented in sub-classes

        Raises:
            NotImplementedError: must be implemented in concrete sub-classes
        '''
        raise NotImplementedError

class LogFileConnector(Connector):
    '''
    Runner for log file
    '''
    def __init__(self, name: str, cfg: Configuration, converter: JSONConverter, log_file_path: str):
        '''
        Main function:
            - read configuration file
            - set logging level
            - creates the IDMEFv2 HTTP client
        '''
        super().__init__(name, cfg, converter)
        self.log_file_path = log_file_path

    def run(self):
        '''
        Run the connector on a log file: loop
            - receiving JSON alert by 'tailing' the log file
            - converting alert to IDMEFv2
            - sending converted alert to IDMEFv2 server
        '''
        self.logger.info("Tailing from file %s", self.log_file_path)

        ft = FileTailer(self.log_file_path)
        try:
            ft.wait_for_file()
        except FileNotFoundError:
            self.logger.critical("cannot read file %s", self.log_file_path)
            sys.exit(1)

        for line in ft.tail():
            self.alert(line)
