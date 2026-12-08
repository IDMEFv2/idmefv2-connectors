'''
Fixtures shared by the tests of the connectors package and of its connectors
'''
import threading
import pytest
from .idmefv2client_test import _Handler, _Server


@pytest.fixture(name='manager')
def fixture_manager():
    '''A plain http Manager answering each POST with the status the test sets'''
    httpd = _Server(_Handler, False, [])
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()
