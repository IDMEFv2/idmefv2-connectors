# pylint: disable=missing-function-docstring
'''
The perf marker: tests whose result depends on the speed of the host stay out of the default
suite and run with "python -m pytest -m perf"
'''
import pytest


def pytest_configure(config):
    config.addinivalue_line('markers', 'perf: depends on the speed of the host, run with -m perf')


def pytest_collection_modifyitems(config, items):
    if 'perf' in config.getoption('markexpr'):
        return
    skip = pytest.mark.skip(reason='depends on the speed of the host, run with -m perf')
    for item in items:
        if 'perf' in item.keywords:
            item.add_marker(skip)
