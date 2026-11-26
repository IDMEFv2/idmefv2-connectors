# pylint: disable=missing-function-docstring, too-few-public-methods
'''
Tests for the connector state and the dead-letter log
'''
import contextlib
import dataclasses
import functools
import json
import multiprocessing
import os
import signal
import sqlite3
import statistics
import time
from types import SimpleNamespace
import pytest
from . import state
from .state import DeadLetter, DeadLetterLog, Revision, StateError, StateStore

SCOPE = 'https://api.example.test|cid-a|alerts'


def opened(state_dir, scope=SCOPE):
    return contextlib.closing(StateStore(state_dir, scope))


def test_a_commit_survives_reopening(tmp_path):
    with opened(tmp_path) as store:
        store.commit({'alerts': 't1', 'stream:0': '7'},
                     {'k1': Revision('r2', 'r1'), 'k2': Revision('r1', None)})
    with opened(tmp_path) as store:
        assert (store.cursor('alerts'), store.cursor('stream:0'), store.cursor('stream:1')) \
            == ('t1', '7', None)
        assert store.revisions(['k1', 'k2', 'k3']) == {'k1': Revision('r2', 'r1'),
                                                       'k2': Revision('r1', None)}


def _commit_loop(state_dir, ready):
    store = StateStore(state_dir, SCOPE)
    keys = [f'key-{n}' for n in range(200)]
    for n in range(1, 1_000_000):
        store.commit({'alerts': str(n)}, {key: Revision(str(n), str(n)) for key in keys})
        if n == 20:
            ready.set()


@pytest.mark.parametrize('delay', [0, 0.003, 0.01, 0.03])
def test_a_process_killed_while_committing_leaves_one_complete_commit(tmp_path, delay):
    # fork, so that the child imports this package from where the test runs
    context = multiprocessing.get_context('fork')
    ready = context.Event()
    child = context.Process(target=_commit_loop, args=(tmp_path, ready), daemon=True)
    child.start()
    assert ready.wait(10), 'the child commits'
    time.sleep(delay)
    os.kill(child.pid, signal.SIGKILL)
    child.join()
    with opened(tmp_path) as store:
        position = store.cursor('alerts')
        assert int(position) >= 20
        assert set(store.revisions([f'key-{n}' for n in range(200)]).values()) \
            == {Revision(position, position)}


def test_a_second_instance_is_refused(tmp_path):
    with opened(tmp_path):
        with pytest.raises(StateError, match='another'):
            StateStore(tmp_path, SCOPE)
    with opened(tmp_path):
        pass


def test_another_scope_is_refused(tmp_path):
    with opened(tmp_path):
        pass
    with pytest.raises(StateError, match='streams'):
        StateStore(tmp_path, 'https://api.example.test|cid-a|streams')
    with opened(tmp_path):
        pass


def _corrupt_header(path):
    with open(path, 'r+b') as f:
        f.write(b'not a database at all')


def _corrupt_page(path):
    with open(path, 'r+b') as f:
        f.seek(5 * 4096)
        f.write(os.urandom(4096))


@pytest.mark.parametrize('corrupt', [_corrupt_header, _corrupt_page])
def test_a_damaged_database_is_refused(tmp_path, corrupt):
    with opened(tmp_path) as store:
        store.commit({}, {f'key-{n:06}': Revision('r', 'r') for n in range(5000)})
    corrupt(tmp_path / 'state.sqlite')
    # twice: a refused open releases the lock
    for _ in range(2):
        with pytest.raises(StateError, match='damaged'):
            StateStore(tmp_path, SCOPE)


def test_a_database_that_cannot_be_opened_is_refused(tmp_path):
    (tmp_path / 'state.sqlite').mkdir()
    # twice: a refused open releases the lock
    for _ in range(2):
        with pytest.raises(StateError, match='unreadable'):
            StateStore(tmp_path, SCOPE)


class _NoWal(sqlite3.Connection):
    '''A connection on a file system where SQLite cannot use WAL'''
    def execute(self, sql, *args):
        return super().execute('PRAGMA journal_mode' if sql == 'PRAGMA journal_mode=WAL' else sql,
                               *args)


def test_a_database_that_cannot_use_wal_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite3, 'connect', functools.partial(sqlite3.connect, factory=_NoWal))
    for _ in range(2):
        with pytest.raises(StateError, match='WAL'):
            StateStore(tmp_path, SCOPE)


def test_the_state_directory_is_private(tmp_path):
    tmp_path.chmod(0o755)
    with opened(tmp_path):
        assert tmp_path.stat().st_mode & 0o777 == 0o700


def test_eviction_drops_revisions_older_than_the_given_days(tmp_path, monkeypatch):
    day = 86400
    with opened(tmp_path) as store:
        monkeypatch.setattr(state, 'time', SimpleNamespace(time=lambda: 100 * day))
        store.commit({}, {'old': Revision('r', 'r'), 'touched': Revision('r', 'r')})
        monkeypatch.setattr(state, 'time', SimpleNamespace(time=lambda: 120 * day))
        store.commit({}, {'touched': Revision('r2', 'r'), 'new': Revision('r', None)})
        assert store.evict(19) == 1
        assert set(store.revisions(['old', 'touched', 'new'])) == {'touched', 'new'}


def test_eviction_keeps_the_keys_it_is_told_to_keep(tmp_path):
    with opened(tmp_path) as store:
        store.commit({}, {'lettered': Revision('r', None), 'other': Revision('r', 'r')})
        assert store.evict(-1, keep={'lettered'}) == 1
        assert set(store.revisions(['lettered', 'other'])) == {'lettered'}


OLD_TABLES = '''
CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE cursors (scope TEXT PRIMARY KEY, position TEXT NOT NULL);
CREATE TABLE revisions (
    key TEXT PRIMARY KEY, seen TEXT NOT NULL, delivered TEXT, updated_at REAL NOT NULL
) WITHOUT ROWID;
'''


def test_an_old_database_opens_with_its_revisions_and_gains_the_new_columns_once(tmp_path):
    with contextlib.closing(sqlite3.connect(tmp_path / 'state.sqlite')) as db:
        db.executescript(OLD_TABLES)
        db.execute("INSERT INTO meta VALUES ('scope', ?)", (SCOPE,))
        db.execute("INSERT INTO cursors VALUES ('alerts', 't1')")
        db.execute("INSERT INTO revisions VALUES ('k1', 'r2', 'r1', 0)")
        db.commit()
    for opens in range(2):
        with opened(tmp_path) as store:
            assert store.cursor('alerts') == 't1'
            assert store.revisions(['k1']) == {'k1': Revision('r2', 'r1', None, None)}
            assert store.counters() == ({} if opens == 0 else {'delivered': 1})
            store.commit({}, {'k2': Revision('r1', 'r1', 'f' * 64, 'delivered')}, {'delivered': 1})
    with opened(tmp_path) as store:
        assert store.revisions(['k1', 'k2']) == {'k1': Revision('r2', 'r1', None, None),
                                                 'k2': Revision('r1', 'r1', 'f' * 64, 'delivered')}
        assert store.counters() == {'delivered': 2}


def test_counters_add_up_across_commits_and_reopening(tmp_path):
    with opened(tmp_path) as store:
        store.commit({}, {}, {'delivered': 2, 'suppressed_noop': 1})
        store.commit({}, {}, {'delivered': 3})
        store.commit({}, {})
    with opened(tmp_path) as store:
        assert store.counters() == {'delivered': 5, 'suppressed_noop': 1}


def test_a_halt_row_survives_reopening_until_cleared(tmp_path):
    row = {'reason': 'r', 'time': '2026-11-04T00:00:00Z', 'counters': {'dead_letters': 25}}
    with opened(tmp_path) as store:
        assert store.halted() is None
        store.halt(row)
    with opened(tmp_path) as store:
        assert store.halted() == row
        assert store.clear_halt() == row
    with opened(tmp_path) as store:
        assert store.halted() is None
        assert store.clear_halt() is None


@pytest.mark.perf
def test_a_commit_of_100_records_beside_900000_revisions_takes_under_50_ms(tmp_path):
    def key(n):
        return f'52b08380ee64e4a99dde5d1ad66e0fd5:ind:6c519d8dd158539856163fcd15fa6cfa:{n:011}'
    revision = '2026-10-28T09:20:11.987654321Z'
    with opened(tmp_path) as store:
        for start in range(0, 900_000, 100_000):
            store.commit({}, {key(n): Revision(revision, revision)
                              for n in range(start, start + 100_000)})
        times = []
        for batch in range(5):
            records = {key(n): Revision(revision, revision)
                       for n in range(900_000 + batch * 100, 900_000 + (batch + 1) * 100)}
            start = time.perf_counter()
            store.commit({'alerts': revision}, records)
            times.append(time.perf_counter() - start)
        assert statistics.median(times) < 0.05, times


def letter(key, **changes):
    fields = {'time': '2026-10-30T10:00:00Z', 'reason': 'rejected', 'detail': '400 Bad Request',
              'key': key, 'revision': 'r1', 'scope': 'alerts', 'position': 'r1',
              'message': {'ID': 'id'}, 'raw': {'composite_id': key, 'note': 'line\nbreak é'}}
    return DeadLetter(**{**fields, **changes})


def test_appended_letters_are_private_json_lines(tmp_path):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    log.append(letter('a'))
    log.append(letter('b', message=None, detail=['$: error']))
    assert log.read() == [letter('a'), letter('b', message=None, detail=['$: error'])]
    lines = log.path.read_text(encoding='utf-8').splitlines()
    assert [json.loads(line)['key'] for line in lines] == ['a', 'b']
    assert log.path.stat().st_mode & 0o777 == 0o600


def test_a_torn_line_does_not_swallow_the_next_letter(tmp_path, caplog):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    log.append(letter('a'))
    with open(log.path, 'ab') as f:
        f.write(b'{"time": "2026-10-30T10:00:01Z", "rea')
    log.append(letter('b'))
    assert log.read() == [letter('a'), letter('b')]
    assert 'line 2' in caplog.text


def test_a_letter_keeps_an_unpaired_surrogate(tmp_path):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    log.append(letter('a', raw={'cmdline': 'cmd.exe /c \ud800'}))
    assert log.read() == [letter('a', raw={'cmdline': 'cmd.exe /c \ud800'})]


def test_the_log_directory_is_created_with_the_log(tmp_path):
    log = DeadLetterLog(tmp_path / 'state' / 'deadletter.jsonl')
    log.append(letter('a'))
    assert log.read() == [letter('a')]


def test_the_log_is_private_whatever_mode_it_had(tmp_path):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    log.append(letter('a'))
    log.path.chmod(0o644)
    log.append(letter('b'))
    assert log.path.stat().st_mode & 0o777 == 0o600
    log.path.chmod(0o644)
    # a temporary file a crash left behind
    log.path.with_name('deadletter.jsonl.tmp').touch(0o644)
    log.rewrite([letter('a')])
    assert log.path.stat().st_mode & 0o777 == 0o600


def test_rewrite_keeps_the_lines_that_are_not_a_letter_byte_for_byte(tmp_path, caplog):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    log.append(letter('a'))
    newer = json.dumps({**dataclasses.asdict(letter('b')), 'added_later': 1}).encode()
    garbage = b'\xff not JSON'
    with open(log.path, 'ab') as f:
        f.write(newer + b'\n' + garbage + b'\n')
    log.append(letter('c'))
    assert log.read() == [letter('a'), letter('c')]
    assert 'line 2' in caplog.text and 'line 3' in caplog.text
    log.rewrite([letter('c')])
    assert log.read() == [letter('c')]
    assert {newer, garbage} <= set(log.path.read_bytes().split(b'\n'))


def test_rewrite_replaces_every_letter(tmp_path):
    log = DeadLetterLog(tmp_path / 'deadletter.jsonl')
    for key in 'abc':
        log.append(letter(key))
    log.rewrite([letter('b')])
    assert log.read() == [letter('b')]
    assert sorted(p.name for p in tmp_path.iterdir()) == ['deadletter.jsonl']
    assert log.path.stat().st_mode & 0o777 == 0o600
    log.rewrite([])
    assert not log.read()


def test_a_missing_log_reads_as_empty(tmp_path):
    assert not DeadLetterLog(tmp_path / 'deadletter.jsonl').read()
