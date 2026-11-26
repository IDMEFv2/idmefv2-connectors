'''
The connector state: cursors and revisions in state_dir/state.sqlite, and the dead-letter log

One connector instance at a time uses a state directory: StateStore holds an exclusive lock on
state_dir/lock until it is closed.
'''
import dataclasses
import fcntl
import json
import logging
import os
import sqlite3
import time
from pathlib import Path
from typing import NamedTuple

_logger = logging.getLogger(__name__)

_TABLES = '''
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (scope TEXT PRIMARY KEY, position TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS revisions (
    key TEXT PRIMARY KEY, seen TEXT NOT NULL, delivered TEXT, updated_at REAL NOT NULL,
    fingerprint TEXT, outcome TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
'''
_ADDED_COLUMNS = (('fingerprint', 'TEXT'), ('outcome', 'TEXT'))
_REVISION_COLUMNS = 'seen, delivered, fingerprint, outcome'


class StateError(Exception):
    '''The state directory is in use, damaged, or belongs to another scope'''


class Revision(NamedTuple):
    '''
    What the connector knows of one key:
        - seen: the last revision with a terminal outcome
        - delivered: the last revision the Manager acknowledged, the only PredID target
        - fingerprint: content_fingerprint of delivered's message; None without delivered or
          when delivered was stored before the fingerprint column existed, which then never
          matches
        - outcome: the kind of seen's outcome; None when seen was stored before the outcome column
          existed
    '''
    seen: str | None = None
    delivered: str | None = None
    fingerprint: str | None = None
    outcome: str | None = None


def _lock(path: Path) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise StateError(f'{path} is held by another connector instance') from None
    return fd


def _prepare(db: sqlite3.Connection, path: Path, scope_meta: str):
    (mode,) = db.execute('PRAGMA journal_mode=WAL').fetchone()
    if mode != 'wal':
        raise StateError(f'{path} cannot use WAL, its journal mode stays {mode}')
    db.execute('PRAGMA synchronous=FULL')
    problems = [row[0] for row in db.execute('PRAGMA integrity_check')]
    if problems != ['ok']:
        raise StateError(f'{path} is damaged: integrity_check: {problems[:5]}')
    with db:
        db.executescript(_TABLES)
        db.execute("INSERT OR IGNORE INTO meta VALUES ('scope', ?)", (scope_meta,))
    (stored,) = db.execute("SELECT value FROM meta WHERE name = 'scope'").fetchone()
    if stored != scope_meta:
        raise StateError(f'{path} belongs to {stored!r}, not {scope_meta!r}')
    columns = {row[1] for row in db.execute('PRAGMA table_info(revisions)')}
    for name, kind in _ADDED_COLUMNS:
        if name not in columns:
            # each ALTER commits alone; a crash between two leaves the other to the next open
            db.execute(f'ALTER TABLE revisions ADD COLUMN {name} {kind}')


class StateStore:
    '''
    Cursors (scope -> position) and revisions (key -> Revision) in state_dir/state.sqlite, with
    WAL and synchronous=FULL, so a commit is atomic and durable
    '''
    def __init__(self, state_dir: str | Path, scope_meta: str):
        '''
        Args:
            state_dir (str | Path): the state directory, created when missing
            scope_meta (str): what the state belongs to, for example base_url|member_cid|mode

        Raises:
            StateError: another instance holds state_dir/lock, the database cannot be read,
                cannot use WAL, fails its integrity check, or belongs to another scope_meta
        '''
        state_dir = Path(state_dir)
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # mkdir leaves the mode of an existing directory, which holds the dead letters
        state_dir.chmod(0o700)
        path = state_dir / 'state.sqlite'
        self._lock = _lock(state_dir / 'lock')
        db = None
        try:
            db = sqlite3.connect(path)
            _prepare(db, path, scope_meta)
        except Exception as e:
            if db is not None:
                db.close()
            os.close(self._lock)
            if isinstance(e, StateError):
                raise
            raise StateError(f'{path} is damaged or unreadable: {e}') from e
        self._db = db

    def cursor(self, scope: str) -> str | None:
        '''
        Returns:
            str | None: the position stored for scope, None before its first commit
        '''
        row = self._db.execute('SELECT position FROM cursors WHERE scope = ?', (scope,)).fetchone()
        return row[0] if row else None

    def revisions(self, keys) -> dict[str, Revision]:
        '''
        Returns:
            dict[str, Revision]: the Revision of each key of keys the state knows
        '''
        rows = [(key, *row) for key in keys if (row := self._db.execute(
            f'SELECT {_REVISION_COLUMNS} FROM revisions WHERE key = ?', (key,)).fetchone())]
        return {key: Revision(*fields) for key, *fields in rows}

    def counters(self) -> dict[str, int]:
        '''
        Returns:
            dict[str, int]: the value of each counter the commits added to
        '''
        return dict(self._db.execute('SELECT name, value FROM counters').fetchall())

    def commit(self, cursors: dict[str, str], revisions: dict[str, Revision],
               counts: dict[str, int] | None = None):
        '''
        Stores cursors (scope -> position) and revisions (key -> Revision) and adds counts to the
        counters, in one transaction
        '''
        now = time.time()
        with self._db:
            self._db.executemany('REPLACE INTO cursors VALUES (?, ?)', cursors.items())
            self._db.executemany(
                'REPLACE INTO revisions (key, seen, delivered, updated_at, fingerprint, outcome) '
                'VALUES (?, ?, ?, ?, ?, ?)',
                [(key, rev.seen, rev.delivered, now, rev.fingerprint, rev.outcome)
                 for key, rev in revisions.items()])
            self._db.executemany('INSERT INTO counters VALUES (?, ?) ON CONFLICT(name) '
                                 'DO UPDATE SET value = value + excluded.value',
                                 (counts or {}).items())

    def evict(self, days: float, keep=frozenset()) -> int:
        '''
        Deletes the revisions no commit wrote for days, except those of the keys in keep

        Returns:
            int: the number of revisions deleted
        '''
        with self._db:
            old = self._db.execute('SELECT key FROM revisions WHERE updated_at < ?',
                                   (time.time() - days * 86400,)).fetchall()
            return self._db.executemany('DELETE FROM revisions WHERE key = ?',
                                        [row for row in old if row[0] not in keep]).rowcount

    def halted(self) -> dict | None:
        '''
        Returns:
            dict | None: the halt row, None when the connector is not halted
        '''
        row = self._db.execute("SELECT value FROM meta WHERE name = 'halt'").fetchone()
        return json.loads(row[0]) if row else None

    def halt(self, row: dict):
        '''Stores the halt row, which stops every later run until clear_halt'''
        with self._db:
            self._db.execute("REPLACE INTO meta VALUES ('halt', ?)", (json.dumps(row),))

    def clear_halt(self) -> dict | None:
        '''
        Returns:
            dict | None: the halt row it deleted, None when there was none
        '''
        row = self.halted()
        with self._db:
            self._db.execute("DELETE FROM meta WHERE name = 'halt'")
        return row

    def close(self):
        '''Closes the database and releases the lock'''
        self._db.close()
        os.close(self._lock)


@dataclasses.dataclass(frozen=True)
class DeadLetter:  # pylint: disable=too-many-instance-attributes
    '''
    A record the Manager will not accept as is, with all a replay needs: time (UTC, RFC 3339),
    reason, detail, the record's key, revision, scope and position, the message (None when the
    conversion failed) and the raw source record
    '''
    time: str
    reason: str
    detail: str | list[str]
    key: str
    revision: str
    scope: str
    position: str
    message: dict | None
    raw: object


def _line(letter: DeadLetter) -> bytes:
    # ASCII escapes encode any str, an unpaired surrogate included
    return json.dumps(dataclasses.asdict(letter)).encode('ascii') + b'\n'


def _fsync_dir(path: Path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class DeadLetterLog:
    '''
    A JSON lines file of DeadLetter, mode 0600, in a directory created mode 0700 when missing
    '''
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def append(self, letter: DeadLetter):
        '''
        Appends a letter and fsyncs it

        Raises:
            OSError: the letter may not be stored
        '''
        line = _line(letter)
        created = not self.path.exists()
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            # O_CREAT leaves the mode of an existing file
            os.fchmod(fd, 0o600)
            end = os.fstat(fd).st_size
            # a line a crash tore must not swallow this one
            if end and os.pread(fd, 1, end - 1) != b'\n':
                line = b'\n' + line
            if os.write(fd, line) != len(line):
                raise OSError(f'short write to {self.path}')
            os.fsync(fd)
        finally:
            os.close(fd)
        if created:
            _fsync_dir(self.path.parent)

    def _scan(self) -> tuple[list[DeadLetter], dict[int, bytes]]:
        '''The letters, and by line number the lines that are not one'''
        try:
            lines = self.path.read_bytes().split(b'\n')
        except FileNotFoundError:
            return [], {}
        letters, unread = [], {}
        for number, line in enumerate(lines, 1):
            if line:
                try:
                    letters.append(DeadLetter(**json.loads(line)))
                except (ValueError, TypeError):
                    unread[number] = line
        return letters, unread

    def read(self) -> list[DeadLetter]:
        '''
        Returns:
            list[DeadLetter]: the letters. A line that is not one, torn by a crash or written by
                another version, is logged and stays in the log.
        '''
        letters, unread = self._scan()
        for number in unread:
            _logger.warning('%s line %d is not a dead letter this version reads, kept', self.path,
                            number)
        return letters

    def rewrite(self, letters: list[DeadLetter]):
        '''
        Replaces the letters of the log, atomically. The lines that are not a letter stay, byte for
        byte, so that no line is lost without being sent.
        '''
        unread = [line + b'\n' for line in self._scan()[1].values()]
        tmp = self.path.with_name(self.path.name + '.tmp')
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.writelines(unread + list(map(_line, letters)))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        _fsync_dir(self.path.parent)
