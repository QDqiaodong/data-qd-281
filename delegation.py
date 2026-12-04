"""Persistent IPv6 prefix leases and a lease-backed UDP tunnel selector.

A send that has qualified against a lease is recorded in the ``sends`` table
and keeps occupying its prefix until the local socket call returns, even if
the lease expires in the meantime.  SQLite writer transactions stay short:
the UDP send itself runs without any database lock, so a hung send only blocks
the affected prefix (port changes and reassignment), never other sites.

Maintenance windows reserve aligned two-slot blocks ahead of time.  A window
is either fixed (always delivered from the block named when it was accepted)
or movable (its block is chosen at activation, while still honouring every
other commitment).  Ordinary leases, renewals, window admission and window
activation all share one feasibility judgement inside the same short writer
transaction, so two separately plausible commits can never together break a
promise.

A pool may additionally be *managed*: when constructed with a ``control``
path, a fixed control file points at the pool's current authoritative SQLite
database and ``relocate`` can move that authority between two local data
directories while every business process keeps serving.  A managed database
can only ever be opened through its control entry; pointing a plain
constructor at one of its physical files raises ``ManagedStorage``.
"""
import ipaddress
import os
import secrets
import socket
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass

try:
    import fcntl
except ImportError:  # pragma: no cover - the deployment target is POSIX
    fcntl = None


class NoPrefix(Exception):
    pass


class StaleLease(Exception):
    pass


class NoRoute(Exception):
    pass


class RouteBusy(Exception):
    """A port change was requested while an old send still occupies the slot."""


class WindowConflict(Exception):
    """An identity clash, quota breach or infeasible window/lease commitment."""


class WindowNotReady(Exception):
    """The window is unknown, not yet open or already closed."""


class ManagedStorage(Exception):
    """A managed pool's physical database was opened without its control file."""


class StorageBusy(Exception):
    """A takeover is already running, or the candidate database is write-locked."""


class _ProbeExpired(Exception):
    """Internal: qualification detected the probe's own deadline had passed."""


# Tables carrying pool state that a relocation must copy.  Each tuple is
# (table, primary-key column, other columns...).
_DATA_TABLES = (
    ('leases', 'token', ('tenant', 'slot', 'port', 'expires')),
    ('sends', 'id', ('slot', 'token', 'port', 'pid')),
    ('windows', 'id', ('start', 'end', 'block', 'fixed', 'activated',
                       'site0', 'port0', 'site1', 'port1')),
    ('window_leases', 'token', ('window_id', 'slot', 'tenant', 'port', 'expires')),
    # Cross-process occupancy for a local round-trip probe.  ``pid`` is the
    # relay process that owns the claim (not the transient qualification
    # worker), so the claim survives worker replacement and is reaped only
    # when the relay itself is gone.  ``deadline`` is a monotonic-clock
    # instant: once it passes the slot is released even if the relay never
    # speaks again.
    ('probes', 'request_id', ('round', 'slot', 'token', 'port', 'pid',
                              'deadline', 'state')),
)


@dataclass(frozen=True)
class Lease:
    token: int
    prefix: ipaddress.IPv6Network
    expires: int


class Delegator:
    # Short transactions only: a writer never waits on UDP, so a bounded
    # retry settles WAL writer contention instead of leaking "database is
    # locked" to the caller when many processes qualify sends or admit
    # windows at once.  The ceiling is about five seconds of local lock
    # waits; every transaction itself stays millisecond-short.
    _LOCK_RETRIES = 250
    _MAX_MOVABLE = 6
    _MAX_FIXED = 32
    _MAX_BATCH = 38
    _MAX_NAME = 128

    def __init__(self, path, parent, length, clock, *, control=None):
        self.path = str(path)
        self.parent = ipaddress.IPv6Network(parent)
        if not self.parent.prefixlen <= length <= min(128, self.parent.prefixlen + 12):
            raise ValueError('delegation requires at most 4096 sites in one parent')
        self.length = length
        self.prefixes = tuple(self.parent.subnets(new_prefix=length))
        self.clock = clock
        self.control = self._canonical(control) if control is not None else None
        if self.control is None:
            self._reject_managed_file(self.path)
        self.pool_id = None
        if self.control is not None:
            self._init_managed()
        with self._writer() as db:
            if self.control is None:
                db.execute('CREATE TABLE IF NOT EXISTS pool (singleton INTEGER PRIMARY KEY, config TEXT)')
                db.execute('INSERT OR IGNORE INTO pool VALUES (1, ?)', (self._config(),))
            if db.execute('SELECT config FROM pool WHERE singleton=1').fetchone()[0] != self._config():
                raise ValueError('different prefix pool configuration')
            db.execute('CREATE TABLE IF NOT EXISTS leases (token INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'tenant TEXT UNIQUE NOT NULL, slot INTEGER UNIQUE NOT NULL, '
                       'port INTEGER NOT NULL, expires INTEGER NOT NULL)')
            # One row per send that has qualified but not yet returned.  The
            # row is the cross-process occupancy claim on the slot; pid lets a
            # reopened database reclaim slots whose sender process is gone.
            db.execute('CREATE TABLE IF NOT EXISTS sends (id INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'slot INTEGER NOT NULL, token INTEGER NOT NULL, port INTEGER NOT NULL, '
                       'pid INTEGER NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_sends_slot ON sends(slot)')
            # Cross-process occupancy for a local round-trip probe.  The row
            # is the probe's claim on a slot: it blocks reassignment and port
            # changes while the relay still awaits the site's measurement,
            # even across worker-process replacement.  ``pid`` is the relay
            # process (not the transient qualification worker); ``deadline``
            # is a monotonic instant after which no caller can still accept
            # the result, so the row may be reaped.
            db.execute('CREATE TABLE IF NOT EXISTS probes ('
                       'request_id TEXT PRIMARY KEY, round TEXT NOT NULL, '
                       'slot INTEGER NOT NULL, token INTEGER NOT NULL, '
                       'port INTEGER NOT NULL, pid INTEGER NOT NULL, '
                       'deadline REAL NOT NULL, state TEXT NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_probes_slot ON probes(slot)')
            # Accepted maintenance windows.  ``block`` is the aligned two-slot
            # block base slot: fixed windows carry it from admission, movable
            # windows stay NULL until their first activation.
            db.execute('CREATE TABLE IF NOT EXISTS windows ('
                       'id TEXT PRIMARY KEY, start INTEGER NOT NULL, end INTEGER NOT NULL, '
                       'block INTEGER, fixed INTEGER NOT NULL, activated INTEGER NOT NULL, '
                       'site0 TEXT NOT NULL, port0 INTEGER NOT NULL, '
                       'site1 TEXT NOT NULL, port1 INTEGER NOT NULL)')
            # The two ordinary-length leases handed out atomically when a
            # window activates.  They live outside ``leases`` so window sites
            # can never be renewed or repointed through ordinary acquire.
            db.execute('CREATE TABLE IF NOT EXISTS window_leases ('
                       'token INTEGER PRIMARY KEY AUTOINCREMENT, window_id TEXT NOT NULL, '
                       'slot INTEGER NOT NULL, tenant TEXT UNIQUE NOT NULL, '
                       'port INTEGER NOT NULL, expires INTEGER NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_window_leases_window ON window_leases(window_id)')
            self._reap_dead_sends(db)
            self._reap_dead_probes(db)
            self._expire(db, self.clock())

    # ------------------------------------------------------------------
    # Managed storage: control entry, change log and relocation
    # ------------------------------------------------------------------

    def _config(self):
        return f'{self.parent}:{self.length}'

    @staticmethod
    def _canonical(path):
        """Absolute, symlink-free canonical path for managed storage."""
        if isinstance(path, os.PathLike):
            path = os.fspath(path)
        if not isinstance(path, str):
            raise ValueError('managed storage paths must be string paths')
        absolute = os.path.abspath(path)
        real = os.path.realpath(absolute)
        if real != absolute:
            raise ValueError('managed storage paths must be absolute and free of symlinks')
        return absolute

    @staticmethod
    def _reject_managed_file(path):
        """A plain constructor may never open a database that a pool manages."""
        if not os.path.exists(path):
            return
        try:
            probe = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        except sqlite3.OperationalError:
            # Not a usable SQLite file: let normal construction report it.
            return
        try:
            row = probe.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='storage_meta'").fetchone()
            if row is not None:
                raise ManagedStorage(path)
        except sqlite3.DatabaseError:
            # A corrupt or non-SQLite file falls through to normal opening.
            pass
        finally:
            probe.close()

    def _control_connect(self, timeout=10.0):
        connection = sqlite3.connect(self.control, timeout=timeout)
        connection.execute(f'PRAGMA busy_timeout={int(timeout * 1000)}')
        return connection

    def _read_state(self, control):
        row = control.execute(
            'SELECT pool_id, current_path, target_path, state, sync_seq '
            'FROM control').fetchone()
        return {'pool_id': row[0], 'current_path': row[1], 'target_path': row[2],
                'state': row[3], 'sync_seq': row[4]}

    def _init_managed(self):
        """Open (or adopt this pool into) the fixed control entry."""
        fresh = not os.path.exists(self.control)
        parent_dir = os.path.dirname(self.control)
        if not parent_dir or not os.path.isdir(parent_dir):
            raise ValueError('control file directory does not exist')
        if fresh:
            os.makedirs(parent_dir, exist_ok=True)
        control = self._control_connect(timeout=1.5)
        try:
            if fresh:
                self._adopt_source(control)
                return
            control.execute('BEGIN IMMEDIATE')
            try:
                state = self._read_state(control)
                self.pool_id = state['pool_id']
                current = state['target_path'] if state['state'] == 'published' \
                    else state['current_path']
                self.path = current
                self._check_remote_config(control, current)
                control.commit()
            except BaseException:
                control.rollback()
                raise
        finally:
            control.close()

    def _adopt_source(self, control):
        """Bring an existing, directly created pool database under management."""
        source = self._canonical(self.path)
        self._reject_managed_file(source)
        if not os.path.exists(source):
            raise ValueError('first managed construction needs the original database at path')
        if source == self.control:
            raise ValueError('control file and pool database must be distinct files')
        pool_id = secrets.token_hex(16)
        control.execute('PRAGMA journal_mode=WAL')
        control.execute('CREATE TABLE control (singleton INTEGER PRIMARY KEY CHECK (singleton=1), '
                        'config TEXT NOT NULL, pool_id TEXT NOT NULL, current_path TEXT NOT NULL, '
                        'target_path TEXT, state TEXT NOT NULL, sync_seq INTEGER NOT NULL)')
        control.execute('INSERT INTO control VALUES (1,?,?,?,NULL,?,0)',
                        (self._config(), pool_id, source, 'idle'))
        # Add the managed markers and change log in one short source writer
        # turn; callers that used the old single-database interface have been
        # stopped before adoption.
        self.path = source
        with self._writer_unmanaged(source) as db:
            self._install_managed_schema(db, pool_id, authoritative=1)
        control.commit()
        self.pool_id = pool_id

    def _install_managed_schema(self, db, pool_id, authoritative):
        db.execute('CREATE TABLE IF NOT EXISTS storage_meta (singleton INTEGER PRIMARY KEY '
                   'CHECK (singleton=1), pool_id TEXT NOT NULL, authoritative INTEGER NOT NULL)')
        db.execute('INSERT OR REPLACE INTO storage_meta VALUES (1,?,?)',
                   (pool_id, authoritative))
        db.execute('CREATE TABLE IF NOT EXISTS storage_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, '
                   'table_name TEXT NOT NULL, key TEXT NOT NULL)')
        for table, key, columns in _DATA_TABLES:
            for event in ('INSERT', 'UPDATE', 'DELETE'):
                name = f'trg_{table}_{event.lower()}'
                key_expr = f'NEW.{key}' if event != 'DELETE' else f'OLD.{key}'
                db.execute(
                    f'CREATE TRIGGER IF NOT EXISTS {name} AFTER {event} ON {table} '
                    f'BEGIN INSERT INTO storage_changes(table_name,key) '
                    f"VALUES ('{table}', CAST({key_expr} AS TEXT)); END")

    def _check_remote_config(self, control, path):
        connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            config = connection.execute('SELECT config FROM pool WHERE singleton=1').fetchone()
            stored = config[0] if config else None
            if stored != self._config():
                raise ValueError('different prefix pool configuration')
            meta = connection.execute('SELECT pool_id FROM storage_meta WHERE singleton=1').fetchone()
        except sqlite3.OperationalError as exc:
            if 'no such table' in str(exc):
                raise ManagedStorage(path) from exc
            raise
        finally:
            connection.close()
        if meta is None or meta[0] != self.pool_id:
            # A physical file with full pool data but a different (or absent)
            # management identity never belongs to this control entry.
            raise ManagedStorage(path)

    @contextmanager
    def _writer_unmanaged(self, path):
        connection = self._open_at(path)
        try:
            for attempt in range(self._LOCK_RETRIES):
                try:
                    connection.execute('BEGIN IMMEDIATE')
                    break
                except sqlite3.OperationalError as exc:
                    if 'locked' not in str(exc) or attempt == self._LOCK_RETRIES - 1:
                        raise
                    time.sleep(0.02)
            try:
                yield connection
            except BaseException:
                connection.rollback()
                raise
            connection.commit()
        finally:
            connection.close()

    def _open_at(self, path):
        # WAL lets several trusted processes (and threads within one process)
        # take short writer turns instead of racing on a single rollback
        # journal; the setting persists inside the database file and is
        # harmless for databases created by older versions.  busy_timeout lets
        # the SQLite lock manager wait inside C for a held writer lock, so
        # contention is absorbed before a Python-level retry is even needed.
        last_error = None
        for _ in range(self._LOCK_RETRIES):
            connection = sqlite3.connect(path, timeout=10)
            try:
                connection.execute('PRAGMA busy_timeout=10000')
                connection.execute('PRAGMA journal_mode=WAL')
                return connection
            except sqlite3.OperationalError as exc:
                connection.close()
                last_error = exc
                if 'locked' not in str(exc):
                    raise
                time.sleep(0.02)
        raise last_error

    def _open(self):
        if self.control is None:
            return self._open_at(self.path)
        # Managed pools re-resolve the authoritative database on every writer
        # turn: a takeover by another process takes effect without reopening.
        control = self._control_connect()
        try:
            state = self._read_state(control)
            path = state['target_path'] if state['state'] == 'published' else state['current_path']
        finally:
            control.close()
        self.path = path
        return self._open_at(path)

    @contextmanager
    def _writer(self):
        if self.control is None:
            with self._writer_unmanaged(self.path) as db:
                yield db
            return
        # Fence loop: if the takeover point moves while this turn is waiting
        # for a writer lock, reopen against the new authoritative database and
        # run the whole judgement again there.  A demoted source refuses the
        # commit via the authoritative flag, so no business write can land on
        # a database that has already lost authority.
        for _ in range(self._LOCK_RETRIES):
            control = self._control_connect()
            try:
                state = self._read_state(control)
            finally:
                control.close()
            path = state['target_path'] if state['state'] == 'published' else state['current_path']
            self.path = path
            connection = self._open_at(path)
            try:
                for attempt in range(self._LOCK_RETRIES):
                    try:
                        connection.execute('BEGIN IMMEDIATE')
                        break
                    except sqlite3.OperationalError as exc:
                        if 'locked' not in str(exc) or attempt == self._LOCK_RETRIES - 1:
                            raise
                        time.sleep(0.02)
                try:
                    authoritative = connection.execute(
                        'SELECT authoritative FROM storage_meta WHERE singleton=1').fetchone()[0]
                    if not authoritative:
                        connection.rollback()
                        continue
                    yield connection
                except BaseException:
                    connection.rollback()
                    raise
                connection.commit()
                return
            finally:
                connection.close()
        raise StorageBusy('storage changed repeatedly while waiting for the writer lock')

    def storage_path(self):
        """Absolute path of the database authoritative for this pool now."""
        if self.control is None:
            return self._canonical(self.path)
        state = self._control_state()
        path = state['target_path'] if state['state'] == 'published' \
            else state['current_path']
        self.path = path
        return path

    def _control_state(self):
        control = self._control_connect()
        try:
            return self._read_state(control)
        finally:
            control.close()

    def relocate(self, target, *, observe=None):
        """Move pool authority from the current database to ``target``.

        Business keeps running on the source throughout the copy.  On success
        the target's absolute path is returned; the source directory can then
        be unmounted.  ``observe('staged')`` pauses after the candidate has a
        consistent committed snapshot but before authority moves;
        ``observe('published')`` pauses once the target already serves every
        process, before this call returns.
        """
        if self.control is None:
            raise ValueError('relocate requires a managed pool (construct with control=...)')
        if observe is not None and not callable(observe):
            raise ValueError('observe must be a callable or None')
        target = self._canonical_target(target)
        # A retry against the database already in authority is an idempotent
        # report of the current path.  A takeover whose process died between
        # the authority flip and the bookkeeping collapse leaves the control
        # entry in 'published'; that still needs finalizing below, so the
        # shortcut only applies once the entry is back to idle.
        if self._control_state()['state'] == 'idle' and \
                target == self.storage_path():
            return target
        target = self._validate_target(target)

        # The sidecar lock serializes relocations without ever taking a
        # SQLite writer lock, so it never blocks ordinary business turns.
        with self._relocation_lock() as held:
            if not held:
                raise StorageBusy('another relocation is already running for this pool')
            control = self._control_connect(timeout=1.5)
            try:
                control.execute('BEGIN IMMEDIATE')
                try:
                    state = self._read_state(control)
                    self.pool_id = state['pool_id']
                    source = state['current_path']
                    # Retry after an interrupted publish: authority is already
                    # on the target; finish the bookkeeping and report it.
                    if state['state'] == 'published':
                        if target != state['target_path']:
                            raise ValueError('a different takeover is already published')
                        self._finish_publish(control, state)
                        control.commit()
                        self.path = target
                        return target
                    if state['state'] == 'staged' and state['target_path'] != target:
                        raise StorageBusy('another relocation candidate is staged for this pool')
                    if target == source:
                        raise ValueError('target is the current authoritative database')
                    candidate = state['state'] == 'staged'
                except BaseException:
                    control.rollback()
                    raise
                if not candidate:
                    # The long copy runs outside any control or source writer
                    # transaction; business commits continue meanwhile.
                    control.commit()
                    control.close()
                    self._build_candidate(source, target)
                    control = self._control_connect(timeout=1.5)
                    control.execute('BEGIN IMMEDIATE')
                    try:
                        state = self._read_state(control)
                        if state['state'] != 'idle' or state['current_path'] != source:
                            raise StorageBusy('pool authority moved while the candidate was built')
                        watermark = self._max_change_seq(source)
                        control.execute(
                            "UPDATE control SET target_path=?, state='staged', sync_seq=?",
                            (target, watermark))
                        control.commit()
                        state = self._read_state(control)
                    except BaseException:
                        control.rollback()
                        raise
                # No control transaction may stay open across the staged
                # pause: business processes construct and commit meanwhile.
                control.commit()
                if observe is not None:
                    observe('staged')
            finally:
                control.close()

            return self._publish(target, observe)

    @contextmanager
    def _relocation_lock(self):
        lock_path = self.control + '.relock'
        lock_file = open(lock_path, 'a+')
        try:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            yield True
        finally:
            lock_file.close()

    def _canonical_target(self, target):
        try:
            return self._canonical(target)
        except (TypeError, ValueError, OSError) as exc:
            raise ValueError('relocate target must be an absolute path without symlinks') from exc

    def _validate_target(self, target):
        if target == self.control:
            raise ValueError('target must not be the control file')
        directory = os.path.dirname(target)
        if not directory or not os.path.isdir(directory):
            raise ValueError('relocate target directory does not exist')
        if os.path.exists(target):
            if not os.path.isfile(target):
                raise ValueError('relocate target exists and is not a file')
            control = self._control_connect()
            try:
                state = self._read_state(control)
            finally:
                control.close()
            if target != state.get('target_path'):
                # Identify a foreign managed pool distinctly from a stray file.
                self._reject_managed_file(target)
                raise ValueError('relocate target is an unrelated existing file')
            # This is the pool's own candidate.  A still-staged candidate must
            # be preserved across a StorageBusy retry; only a leftover from an
            # earlier, abandoned (idle) attempt is rebuilt, and that cleanup
            # happens in _build_candidate once the state is known.
        return target

    def _build_candidate(self, source, target):
        """Full consistent snapshot of the source into a fresh target file."""
        for suffix in ('', '-wal', '-shm', '-journal'):
            leftover = target + suffix
            if os.path.exists(leftover):
                if not os.path.isfile(leftover):
                    raise ValueError('relocate target path is occupied')
                os.unlink(leftover)
        source_db = self._open_at(source)
        try:
            target_db = sqlite3.connect(target, timeout=1.5)
            try:
                target_db.execute('PRAGMA busy_timeout=1500')
                # One online backup step: ordinary writer turns keep landing on
                # the source while the pages are streamed.  The backup API uses
                # ordinary file reads and writes, no mmap or copy offload.
                source_db.backup(target_db)
                target_db.execute('PRAGMA journal_mode=WAL')
                target_db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                target_db.execute('UPDATE storage_meta SET authoritative=0 WHERE singleton=1')
                target_db.commit()
            finally:
                target_db.close()
        finally:
            source_db.close()

    @staticmethod
    def _max_change_seq(path):
        connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            row = connection.execute('SELECT COALESCE(MAX(seq),0) FROM storage_changes').fetchone()
            return row[0]
        finally:
            connection.close()

    def _open_ready_candidate(self, target):
        """Open a write transaction on the candidate, tolerating transient WAL.

        A separate process that held a write lock leaves a brief WAL recovery
        window when it exits; a connection opened in that window can parse the
        main file before the recovered WAL makes the copied schema visible.
        Reopening a fresh connection after a short pause lands past the window.
        A genuinely held write lock still reports ``StorageBusy`` inside the
        two-second budget because each attempt waits only on its own timeout.
        The internal deadline is capped below two seconds so the surrounding
        control transactions and process scheduling cannot push the total past
        the limit.
        """
        deadline = time.monotonic() + 1.6
        last_locked = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if last_locked is not None:
                    raise StorageBusy('candidate database is locked by another writer')
                raise StorageBusy('candidate database did not become ready')
            wait = min(0.4, max(0.05, remaining))
            connection = sqlite3.connect(target, timeout=wait)
            connection.execute(f'PRAGMA busy_timeout={int(wait * 1000)}')
            try:
                connection.execute('BEGIN IMMEDIATE')
                # The schema marker proves the recovered WAL is visible; the
                # transaction stays open for the caller's delta application.
                connection.execute(
                    'SELECT 1 FROM storage_meta WHERE singleton=1').fetchone()
                return connection
            except sqlite3.OperationalError as exc:
                connection.close()
                if 'locked' in str(exc):
                    last_locked = exc
                    # Retry while budget remains; a persistent lock surfaces as
                    # StorageBusy rather than a long block.
                    time.sleep(0.02)
                    continue
                if 'no such table' in str(exc):
                    # Transient mid-recovery view; reopen a fresh connection.
                    time.sleep(0.02)
                    continue
                raise

    def _publish(self, target, observe):
        """Drain the final delta and atomically move authority to the target."""
        control = self._control_connect(timeout=1.5)
        try:
            control.execute('BEGIN IMMEDIATE')
            try:
                state = self._read_state(control)
                source = state['current_path']
                if state['state'] == 'published':
                    if target != state['target_path']:
                        raise ValueError('a different takeover is already published')
                    self._finish_publish(control, state)
                    control.commit()
                    self.path = target
                    return target
                if state['state'] != 'staged' or state['target_path'] != target:
                    raise StorageBusy('relocation state changed; retry the takeover')
                watermark = state['sync_seq']

                # Open the candidate and wait out the short WAL recovery window
                # that follows a lock holder's process exit.  Each attempt is a
                # fresh connection; the whole readiness wait plus the lock wait
                # stays inside the two-second StorageBusy budget.
                target_db = self._open_ready_candidate(target)
                try:
                    # Final delta under the source writer lock: the only moment
                    # business commits briefly queue, moving just the last rows.
                    # A bounded timeout keeps the whole takeover handoff inside
                    # the two-second StorageBusy budget even if a business
                    # writer momentarily holds the source.
                    source_db = sqlite3.connect(source, timeout=1.5)
                    source_db.execute('PRAGMA busy_timeout=1500')
                    source_db.execute('PRAGMA journal_mode=WAL')
                    try:
                        try:
                            source_db.execute('BEGIN IMMEDIATE')
                        except sqlite3.OperationalError as exc:
                            if 'locked' in str(exc):
                                target_db.rollback()
                                raise StorageBusy('source database is busy') from exc
                            raise
                        try:
                            latest = self._apply_delta(source_db, target_db, watermark)
                            target_db.execute(
                                'UPDATE storage_meta SET authoritative=1 WHERE singleton=1')
                            source_db.execute(
                                'UPDATE storage_meta SET authoritative=0 WHERE singleton=1')
                            target_db.commit()
                            source_db.commit()
                        except BaseException:
                            target_db.rollback()
                            source_db.rollback()
                            raise
                    finally:
                        source_db.close()
                finally:
                    target_db.close()

                control.execute(
                    "UPDATE control SET state='published', sync_seq=?", (latest,))
                control.commit()
            except BaseException:
                control.rollback()
                raise
        finally:
            control.close()

        # Authority is already on the target for every process; even if the
        # process dies (or pauses here) before returning, new and existing
        # business objects follow the control entry to the new database.  No
        # lock that can block business is held while observing.  Each relocate
        # call owns its own observer, so a fresh call always reaches both
        # stages once; the early idempotent return covers a same-target retry
        # of an already-finished takeover without re-notifying.
        if observe is not None:
            observe('published')

        control = self._control_connect(timeout=1.5)
        try:
            control.execute('BEGIN IMMEDIATE')
            try:
                state = self._read_state(control)
                self._finish_publish(control, state)
                control.commit()
            except BaseException:
                control.rollback()
                raise
        finally:
            control.close()
        self.path = target
        return target

    def _apply_delta(self, source_db, target_db, sync_seq):
        """Copy change-log rows above ``sync_seq`` between open writers."""
        rows = source_db.execute(
            'SELECT seq, table_name, key FROM storage_changes WHERE seq > ? ORDER BY seq',
            (sync_seq,)).fetchall()
        latest = sync_seq
        for seq, table_name, key in rows:
            latest = seq
            table, pk, columns = next(
                item for item in _DATA_TABLES if item[0] == table_name)
            lookup_key = int(key) if key.lstrip('-').isdigit() else key
            values = source_db.execute(
                f'SELECT {pk}, {", ".join(columns)} FROM {table} WHERE {pk}=?',
                (lookup_key,)).fetchone()
            if values is None:
                target_db.execute(f'DELETE FROM {table} WHERE {pk}=?', (lookup_key,))
                continue
            assignments = ', '.join(f'{column}=?' for column in columns)
            target_db.execute(
                f'INSERT INTO {table}({pk}, {", ".join(columns)}) '
                f'VALUES ({", ".join("?" for _ in values)}) '
                f'ON CONFLICT({pk}) DO UPDATE SET {assignments}',
                tuple(values) + tuple(values[1:]))
        # AUTOINCREMENT counters must never go backwards: a token issued on the
        # source has to stay stale on the target.  sqlite_sequence's name
        # column carries a UNIQUE index rather than a primary key, so it needs
        # insert-or-ignore plus a monotone update instead of an upsert.
        self._advance_sequences(source_db, target_db)
        return latest

    @staticmethod
    def _advance_sequences(source_db, target_db):
        # sqlite_sequence appears only after the first AUTOINCREMENT insert; a
        # pool that has never issued a token simply has nothing to advance.
        if not target_db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='sqlite_sequence'").fetchone():
            return
        for name, seq in source_db.execute('SELECT name, seq FROM sqlite_sequence'):
            target_db.execute(
                'INSERT OR IGNORE INTO sqlite_sequence(name, seq) VALUES(?,?)', (name, seq))
            target_db.execute(
                'UPDATE sqlite_sequence SET seq=? WHERE name=? AND seq<?', (seq, name, seq))

    @staticmethod
    def _finish_publish(control, state):
        """Collapse a completed takeover back to the idle single-path state."""
        target = state['target_path']
        control.execute(
            'UPDATE control SET current_path=?, target_path=NULL, state=?, sync_seq=0',
            (target, 'idle'))

    @staticmethod
    def _reap_dead_sends(db):
        """Drop occupancy rows whose owning process can no longer finish them."""
        dead = []
        for (pid,) in db.execute('SELECT DISTINCT pid FROM sends'):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                dead.append(pid)
            except PermissionError:
                # The process exists but is not ours; it still owns the send.
                pass
        for pid in dead:
            db.execute('DELETE FROM sends WHERE pid=?', (pid,))

    @staticmethod
    def _reap_dead_probes(db, now=None):
        """Drop probe occupancy whose relay is gone or whose deadline passed.

        A probe row is owned by the relay process that admitted the probe,
        not by the transient qualification worker, so a worker crash alone
        never releases it.  A passed monotonic deadline means no caller can
        still accept the result, so the slot is free again.
        """
        if now is None:
            now = time.monotonic()
        dead_ids = []
        for request_id, pid, deadline in db.execute(
                'SELECT request_id, pid, deadline FROM probes'):
            if deadline <= now:
                dead_ids.append(request_id)
                continue
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                dead_ids.append(request_id)
            except PermissionError:
                pass
        for request_id in dead_ids:
            db.execute('DELETE FROM probes WHERE request_id=?', (request_id,))

    def _claim_probe(self, request_id, round_id, destination, owner_pid, deadline):
        """Qualify one local probe and record its slot occupancy.

        The route lookup and the occupancy insert happen in one short writer
        transaction, so no other process can reassign the slot or change the
        selected port between choosing the site and claiming it.  The row is
        keyed by ``request_id``: a replacement worker that finds an existing
        row knows an earlier worker may already have sent the request, so it
        must not send it again (the site would measure twice).

        Returns ``(slot, token, port, reused)``.
        """
        address = ipaddress.IPv6Address(destination)
        if address not in self.parent:
            raise NoRoute(destination)
        slot = ((int(address) - int(self.parent.network_address))
                // self.prefixes[0].num_addresses)
        with self._writer() as db:
            self._reap_dead_sends(db)
            self._reap_dead_probes(db)
            existing = db.execute(
                'SELECT slot, token, port FROM probes WHERE request_id=?',
                (request_id,)).fetchone()
            if existing is not None:
                return existing[0], existing[1], existing[2], True
            if time.monotonic() >= deadline:
                raise _ProbeExpired(request_id)
            now = self.clock()
            route = db.execute(
                'SELECT token, port FROM leases WHERE slot=? AND expires > ? '
                'UNION ALL '
                'SELECT token, port FROM window_leases WHERE slot=? AND expires > ? '
                'LIMIT 1', (slot, now, slot, now)).fetchone()
            if route is None:
                raise NoRoute(destination)
            token, port = route
            db.execute(
                'INSERT INTO probes(request_id, round, slot, token, port, pid, '
                'deadline, state) VALUES (?,?,?,?,?,?,?,?)',
                (request_id, round_id, slot, token, port, owner_pid,
                 deadline, 'claimed'))
            return slot, token, port, False

    def _release_probe(self, request_id):
        """Release one probe's slot occupancy (idempotent)."""
        with self._writer() as db:
            self._reap_dead_probes(db)
            db.execute('DELETE FROM probes WHERE request_id=?', (request_id,))

    # ------------------------------------------------------------------
    # Shared capacity judgement
    # ------------------------------------------------------------------

    def _expire(self, db, now):
        """Drop leases and windows whose horizon has fully passed.

        Finished windows keep no rows, so their ids and site tenants become
        reusable; already-issued tokens naturally fail as StaleLease.
        """
        db.execute('DELETE FROM leases WHERE expires <= ?', (now,))
        db.execute('DELETE FROM window_leases WHERE expires <= ?', (now,))
        db.execute('DELETE FROM windows WHERE end <= ?', (now,))

    def _snapshot(self, db, now):
        """Block occupancy from ordinary leases plus every unended window.

        Returns ``(blocked_until, windows)`` where ``blocked_until[b]`` is the
        latest ordinary-lease expiry touching block ``b`` and ``windows`` is a
        list of ``(start, end, block, fixed)`` tuples; movable unactivated
        windows carry ``block=None``.  Window leases are represented through
        their window, never counted twice.
        """
        n_blocks = len(self.prefixes) // 2
        blocked_until = [now] * n_blocks
        for slot, expires in db.execute('SELECT slot, expires FROM leases'):
            block = slot >> 1
            if expires > blocked_until[block]:
                blocked_until[block] = expires
        windows = []
        for window_id, start, end, block, fixed in db.execute(
                'SELECT id, start, end, block, fixed FROM windows WHERE end > ?', (now,)):
            windows.append((window_id, max(start, now), end, block, bool(fixed)))
        return blocked_until, windows

    @staticmethod
    def _feasible(blocked_until, windows):
        """True iff every window can hold one aligned block for its interval.

        Placed windows (fixed ones and already activated movable ones) pin
        their block; free movable windows are matched by MRV backtracking.
        A block serves a window only when no ordinary lease on either slot
        outlives the window start and no other window overlaps it there.
        """
        n_blocks = len(blocked_until)
        placed = [[] for _ in range(n_blocks)]
        free_windows = []
        for window_id, start, end, block, fixed in windows:
            if block is None:
                free_windows.append([window_id, start, end])
                continue
            if blocked_until[block] > start:
                return False
            for other_start, other_end in placed[block]:
                if start < other_end and other_start < end:
                    return False
            placed[block].append((start, end))

        def recurse(remaining):
            if not remaining:
                return True
            chosen_index = None
            chosen_options = None
            for index, (window_id, start, end) in enumerate(remaining):
                options = [
                    block for block in range(n_blocks)
                    if blocked_until[block] <= start
                    and not any(start < other_end and other_start < end
                                for other_start, other_end in placed[block])
                ]
                if not options:
                    return False
                if chosen_options is None or len(options) < len(chosen_options):
                    chosen_index, chosen_options = index, options
            window_id, start, end = remaining.pop(chosen_index)
            for block in chosen_options:
                placed[block].append((start, end))
                if recurse(remaining):
                    return True
                placed[block].pop()
            remaining.insert(chosen_index, [window_id, start, end])
            return False

        return recurse(free_windows)

    def _feasible_with_lease(self, blocked_until, windows, slot, expires):
        if not blocked_until:
            # The pool has no aligned two-slot blocks, so it cannot hold
            # windows; ordinary leases remain feasible on their own.
            return not windows
        blocked_until = blocked_until.copy()
        block = slot >> 1
        if expires > blocked_until[block]:
            blocked_until[block] = expires
        return self._feasible(blocked_until, windows)

    # ------------------------------------------------------------------
    # Ordinary leases
    # ------------------------------------------------------------------

    def acquire(self, tenant, port, ttl, *, token=None):
        if (not isinstance(tenant, str) or not tenant or type(port) is not int
                or not 0 < port <= 65535 or type(ttl) is not int or not 0 < ttl <= 86400
                or (token is not None and (type(token) is not int or token < 1))):
            raise ValueError('tenant, loopback port and lease duration required')
        with self._writer() as db:
            self._reap_dead_sends(db)
            now = self.clock()
            self._expire(db, now)
            self._reap_dead_probes(db)
            old = db.execute('SELECT token, slot, port FROM leases WHERE tenant=?',
                             (tenant,)).fetchone()
            if old is not None and token == old[0]:
                old_token, slot, old_port = old
                # RouteBusy keeps its original precedence: when both the send
                # occupancy and the capacity check fail, report RouteBusy and
                # leave the old port and expiry untouched.  A probe awaiting
                # its site's measurement holds the slot just like an in-flight
                # send, so a port change while it waits is also RouteBusy; a
                # same-port renewal still completes.
                if port != old_port and (
                        db.execute('SELECT 1 FROM sends WHERE slot=? LIMIT 1',
                                   (slot,)).fetchone()
                        or db.execute('SELECT 1 FROM probes WHERE slot=? LIMIT 1',
                                      (slot,)).fetchone()):
                    raise RouteBusy(tenant)
                expires = now + ttl
                blocked_until, windows = self._snapshot(db, now)
                if not self._feasible_with_lease(blocked_until, windows, slot, expires):
                    raise WindowConflict(tenant)
                db.execute('UPDATE leases SET port=?, expires=? WHERE token=?',
                           (port, expires, old_token))
                return Lease(old_token, self.prefixes[slot], expires)
            if token is not None:
                # A window lease token can never drive an ordinary acquire,
                # even for the matching site; every other token is stale.
                window_tenant = db.execute(
                    'SELECT tenant FROM window_leases WHERE token=?', (token,)).fetchone()
                if window_tenant is not None and window_tenant[0] == tenant:
                    raise WindowConflict(tenant)
                raise StaleLease(tenant)
            if old is not None:
                raise StaleLease(tenant)
            # No token: sites promised to an unended window cannot open a
            # separate ordinary lease.  Before activation that is a capacity
            # conflict; once the window is live a token-less repeat follows
            # the ordinary duplicate-lease path and reports StaleLease.
            window_state = db.execute(
                'SELECT activated FROM windows '
                'WHERE end > ? AND (site0=? OR site1=?)',
                (now, tenant, tenant)).fetchone()
            if window_state is not None:
                if window_state[0]:
                    raise StaleLease(tenant)
                raise WindowConflict(tenant)
            busy = {slot for (slot,) in db.execute('SELECT DISTINCT slot FROM sends')}
            busy.update(slot for (slot,) in db.execute('SELECT slot FROM leases'))
            busy.update(slot for (slot,) in db.execute('SELECT slot FROM window_leases'))
            # A slot held by a probe is not assignable to a new tenant.  This
            # governs only tenants other than the existing lease holder of
            # that slot; the holder's own renewal path was handled above.
            self._reap_dead_probes(db)
            busy.update(slot for (slot,) in db.execute('SELECT slot FROM probes'))
            if all(slot in busy for slot in range(len(self.prefixes))):
                raise NoPrefix(tenant)
            expires = now + ttl
            blocked_until, windows = self._snapshot(db, now)
            chosen = None
            for slot in range(len(self.prefixes)):
                if slot in busy:
                    continue
                if self._feasible_with_lease(blocked_until, windows, slot, expires):
                    chosen = slot
                    break
            if chosen is None:
                # Physical free slots exist, but each one breaks a promise.
                raise WindowConflict(tenant)
            cursor = db.execute('INSERT INTO leases(tenant, slot, port, expires) VALUES (?,?,?,?)',
                                (tenant, chosen, port, expires))
            return Lease(cursor.lastrowid, self.prefixes[chosen], expires)

    # ------------------------------------------------------------------
    # Maintenance windows
    # ------------------------------------------------------------------

    def _parse_block(self, prefix):
        try:
            network = ipaddress.IPv6Network(prefix, strict=True)
        except ValueError as exc:
            raise ValueError('window prefix must be a canonical IPv6 CIDR') from exc
        if (network.prefixlen != self.length - 1 or not network.subnet_of(self.parent)
                or str(network) != prefix):
            raise ValueError('window prefix must be the canonical one-bit-shorter pool CIDR')
        slot_size = self.prefixes[0].num_addresses
        offset = int(network.network_address) - int(self.parent.network_address)
        block_size = slot_size * 2
        if offset % block_size:
            raise ValueError('window prefix is not aligned to a two-slot block')
        block = offset // block_size
        if not 0 <= block < len(self.prefixes) // 2:
            raise ValueError('window prefix lies outside the pool')
        return block

    def _validate_request(self, request, now):
        if not isinstance(request, dict):
            raise ValueError('each window request must be a dict')
        try:
            window_id = request['id']
            start = request['start']
            end = request['end']
            prefix = request['prefix']
            sites = request['sites']
        except (KeyError, TypeError) as exc:
            raise ValueError('window request requires id, start, end, prefix and sites') from exc
        if not isinstance(window_id, str) or not 0 < len(window_id) <= self._MAX_NAME:
            raise ValueError('window id must be a non-empty string of at most 128 characters')
        if type(start) is not int or type(end) is not int or not now < start < end <= now + 86400:
            raise ValueError('window requires now < start < end <= now + 86400')
        if not isinstance(sites, (list, tuple)) or len(sites) != 2:
            raise ValueError('window requires exactly two (tenant, port) sites')
        parsed_sites = []
        for site in sites:
            if not isinstance(site, (list, tuple)) or len(site) != 2:
                raise ValueError('each window site must be a (tenant, port) pair')
            site_tenant, site_port = site
            if (not isinstance(site_tenant, str) or not 0 < len(site_tenant) <= self._MAX_NAME
                    or type(site_port) is not int or not 0 < site_port <= 65535):
                raise ValueError('window site tenant and port are invalid')
            parsed_sites.append((site_tenant, site_port))
        if prefix is None:
            block = None
        else:
            if not isinstance(prefix, str):
                raise ValueError('window prefix must be None or a canonical IPv6 CIDR string')
            block = self._parse_block(prefix)
        return {
            'id': window_id, 'start': start, 'end': end, 'block': block,
            'fixed': block is not None, 'sites': parsed_sites,
        }

    def schedule_windows(self, requests):
        now = self.clock()
        if not isinstance(requests, list) or not 0 < len(requests) <= self._MAX_BATCH:
            raise ValueError('schedule_windows expects 1 to 38 request dicts')
        parsed = [self._validate_request(request, now) for request in requests]
        batch_ids, batch_sites = set(), set()
        for request in parsed:
            if request['id'] in batch_ids:
                raise ValueError('window id repeated within the batch')
            batch_ids.add(request['id'])
            for site_tenant, _ in request['sites']:
                if site_tenant in batch_sites:
                    raise ValueError('window site repeated within the batch')
                batch_sites.add(site_tenant)

        with self._writer() as db:
            self._reap_dead_sends(db)
            # Rows expired since the last call never constrain new promises.
            self._expire(db, now)
            for request in parsed:
                if db.execute('SELECT 1 FROM windows WHERE end > ? AND id=?',
                              (now, request['id'])).fetchone():
                    raise WindowConflict(request['id'])
                for site_tenant, _ in request['sites']:
                    if db.execute(
                            'SELECT 1 FROM windows WHERE end > ? AND (site0=? OR site1=?)',
                            (now, site_tenant, site_tenant)).fetchone():
                        raise WindowConflict(site_tenant)
                    if db.execute('SELECT 1 FROM leases WHERE tenant=?',
                                  (site_tenant,)).fetchone():
                        raise WindowConflict(site_tenant)
            counts = {bool(fixed): count for fixed, count in db.execute(
                'SELECT fixed, COUNT(*) FROM windows WHERE end > ? GROUP BY fixed', (now,))}
            fixed_count = counts.get(True, 0)
            movable_count = counts.get(False, 0)
            for request in parsed:
                if request['fixed']:
                    fixed_count += 1
                else:
                    movable_count += 1
            if movable_count > self._MAX_MOVABLE or fixed_count > self._MAX_FIXED:
                raise WindowConflict('window pool quota exceeded')

            blocked_until, windows = self._snapshot(db, now)
            for request in parsed:
                windows.append((request['id'], request['start'], request['end'],
                                request['block'], request['fixed']))
            if not self._feasible(blocked_until, windows):
                raise WindowConflict('the batch cannot be delivered alongside existing promises')

            for request in parsed:
                (site0, port0), (site1, port1) = request['sites']
                db.execute('INSERT INTO windows(id, start, end, block, fixed, activated, '
                           'site0, port0, site1, port1) VALUES (?,?,?,?,?,0,?,?,?,?)',
                           (request['id'], request['start'], request['end'], request['block'],
                            1 if request['fixed'] else 0, site0, port0, site1, port1))
        return tuple(request['id'] for request in parsed)

    def activate_window(self, window_id):
        if not isinstance(window_id, str) or not window_id:
            raise ValueError('window id required')
        with self._writer() as db:
            self._reap_dead_sends(db)
            now = self.clock()
            self._expire(db, now)
            self._reap_dead_probes(db)
            row = db.execute('SELECT start, end, block, fixed, activated, '
                             'site0, port0, site1, port1 FROM windows WHERE id=?',
                             (window_id,)).fetchone()
            if row is None:
                raise WindowNotReady(window_id)
            start, end, block, fixed, activated, site0, port0, site1, port1 = row
            if now < start or now >= end:
                raise WindowNotReady(window_id)
            if activated:
                # Idempotent, including after reopening the database: the
                # original two tokens are the only leases ever published.
                existing = db.execute(
                    'SELECT token, slot, port FROM window_leases WHERE window_id=? ORDER BY slot',
                    (window_id,)).fetchall()
                return tuple(Lease(token, self.prefixes[slot], end)
                             for token, slot, port in existing)

            blocked_until, windows = self._snapshot(db, now)
            in_flight = {slot for (slot,) in db.execute('SELECT DISTINCT slot FROM sends')}
            in_flight.update(slot for (slot,) in db.execute('SELECT slot FROM probes'))
            candidates = [block] if fixed else range(len(self.prefixes) // 2)
            chosen = None
            for candidate in candidates:
                slot0, slot1 = candidate * 2, candidate * 2 + 1
                if slot0 in in_flight or slot1 in in_flight:
                    # Currently undeliverable; a movable window tries another
                    # block, a fixed one (or an exhausted movable one) fails.
                    continue
                # Pin the target window onto this candidate while every other
                # commitment keeps its freedom, then re-judge the whole pool.
                forced = [
                    (candidate_id, candidate_start, candidate_end,
                     candidate if candidate_id == window_id else candidate_block,
                     True if candidate_id == window_id else candidate_fixed)
                    for candidate_id, candidate_start, candidate_end, candidate_block, candidate_fixed
                    in windows
                ]
                if self._feasible(blocked_until, forced):
                    chosen = candidate
                    break
            if chosen is None:
                raise RouteBusy(window_id)

            leases = []
            for slot, site_tenant, site_port in (
                    (chosen * 2, site0, port0), (chosen * 2 + 1, site1, port1)):
                cursor = db.execute(
                    'INSERT INTO window_leases(window_id, slot, tenant, port, expires) '
                    'VALUES (?,?,?,?,?)',
                    (window_id, slot, site_tenant, site_port, end))
                leases.append(Lease(cursor.lastrowid, self.prefixes[slot], end))
            db.execute('UPDATE windows SET activated=1, block=? WHERE id=?',
                       (chosen, window_id))
            return tuple(leases)

    # ------------------------------------------------------------------
    # UDP delivery
    # ------------------------------------------------------------------

    def forward(self, destination, payload):
        address = ipaddress.IPv6Address(destination)
        if address not in self.parent:
            raise NoRoute(destination)
        slot = (int(address) - int(self.parent.network_address)) // self.prefixes[0].num_addresses
        # Qualify and claim the slot in a short transaction; no UDP work happens
        # while holding the database writer lock.
        with self._writer() as db:
            self._reap_dead_sends(db)
            now = self.clock()
            route = db.execute(
                'SELECT token, port FROM leases WHERE slot=? AND expires > ? '
                'UNION ALL '
                'SELECT token, port FROM window_leases WHERE slot=? AND expires > ? LIMIT 1',
                (slot, now, slot, now)).fetchone()
            if route is None:
                raise NoRoute(destination)
            token, port = route
            send_id = db.execute('INSERT INTO sends(slot,token,port,pid) VALUES (?,?,?,?)',
                                 (slot, token, port, os.getpid())).lastrowid
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.settimeout(1)
                # The bound port stays fixed even if the lease expires before
                # the socket call actually runs.
                return self._sendto(sender, payload, ('127.0.0.1', port))
        finally:
            with self._writer() as cleanup:
                cleanup.execute('DELETE FROM sends WHERE id=?', (send_id,))

    def _sendto(self, sender, payload, endpoint):
        return sender.sendto(payload, endpoint)
