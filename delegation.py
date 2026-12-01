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
"""
import ipaddress
import os
import socket
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass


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

    def __init__(self, path, parent, length, clock):
        self.path = str(path)
        self.parent = ipaddress.IPv6Network(parent)
        if not self.parent.prefixlen <= length <= min(128, self.parent.prefixlen + 12):
            raise ValueError('delegation requires at most 4096 sites in one parent')
        self.length = length
        self.prefixes = tuple(self.parent.subnets(new_prefix=length))
        self.clock = clock
        with self._writer() as db:
            db.execute('CREATE TABLE IF NOT EXISTS pool (singleton INTEGER PRIMARY KEY, config TEXT)')
            db.execute('INSERT OR IGNORE INTO pool VALUES (1, ?)', (f'{self.parent}:{length}',))
            if db.execute('SELECT config FROM pool WHERE singleton=1').fetchone()[0] != f'{self.parent}:{length}':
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
            self._expire(db, self.clock())

    def _open(self):
        # WAL lets several trusted processes (and threads within one process)
        # take short writer turns instead of racing on a single rollback
        # journal; the setting persists inside the database file and is
        # harmless for databases created by older versions.  busy_timeout lets
        # the SQLite lock manager wait inside C for a held writer lock, so
        # contention is absorbed before a Python-level retry is even needed.
        last_error = None
        for _ in range(self._LOCK_RETRIES):
            connection = sqlite3.connect(self.path, timeout=10)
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

    @contextmanager
    def _writer(self):
        connection = self._open()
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
            old = db.execute('SELECT token, slot, port FROM leases WHERE tenant=?',
                             (tenant,)).fetchone()
            if old is not None and token == old[0]:
                old_token, slot, old_port = old
                # RouteBusy keeps its original precedence: when both the send
                # occupancy and the capacity check fail, report RouteBusy and
                # leave the old port and expiry untouched.
                if port != old_port and db.execute(
                        'SELECT 1 FROM sends WHERE slot=? LIMIT 1', (slot,)).fetchone():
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
