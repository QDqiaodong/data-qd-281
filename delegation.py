"""Persistent IPv6 prefix leases and a lease-backed UDP tunnel selector.

A send that has qualified against a lease is recorded in the ``sends`` table
and keeps occupying its prefix until the local socket call returns, even if
the lease expires in the meantime.  SQLite writer transactions stay short:
the UDP send itself runs without any database lock, so a hung send only blocks
the affected prefix (port changes and reassignment), never other sites.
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


@dataclass(frozen=True)
class Lease:
    token: int
    prefix: ipaddress.IPv6Network
    expires: int


class Delegator:
    # Short transactions only: a writer never waits on UDP, so a bounded
    # retry settles WAL writer contention instead of leaking "database is
    # locked" to the caller when many processes qualify sends at once.
    _LOCK_RETRIES = 50

    def __init__(self, path, parent, length, clock):
        self.path = str(path)
        self.parent = ipaddress.IPv6Network(parent)
        if not self.parent.prefixlen <= length <= min(128, self.parent.prefixlen + 12):
            raise ValueError('delegation requires at most 4096 sites in one parent')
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
            self._reap_dead_sends(db)

    def _open(self):
        # WAL lets several trusted processes (and threads within one process)
        # take short writer turns instead of racing on a single rollback
        # journal; the setting persists inside the database file and is
        # harmless for databases created by older versions.
        connection = sqlite3.connect(self.path, timeout=10)
        connection.execute('PRAGMA journal_mode=WAL')
        return connection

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

    def acquire(self, tenant, port, ttl, *, token=None):
        if (not isinstance(tenant, str) or not tenant or type(port) is not int
                or not 0 < port <= 65535 or type(ttl) is not int or not 0 < ttl <= 86400
                or (token is not None and (type(token) is not int or token < 1))):
            raise ValueError('tenant, loopback port and lease duration required')
        with self._writer() as db:
            self._reap_dead_sends(db)
            now = self.clock()
            db.execute('DELETE FROM leases WHERE expires <= ?', (now,))
            old = db.execute('SELECT token,slot,port FROM leases WHERE tenant=?',
                             (tenant,)).fetchone()
            if old is not None and token == old[0]:
                old_token, slot, old_port = old
                expires = now + ttl
                if port == old_port:
                    # A pure renewal never waits on in-flight sends.
                    db.execute('UPDATE leases SET expires=? WHERE token=?', (expires, old_token))
                    return Lease(old_token, self.prefixes[slot], expires)
                # The authoritative RouteBusy check must be the last statement
                # in this same writer transaction: no qualification can commit
                # an occupancy row between the check and the port update.
                if db.execute('SELECT 1 FROM sends WHERE slot=? LIMIT 1', (slot,)).fetchone():
                    raise RouteBusy(tenant)
                db.execute('UPDATE leases SET port=?,expires=? WHERE token=?',
                           (port, expires, old_token))
                return Lease(old_token, self.prefixes[slot], expires)
            if old is not None or token is not None:
                raise StaleLease(tenant)
            busy = {slot for (slot,) in db.execute('SELECT slot FROM sends')}
            busy.update(slot for (slot,) in db.execute('SELECT slot FROM leases'))
            slot = next((i for i in range(len(self.prefixes)) if i not in busy), None)
            if slot is None:
                raise NoPrefix(tenant)
            cursor = db.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                                (tenant, slot, port, now + ttl))
            return Lease(cursor.lastrowid, self.prefixes[slot], now + ttl)

    def forward(self, destination, payload):
        address = ipaddress.IPv6Address(destination)
        if address not in self.parent:
            raise NoRoute(destination)
        slot = (int(address) - int(self.parent.network_address)) // self.prefixes[0].num_addresses
        # Qualify and claim the slot in a short transaction; no UDP work happens
        # while holding the database writer lock.
        with self._writer() as db:
            self._reap_dead_sends(db)
            route = db.execute('SELECT token,port FROM leases WHERE slot=? AND expires>?',
                               (slot, self.clock())).fetchone()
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
