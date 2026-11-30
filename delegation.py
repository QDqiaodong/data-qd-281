"""Persistent IPv6 prefix leases and a lease-backed UDP tunnel selector."""
import ipaddress
import socket
import sqlite3
from contextlib import closing
from dataclasses import dataclass


class NoPrefix(Exception):
    pass


class StaleLease(Exception):
    pass


class NoRoute(Exception):
    pass


@dataclass(frozen=True)
class Lease:
    token: int
    prefix: ipaddress.IPv6Network
    expires: int


class Delegator:
    def __init__(self, path, parent, length, clock):
        self.path = str(path)
        self.parent = ipaddress.IPv6Network(parent)
        if not self.parent.prefixlen <= length <= min(128, self.parent.prefixlen + 12):
            raise ValueError('delegation requires at most 4096 sites in one parent')
        self.prefixes = tuple(self.parent.subnets(new_prefix=length))
        self.clock = clock
        with closing(self._open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS pool (singleton INTEGER PRIMARY KEY, config TEXT)')
            db.execute('INSERT OR IGNORE INTO pool VALUES (1, ?)', (f'{self.parent}:{length}',))
            if db.execute('SELECT config FROM pool WHERE singleton=1').fetchone()[0] != f'{self.parent}:{length}':
                raise ValueError('different prefix pool configuration')
            db.execute('CREATE TABLE IF NOT EXISTS leases (token INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'tenant TEXT UNIQUE NOT NULL, slot INTEGER UNIQUE NOT NULL, '
                       'port INTEGER NOT NULL, expires INTEGER NOT NULL)')

    def _open(self):
        return sqlite3.connect(self.path, timeout=2)

    def acquire(self, tenant, port, ttl, *, token=None):
        if (not isinstance(tenant, str) or not tenant or type(port) is not int
                or not 0 < port <= 65535 or type(ttl) is not int or not 0 < ttl <= 86400
                or (token is not None and (type(token) is not int or token < 1))):
            raise ValueError('tenant, loopback port and lease duration required')
        with closing(self._open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            db.execute('DELETE FROM leases WHERE expires <= ?', (now,))
            old = db.execute('SELECT token,slot FROM leases WHERE tenant=?', (tenant,)).fetchone()
            if old is not None and token == old[0]:
                db.execute('UPDATE leases SET port=?,expires=? WHERE token=?', (port, now + ttl, token))
                return Lease(token, self.prefixes[old[1]], now + ttl)
            if old is not None or token is not None:
                raise StaleLease(tenant)
            occupied = {slot for (slot,) in db.execute('SELECT slot FROM leases')}
            slot = next((i for i in range(len(self.prefixes)) if i not in occupied), None)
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
        # Hold the allocator lock until send has used the selected lease.
        with closing(self._open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            route = db.execute('SELECT port FROM leases WHERE slot=? AND expires>?',
                               (slot, self.clock())).fetchone()
            if route is None:
                raise NoRoute(destination)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.settimeout(1)
                return sender.sendto(payload, ('127.0.0.1', route[0]))
