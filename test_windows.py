"""Acceptance tests for maintenance-window admission, activation and delivery."""
import json
import os
import resource
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import (Delegator, Lease, NoPrefix, NoRoute, RouteBusy,
                       StaleLease, WindowConflict, WindowNotReady)

PARENT = '2001:db8::/45'   # 8 slots at /48, four aligned two-slot blocks
LENGTH = 48


class Clock:
    def __init__(self, value):
        self.value = value

    def __call__(self):
        return self.value


def receiver():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(2)
    return sock


def bound_receiver(port):
    """Receiver pinned to the exact loopback port a window site will use."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', port))
    sock.settimeout(2)
    return closing(sock)


def block_prefix(index):
    # Canonical CIDR of aligned block ``index`` inside the /45 -> /48 pool:
    # block k spans slots 2k, 2k+1 and is 2001:db8:<2k hex>::/47.
    import ipaddress
    return str(ipaddress.ip_network(f'2001:db8:{index * 2:x}::/47'))


def window_request(window_id, start, end, sites, prefix=None):
    return {'id': window_id, 'start': start, 'end': end,
            'prefix': prefix, 'sites': sites}


class WindowAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'pool.db'
        self.clock = Clock(100)
        self.pool = Delegator(self.path, PARENT, LENGTH, self.clock)

    # ------------------------------------------------------------------
    # Main acceptance scenario on eight slots
    # ------------------------------------------------------------------

    def test_eight_slot_acceptance_scenario(self):
        pool, clock = self.pool, self.clock
        # Two ordinary leases span the window horizon, pinning slots 4 and 6.
        # Insert them directly so their slots are exact (tests may seed state;
        # production allocation still goes through Delegator.acquire).
        raw = sqlite3.connect(self.path)
        raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                    ('keep4', 4, 4001, 300))
        raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                    ('keep6', 6, 4002, 300))
        raw.commit()
        raw.close()

        bridge_sites = [('bridge-a', 5100), ('bridge-b', 5101)]
        east_sites = [('east-a', 5200), ('east-b', 5201)]
        west_sites = [('west-a', 5300), ('west-b', 5301)]

        accepted = pool.schedule_windows([
            window_request('bridge', 110, 130, bridge_sites),
            window_request('east', 115, 120, east_sites, prefix=block_prefix(0)),
        ])
        self.assertEqual(accepted, ('bridge', 'east'))

        # west cannot be added: bridge would have a block for each timeslice
        # but no single block it could hold for its whole remaining window.
        with self.assertRaises(WindowConflict):
            pool.schedule_windows([
                window_request('west', 120, 130, west_sites, prefix=block_prefix(1))])
        stored = sqlite3.connect(self.path).execute(
            "SELECT id FROM windows ORDER BY id").fetchall()
        self.assertEqual(stored, [('bridge',), ('east',)])

        # A short ordinary lease ending at 110 may still take slot 0.
        short = pool.acquire('short', 4100, 10)
        self.assertEqual(str(short.prefix), '2001:db8::/48')
        # Extending it through 125 would collide with east on block 0: refused,
        # and the original expiry is preserved.
        with self.assertRaises(WindowConflict):
            pool.acquire('short', 4100, 25, token=short.token)
        row = sqlite3.connect(self.path).execute(
            'SELECT expires FROM leases WHERE tenant=?', ('short',)).fetchone()
        self.assertEqual(row, (110,))
        # A fresh lease through 125 skips the first four slots and lands on 5.
        fresh = pool.acquire('fresh', 4101, 25)
        self.assertEqual(str(fresh.prefix), '2001:db8:5::/48')

        # Promised routes do not accept UDP before activation: probe a slot
        # that no ordinary lease holds (slot 2 belongs to no lease yet).
        with receiver() as recv:
            with self.assertRaises(NoRoute):
                pool.forward('2001:db8:2::1', b'before-bridge')

        # At 110 the short lease expires; bridge avoids the east-promised
        # block 0 and activates on block 1 (slots 2-3).
        clock.value = 110
        with bound_receiver(5100) as b_recv0, bound_receiver(5101) as b_recv1, \
                bound_receiver(5200) as e_recv0, bound_receiver(5201) as e_recv1:
            self.assertEqual([s.getsockname()[1] for s in (b_recv0, b_recv1)],
                             [5100, 5101])
            bridge_leases = pool.activate_window('bridge')
            self.assertEqual([str(lease.prefix) for lease in bridge_leases],
                             ['2001:db8:2::/48', '2001:db8:3::/48'])
            self.assertEqual([lease.expires for lease in bridge_leases], [130, 130])

            # Reopening the database keeps the promise and the exact tokens.
            reopened = Delegator(self.path, PARENT, LENGTH, self.clock)
            again = reopened.activate_window('bridge')
            self.assertEqual([lease.token for lease in again],
                             [lease.token for lease in bridge_leases])

            reopened.forward('2001:db8:2::1', b'bridge0')
            reopened.forward('2001:db8:3::1', b'bridge1')
            self.assertEqual(b_recv0.recv(64), b'bridge0')
            self.assertEqual(b_recv1.recv(64), b'bridge1')

            # A window lease cannot be renewed or repointed through acquire.
            with self.assertRaises(WindowConflict):
                reopened.acquire('bridge-a', 5199, 5, token=bridge_leases[0].token)
            # A token-less repeat for the now-live site follows StaleLease.
            with self.assertRaises(StaleLease):
                reopened.acquire('bridge-b', 5199, 5)

            # east activates at 115 on its fixed block 0.
            clock.value = 115
            east_leases = reopened.activate_window('east')
            self.assertEqual([str(lease.prefix) for lease in east_leases],
                             ['2001:db8::/48', '2001:db8:1::/48'])
            reopened.forward('2001:db8::1', b'east0')
            reopened.forward('2001:db8:1::1', b'east1')
            self.assertEqual(e_recv0.recv(64), b'east0')
            self.assertEqual(e_recv1.recv(64), b'east1')

            # At 120 east stops accepting new sends; bridge still delivers.
            clock.value = 120
            with self.assertRaises(NoRoute):
                reopened.forward('2001:db8::1', b'east-closed')
            reopened.forward('2001:db8:2::1', b'bridge-still')
            self.assertEqual(b_recv0.recv(64), b'bridge-still')

            # west was never accepted, so it cannot activate.
            with self.assertRaises(WindowNotReady):
                reopened.activate_window('west')

    def test_route_busy_when_only_block_is_temporarily_undeliverable(self):
        # One aligned block: pool /63 delegated at /64 -> slots 0 and 1.
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'one.db'
            clock = Clock(100)
            pool = Delegator(path, '2001:db8::/63', 64, clock)
            with receiver() as old_recv, receiver() as new0, receiver() as new1:
                old_port = old_recv.getsockname()[1]
                port0, port1 = new0.getsockname()[1], new1.getsockname()[1]
                # Short ordinary lease on slot 0, ending exactly at 110.
                pool.acquire('old', old_port, 10)
                qualified = threading.Event()
                release = threading.Event()

                def hooked_send(sender, payload, endpoint):
                    qualified.set()
                    release.wait(5)
                    return sender.sendto(payload, endpoint)

                pool._sendto = hooked_send
                worker = threading.Thread(target=pool.forward,
                                          args=('2001:db8::1', b'old-dgram'))
                worker.start()
                qualified.wait(5)

                # The lease has expired but its in-flight send still isolates
                # slot 0; the promised window cannot be delivered right now.
                clock.value = 110
                pool.schedule_windows([
                    window_request('w', 111, 120,
                                   [('w0', port0), ('w1', port1)])])
                clock.value = 111
                with self.assertRaises(RouteBusy):
                    pool.activate_window('w')
                # Neither new route was published.
                with self.assertRaises(NoRoute):
                    pool.forward('2001:db8::1', b'new0')
                with self.assertRaises(NoRoute):
                    pool.forward('2001:db8:0:1::1', b'new1')
                # No window leases were created.
                self.assertEqual(sqlite3.connect(path).execute(
                    'SELECT COUNT(*) FROM window_leases').fetchone()[0], 0)

                release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(old_recv.recv(64), b'old-dgram')

                # The promise is retryable on the same block and then delivers.
                leases = pool.activate_window('w')
                self.assertEqual([str(lease.prefix) for lease in leases],
                                 ['2001:db8::/64', '2001:db8:0:1::/64'])
                pool.forward('2001:db8::1', b'new-dgram0')
                pool.forward('2001:db8:0:1::1', b'new-dgram1')
                self.assertEqual(new0.recv(64), b'new-dgram0')
                self.assertEqual(new1.recv(64), b'new-dgram1')
                # Repeated activation returns the same leases.
                self.assertEqual([lease.token for lease in pool.activate_window('w')],
                                 [lease.token for lease in leases])

    # ------------------------------------------------------------------
    # Validation and conflict semantics
    # ------------------------------------------------------------------

    def test_request_validation_raises_value_error(self):
        good_sites = [('t0', 9000), ('t1', 9001)]
        bad_requests = [
            [],
            [window_request('x', 100, 130, good_sites)],                       # start == now
            [window_request('x', 120, 120, good_sites)],                       # start == end
            [window_request('x', 120, 100 + 86400 + 1, good_sites)],           # horizon
            [window_request('x', 120, 130, [('t0', 9000)])],                   # one site
            [window_request('x', 120, 130, [('t0', 0), ('t1', 9001)])],        # bad port
            [window_request('x', 120, 130, [('', 9000), ('t1', 9001)])],       # empty tenant
            [window_request('x', 120, 130, good_sites, prefix='2001:db8::/48')],  # wrong length
            [window_request('x', 120, 130, good_sites, prefix='2001:db8:1::/47')],  # unaligned
            [window_request('x', 120, 130, good_sites, prefix='2001:DB8::/47')],   # non-canonical
            [{'id': 'x', 'start': 120, 'end': 130, 'sites': good_sites}],      # missing prefix
            'not-a-list',
        ]
        for bad in bad_requests:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.pool.schedule_windows(bad)
        long_name = 'z' * 129
        with self.assertRaises(ValueError):
            self.pool.schedule_windows([
                window_request(long_name, 120, 130, good_sites)])
        too_many = [window_request(f'w{i}', 120, 130,
                                   [(f'a{i}', 9000), (f'b{i}', 9001)])
                    for i in range(39)]
        with self.assertRaises(ValueError):
            self.pool.schedule_windows(too_many)

    def test_batch_identity_duplicates_are_value_errors(self):
        sites_a = [('a0', 9000), ('a1', 9001)]
        sites_b = [('b0', 9000), ('b1', 9001)]
        with self.assertRaises(ValueError):
            self.pool.schedule_windows([
                window_request('dup', 110, 120, sites_a),
                window_request('dup', 120, 130, sites_b)])
        with self.assertRaises(ValueError):
            self.pool.schedule_windows([
                window_request('w1', 110, 120, [('shared', 9000), ('a1', 9001)]),
                window_request('w2', 120, 130, [('shared', 9002), ('b1', 9003)])])
        self.assertEqual(sqlite3.connect(self.path).execute(
            'SELECT COUNT(*) FROM windows').fetchone()[0], 0)

    def test_active_identity_and_quota_conflicts(self):
        # An active ordinary lease blocks a window using the same tenant.
        self.pool.acquire('busy-tenant', 9000, 50)
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('w', 110, 120,
                               [('busy-tenant', 9001), ('other', 9002)])])

        # Six movable windows is the maximum; stagger them so the four-block
        # pool can still place every promise (quota and feasibility are
        # separate checks).
        batch = [window_request(f'm{i}', 110 + 10 * (i % 3), 115 + 10 * (i % 3),
                                [(f'm{i}a', 9100 + 2 * i), (f'm{i}b', 9101 + 2 * i)])
                 for i in range(6)]
        self.assertEqual(len(self.pool.schedule_windows(batch)), 6)
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('m6', 150, 160, [('m6a', 9500), ('m6b', 9501)])])

        # Fixed-window quota of 32: eight disjoint time slices over the four
        # blocks keep placement feasible while the quota itself binds.
        fixed = [window_request(f'f{i}', 200 + 10 * (i // 4), 205 + 10 * (i // 4),
                                [(f'f{i}a', 9600 + 2 * i), (f'f{i}b', 9601 + 2 * i)],
                                prefix=block_prefix(i % 4))
                 for i in range(32)]
        self.assertEqual(len(self.pool.schedule_windows(fixed)), 32)
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('f32', 200, 210, [('f32a', 9700), ('f32b', 9701)],
                               prefix=block_prefix(0))])

    def test_fixed_window_rejects_block_taken_by_ordinary_lease(self):
        self.pool.acquire('slot0', 9000, 100)  # occupies block 0 until 200
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('fixed', 110, 120,
                               [('fa', 9001), ('fb', 9002)],
                               prefix=block_prefix(0))])

    def test_activation_timing_and_idempotency(self):
        sites = [('a0', 9000), ('a1', 9001)]
        with self.assertRaises(WindowNotReady):
            self.pool.activate_window('never-scheduled')
        self.pool.schedule_windows([window_request('w', 110, 120, sites)])
        with self.assertRaises(WindowNotReady):
            self.pool.activate_window('w')       # before start
        self.clock.value = 120
        with self.assertRaises(WindowNotReady):
            self.pool.activate_window('w')       # at/after end
        self.clock.value = 115
        leases = self.pool.activate_window('w')
        again = self.pool.activate_window('w')
        self.assertEqual([lease.token for lease in again],
                         [lease.token for lease in leases])
        self.assertTrue(all(isinstance(lease, Lease) for lease in leases))

    def test_expired_identities_become_reusable(self):
        sites = [('reuse-a', 9000), ('reuse-b', 9001)]
        self.pool.schedule_windows([window_request('old-id', 110, 120, sites)])
        self.clock.value = 125
        # Both the window id and its site tenants are free again.
        self.pool.schedule_windows([
            window_request('old-id', 130, 140,
                           [('reuse-a', 9002), ('reuse-b', 9003)])])
        # An old window lease token from the finished window cannot renew.
        self.clock.value = 135
        leases = self.pool.activate_window('old-id')
        self.clock.value = 145
        with self.assertRaises(StaleLease):
            self.pool.acquire('reuse-a', 9004, 5, token=leases[0].token)

    def test_route_busy_precedence_over_window_conflict_on_renewal(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rb.db'
            clock = Clock(100)
            pool = Delegator(path, '2001:db8::/62', 64, clock)
            with receiver() as recv:
                port = recv.getsockname()[1]
                lease = pool.acquire('tenant', port, 10)
                # A fixed window on the same block makes extending the lease
                # infeasible, but the in-flight send must win the error race.
                pool.schedule_windows([
                    window_request('w', 111, 120,
                                   [('wa', 9000), ('wb', 9001)],
                                   prefix='2001:db8::/63')])
                qualified = threading.Event()
                release = threading.Event()

                def hooked_send(sender, payload, endpoint):
                    qualified.set()
                    release.wait(5)
                    return sender.sendto(payload, endpoint)

                pool._sendto = hooked_send
                worker = threading.Thread(target=pool.forward,
                                          args=('2001:db8::1', b'x'))
                worker.start()
                qualified.wait(5)
                with self.assertRaises(RouteBusy):
                    pool.acquire('tenant', port + 1, 50, token=lease.token)
                # Original port and expiry are intact.
                row = sqlite3.connect(path).execute(
                    'SELECT port, expires FROM leases WHERE tenant=?',
                    ('tenant',)).fetchone()
                self.assertEqual(row, (port, 110))
                release.set()
                worker.join(5)

    def test_movable_activation_keeps_other_promises_feasible(self):
        # Slots 4 and 6 occupied for the whole horizon; east pins block 0.
        raw = sqlite3.connect(self.path)
        raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                    ('keep4', 4, 4001, 300))
        raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                    ('keep6', 6, 4002, 300))
        raw.commit()
        raw.close()
        self.pool.schedule_windows([
            window_request('bridge', 110, 130,
                           [('bridge-a', 5100), ('bridge-b', 5101)]),
            window_request('east', 115, 120,
                           [('east-a', 5200), ('east-b', 5201)],
                           prefix=block_prefix(0)),
        ])
        self.clock.value = 110
        leases = self.pool.activate_window('bridge')
        # Smallest deliverable block that leaves east feasible is block 1.
        self.assertEqual([str(lease.prefix) for lease in leases],
                         ['2001:db8:2::/48', '2001:db8:3::/48'])
        self.clock.value = 115
        east = self.pool.activate_window('east')
        self.assertEqual([str(lease.prefix) for lease in east],
                         ['2001:db8::/48', '2001:db8:1::/48'])

    def test_promises_survive_reopen_and_reject_incompatible_lease(self):
        self.pool.schedule_windows([
            window_request('w', 110, 120,
                           [('wa', 9000), ('wb', 9001)], prefix=block_prefix(0))])
        # Fill blocks 1..3 (slots 2..7) with horizon-spanning leases seeded
        # directly, so the only slots left are the two promised on block 0.
        raw = sqlite3.connect(self.path)
        for slot in range(2, 8):
            raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                        (f'fill{slot}', slot, 9100 + slot, 200))
        raw.commit()
        raw.close()
        reopened = Delegator(self.path, PARENT, LENGTH, self.clock)
        # Any further long lease would have to steal a block-0 slot.
        with self.assertRaises(WindowConflict):
            reopened.acquire('blocked0a', 9003, 50)
        with self.assertRaises(WindowConflict):
            reopened.acquire('blocked0b', 9004, 50)
        # A short lease ending exactly at the window start still fits slot 0.
        short = reopened.acquire('short0', 9005, 10)
        self.assertEqual(str(short.prefix), '2001:db8::/48')
        self.clock.value = 110
        activated = reopened.activate_window('w')
        self.assertEqual([str(lease.prefix) for lease in activated],
                         ['2001:db8::/48', '2001:db8:1::/48'])

    def test_noprefix_precedes_window_conflict(self):
        # A one-block pool: occupy both slots, then promise a window and ask
        # for another lease: NoPrefix must win over WindowConflict.
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'full.db'
            pool = Delegator(path, '2001:db8::/63', 64, Clock(100))
            # Both slots full with leases ending exactly when the window
            # starts, so the window itself stays feasible while no physical
            # slot is free for an additional ordinary lease.
            pool.acquire('s0', 9000, 10)
            pool.acquire('s1', 9001, 10)
            pool.schedule_windows([
                window_request('w', 111, 120,
                               [('wa', 9002), ('wb', 9003)])])
            with self.assertRaises(NoPrefix):
                pool.acquire('overflow', 9004, 10)

    def test_window_site_without_token_blocked_before_and_stale_after(self):
        self.pool.schedule_windows([
            window_request('w', 110, 120, [('wa', 9000), ('wb', 9001)])])
        # Before activation a token-less request conflicts with the promise.
        with self.assertRaises(WindowConflict):
            self.pool.acquire('wa', 9002, 5)
        self.clock.value = 115
        leases = self.pool.activate_window('w')
        # Once live, a token-less repeat follows the ordinary duplicate
        # path and reports StaleLease.
        with self.assertRaises(StaleLease):
            self.pool.acquire('wa', 9003, 5)
        # A valid window lease token still cannot renew via ordinary acquire.
        with self.assertRaises(WindowConflict):
            self.pool.acquire('wa', 9004, 5, token=leases[0].token)
        # An unrelated token for the same tenant is stale, not a conflict.
        with self.assertRaises(StaleLease):
            self.pool.acquire('wa', 9005, 5, token=leases[0].token + 9999)

    def test_site_and_id_clashes_with_existing_open_windows(self):
        self.pool.schedule_windows([
            window_request('w1', 110, 130, [('sa', 9000), ('sb', 9001)])])
        # Same window id while the first window is still open.
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('w1', 140, 150, [('sc', 9002), ('sd', 9003)])])
        # A site tenant already promised to an open window.
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('w2', 140, 150, [('sa', 9004), ('se', 9005)])])

    def test_failed_batch_leaves_no_promises(self):
        good = window_request('ok', 110, 115, [('g0', 9000), ('g1', 9001)])
        # The second request pins the only block the first movable window
        # could use in a one-block pool, twice over the same interval.
        bad_fixed = window_request(
            'fixed', 110, 115, [('f0', 9002), ('f1', 9003)],
            prefix='2001:db8::/63')
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'atomic.db'
            pool = Delegator(path, '2001:db8::/63', 64, Clock(100))
            with self.assertRaises(WindowConflict):
                pool.schedule_windows([good, bad_fixed])
            db = sqlite3.connect(path)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM windows').fetchone()[0], 0)
            # The pool is immediately reusable for a feasible request.
            self.assertEqual(pool.schedule_windows([good]), ('ok',))

    def test_old_ordinary_token_cannot_renew_later_lease(self):
        first = self.pool.acquire('tenant', 9000, 5)
        self.clock.value = 106
        second = self.pool.acquire('tenant', 9001, 5)
        self.assertNotEqual(first.token, second.token)
        with self.assertRaises(StaleLease):
            self.pool.acquire('tenant', 9002, 5, token=first.token)

    def test_aligned_blocks_only_pair_even_odd_slots(self):
        # Slots 0 and 1 form a block; slots 1 and 2 do not.  A prefix whose
        # numeric base lands on an odd slot is rejected at validation.
        odd = '2001:db8:1::/47'
        with self.assertRaises(ValueError):
            self.pool.schedule_windows([
                window_request('w', 110, 120,
                               [('wa', 9000), ('wb', 9001)], prefix=odd)])

    def test_activated_window_leases_are_invisible_to_ordinary_renewal(self):
        self.pool.schedule_windows([
            window_request('w', 110, 120, [('wa', 9000), ('wb', 9001)])])
        self.clock.value = 112
        leases = self.pool.activate_window('w')
        # A fabricated ordinary token never matches a window lease token.
        with self.assertRaises(StaleLease):
            self.pool.acquire('wa', 9002, 5, token=leases[0].token + 9999)
        # The real window token is a WindowConflict, never a renewal.
        with self.assertRaises(WindowConflict):
            self.pool.acquire('wa', 9002, 5, token=leases[0].token)

    def test_window_quota_counts_activated_windows(self):
        for i in range(6):
            self.pool.schedule_windows([
                window_request(f'm{i}', 110 + i, 112 + i,
                               [(f'm{i}a', 9000 + 2 * i), (f'm{i}b', 9001 + 2 * i)])])
        self.clock.value = 111
        self.pool.activate_window('m0')   # activated but still open
        with self.assertRaises(WindowConflict):
            self.pool.schedule_windows([
                window_request('m6', 113, 114, [('m6a', 9500), ('m6b', 9501)])])

    def test_stale_lease_path_for_expired_window_tenant(self):
        self.pool.schedule_windows([
            window_request('w', 110, 120, [('wa', 9000), ('wb', 9001)])])
        self.clock.value = 112
        leases = self.pool.activate_window('w')
        old_token = leases[0].token
        self.clock.value = 125
        # Window and its leases have been cleaned up; the token is stale.
        with self.assertRaises(StaleLease):
            self.pool.acquire('wa', 9002, 5, token=old_token)
        # And the tenant name is reusable for an ordinary lease now.  Token
        # sequences of the two lease tables are independent; the guarantee is
        # that the old window token can never renew this new lease (asserted
        # above as StaleLease), not that numeric values never coincide.
        self.pool.acquire('wa', 9003, 5)

    def test_non_canonical_or_outside_pool_prefix_rejected(self):
        for bad in ('2001:db9::/47', '2001:db8::/46', 'not-a-cidr',
                    '2001:db8:8::/47'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.pool.schedule_windows([
                        window_request('w', 110, 120,
                                       [('wa', 9000), ('wb', 9001)], prefix=bad)])

    def test_started_unactivated_window_uses_remaining_interval(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'remain.db'
            clock = Clock(100)
            pool = Delegator(path, '2001:db8::/62', 64, clock)
            pool.schedule_windows([
                {'id': 'late', 'start': 105, 'end': 130, 'prefix': None,
                 'sites': [('la', 9000), ('lb', 9001)]}])
            # Pin block 1 for the interval the not-yet-active window will
            # still have left once time reaches 108.
            pool.schedule_windows([
                {'id': 'pin1', 'start': 108, 'end': 130,
                 'prefix': '2001:db8:0:2::/63',
                 'sites': [('p1a', 9002), ('p1b', 9003)]}])
            # A second movable window over the same remaining interval cannot
            # be promised: block 1 is pinned and block 0 is the late window's
            # only option.
            with self.assertRaises(WindowConflict):
                pool.schedule_windows([
                    {'id': 'rival', 'start': 108, 'end': 130, 'prefix': None,
                     'sites': [('ra', 9004), ('rb', 9005)]}])
            clock.value = 108
            leases = pool.activate_window('late')
            self.assertEqual(str(leases[0].prefix), '2001:db8::/64')
            # The activated block is now immutable: no overlapping fixed
            # window may claim it.
            with self.assertRaises(WindowConflict):
                pool.schedule_windows([
                    {'id': 'grab', 'start': 110, 'end': 120,
                     'prefix': '2001:db8::/63',
                     'sites': [('ga', 9006), ('gb', 9007)]}])

    def test_mixed_batch_of_movable_and_fixed_windows(self):
        # Up to 38 requests in one batch, mixed types, accepted in input order.
        requests = []
        for i in range(3):
            requests.append(window_request(f'mov{i}', 110, 120,
                                           [(f'ma{i}', 9000 + 2 * i),
                                            (f'mb{i}', 9001 + 2 * i)]))
        for i in range(3):
            requests.append(window_request(
                f'fix{i}', 130, 140,
                [(f'fa{i}', 9200 + 2 * i), (f'fb{i}', 9201 + 2 * i)],
                prefix=block_prefix(i)))
        ids = self.pool.schedule_windows(requests)
        self.assertEqual(ids, ('mov0', 'mov1', 'mov2', 'fix0', 'fix1', 'fix2'))

    def test_fixed_window_activation_respects_in_flight_send(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixed.db'
            clock = Clock(100)
            pool = Delegator(path, '2001:db8::/63', 64, clock)
            with receiver() as recv:
                pool.acquire('old', recv.getsockname()[1], 10)
                qualified = threading.Event()
                release = threading.Event()

                def hooked_send(sender, payload, endpoint):
                    qualified.set()
                    release.wait(5)
                    return sender.sendto(payload, endpoint)

                pool._sendto = hooked_send
                worker = threading.Thread(target=pool.forward,
                                          args=('2001:db8::1', b'x'))
                worker.start()
                qualified.wait(5)
                clock.value = 110
                pool.schedule_windows([
                    window_request('w', 111, 120,
                                   [('wa', 9000), ('wb', 9001)],
                                   prefix='2001:db8::/63')])
                clock.value = 111
                with self.assertRaises(RouteBusy):
                    pool.activate_window('w')
                release.set()
                worker.join(5)
                leases = pool.activate_window('w')
                self.assertEqual(len(leases), 2)


# ----------------------------------------------------------------------
# 4,096-slot scale scenario, run under a 192 MiB address-space cap
# ----------------------------------------------------------------------

SCALE_SCRIPT = r"""
import json, resource, sqlite3, time
from pathlib import Path
from delegation import Delegator

resource.setrlimit(resource.RLIMIT_AS, (192 * 1024 * 1024, 192 * 1024 * 1024))
spec = json.loads(__import__('sys').argv[1])
path = Path(spec['path'])
clock = [0]
pool = Delegator(path, '2001:db8::/36', 48, lambda: clock[0])
clock[0] = 100

# Legacy-style database: one ordinary lease on the even slot of every
# paired slot from slot 12 onward (slots 12, 14, 16, ...), each ending at
# 120.  Built directly so the pool also proves old-DB tolerance.
raw = sqlite3.connect(path)
for slot in range(12, 4096, 2):
    raw.execute('INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                (f'leg{slot}', slot, 9000 + (slot % 1000), 120))
raw.commit()
raw.close()

def req(wid, start, end, prefix=None, index=None):
    base = index if index is not None else 0
    return {'id': wid, 'start': start, 'end': end, 'prefix': prefix,
            'sites': [(f'{wid}a', 8000 + (2 * base) % 30000),
                      (f'{wid}b', 8001 + (2 * base) % 30000)]}

def block_cidr(index):
    import ipaddress
    return str(ipaddress.ip_network(f'2001:db8:{index * 2:x}::/47'))

started = time.perf_counter()

# Reject case: two movable [120,125), four movable [110,130) compressed by
# three fixed [110,115) windows until only three blocks remain for the four.
reject_batch = [req('rm0', 120, 125), req('rm1', 120, 125)]
reject_batch += [req(f'rm{2+i}', 110, 130) for i in range(4)]
for i, block in enumerate((0, 1, 2)):
    reject_batch.append(req(f'fx{i}', 110, 115, prefix=block_cidr(block)))
try:
    pool.schedule_windows(reject_batch)
    raise SystemExit('reject batch was unexpectedly accepted')
except Exception as exc:
    if type(exc).__name__ != 'WindowConflict':
        raise SystemExit(f'wrong reject exception: {type(exc).__name__}')
assert sqlite3.connect(path).execute(
    'SELECT COUNT(*) FROM windows').fetchone()[0] == 0

# Accept case: six movable [110,130) windows, plus 32 fixed windows later in
# time.  The fixed windows pin high-numbered blocks (the blocks carrying the
# legacy leases are free again at 140), leaving blocks 0..5 for the movable
# horizon and preserving exactly the spec's smallest-slot arithmetic.
accept_batch = [req(f'mv{i}', 110, 130, index=i) for i in range(6)]
for i in range(32):
    accept_batch.append(req(f'fi{i}', 140, 150,
                            prefix=block_cidr(6 + i), index=100 + i))
ids = pool.schedule_windows(accept_batch)
assert len(ids) == 38

# Slots 0..11 are physically free, but a long lease crossing the movable
# window horizon on any of them would steal one of the six blocks those
# windows need.  Slot 12 already holds a legacy lease; slot 13 is the first
# slot whose block is only constrained by a lease ending exactly at 120,
# before the window horizon can need it after 120.
long_lease = pool.acquire('long', 7990, 200)
# Slot 13 inside a /36 pool carries network address 13 * 2^80,
# i.e. 2001:db8:004d::/48.
assert str(long_lease.prefix) == '2001:db8:4d::/48', long_lease.prefix

# A short lease expiring exactly at 110 still gets slot 0.
short = pool.acquire('shorty', 9998, 10)
assert str(short.prefix) == '2001:db8::/48', short.prefix

clock[0] = 110
activated_slots = []
for i in range(6):
    leases = pool.activate_window(f'mv{i}')
    activated_slots.extend(lease.prefix for lease in leases)
assert len(set(activated_slots)) == 12, activated_slots
elapsed = time.perf_counter() - started
print(json.dumps({'elapsed': elapsed, 'routes': len(activated_slots)}))
"""


class ScaleTests(unittest.TestCase):
    def test_4096_slot_pool_under_memory_and_time_budgets(self):
        with TemporaryDirectory() as tmp:
            spec = json.dumps({'path': str(Path(tmp) / 'scale.db')})
            start = time.perf_counter()
            result = subprocess.run(
                [sys.executable, '-c', SCALE_SCRIPT, spec],
                cwd=Path(__file__).parent, capture_output=True, text=True, timeout=60)
            wall = time.perf_counter() - start
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout.strip().splitlines()[-1])
            self.assertLess(payload['elapsed'], 8.0, payload)
            self.assertLess(wall, 60)
            self.assertEqual(payload['routes'], 12)


if __name__ == '__main__':
    unittest.main()
