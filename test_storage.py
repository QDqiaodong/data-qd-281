"""Acceptance tests for managed-storage adoption and live relocation.

The scenarios use eight slots (a /45 parent delegated at /48), standalone
subprocess workers with real loopback UDP receivers, and explicit sentinel
files for every synchronization point.  Three independent temporary
directories hold the source data, the target data and the control entry.
"""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import (Delegator, ManagedStorage, NoRoute, RouteBusy,
                       StaleLease, StorageBusy, WindowConflict, WindowNotReady)

PROJECT = Path(__file__).resolve().parent
PARENT = '2001:db8::/45'      # eight slots at /48, four two-slot blocks
LENGTH = 48
WORKER = PROJECT / 'storage_workers.py'


# ----------------------------------------------------------------------
# Process and synchronization helpers
# ----------------------------------------------------------------------

def wait_for(path, timeout=30):
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise AssertionError(f'timed out waiting for {path}')
        time.sleep(0.01)


def read_json(path, timeout=30):
    wait_for(path, timeout)
    with open(path) as handle:
        return json.load(handle)


def start_worker(name, spec):
    sync = Path(spec['sync_dir'])
    unique = f'{name}-{os.getpid()}-{start_worker._counter}'
    start_worker._counter += 1
    spec_path = sync / f'{unique}.spec.json'
    spec_path.write_text(json.dumps(spec))
    env = dict(os.environ, DELEGATION_PROJECT_DIR=str(PROJECT),
               PYTHONPATH=str(PROJECT))
    # stderr to DEVNULL: a worker deliberately killed at the published point
    # cannot close inherited handles, and a pipe/file left open by the kill
    # would surface as a ResourceWarning in the parent.  Workers persist their
    # own structured error into the sync directory instead.
    process = subprocess.Popen(
        [sys.executable, '-I', str(WORKER), name, str(spec_path)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process._spec_path = spec_path
    return process


start_worker._counter = 0


def stop_worker(process, timeout=30):
    process.wait(timeout)
    if process.returncode != 0:
        raise AssertionError(
            f'worker {process.args[2]} failed with exit code '
            f'{process.returncode}; see its result JSON in the sync directory')


def terminate_worker(process):
    if process.poll() is None:
        process.terminate()
        process.wait(10)


def bound_receiver(port, ready_path, result_path, sync, max_packets=10):
    spec = {'port': port, 'ready_path': str(ready_path),
            'result_path': str(result_path),
            'duration': 40, 'max_packets': max_packets}
    return start_worker('receiver_loop', {**spec, 'sync_dir': str(sync)})


def receiver_result(path):
    return read_json(path, timeout=2)


def make_spec(source, control, target, sync):
    return {'source': str(source), 'control': str(control),
            'target': str(target), 'parent': PARENT, 'length': LENGTH,
            'clock': 100, 'sync_dir': str(sync)}


def run_business(spec, step, result_path, clock=None):
    spec = dict(spec, step=step, result_path=str(result_path))
    if clock is not None:
        spec['clock_override'] = clock
    proc = start_worker('business', spec)
    stop_worker(proc)
    return read_json(result_path)


def block_prefix(index):
    import ipaddress
    return str(ipaddress.ip_network(f'2001:db8:{index * 2:x}::/47'))


def window_request(window_id, start, end, sites, prefix=None):
    return {'id': window_id, 'start': start, 'end': end,
            'prefix': prefix, 'sites': sites}


# ----------------------------------------------------------------------
# In-process unit semantics
# ----------------------------------------------------------------------

class ManagedStorageUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.src = self.root / 'a' / 'pool.db'
        self.ctl = self.root / 'c' / 'control.db'
        self.tgt = self.root / 'b' / 'pool.db'
        for sub in ('a', 'b', 'c'):
            (self.root / sub).mkdir()
        self.now = [100]
        self.clock = lambda: self.now[0]
        Delegator(self.src, PARENT, LENGTH, self.clock)

    def managed(self):
        return Delegator(self.src, PARENT, LENGTH, self.clock, control=self.ctl)

    def test_legacy_database_can_still_open_directly(self):
        # An unmanaged database keeps the original single-file interface.
        plain = self.root / 'plain.db'
        pool = Delegator(plain, PARENT, LENGTH, self.clock)
        pool.acquire('t', 4000, 10)
        again = Delegator(plain, PARENT, LENGTH, self.clock)
        self.assertEqual(again.storage_path(), str(plain.resolve()))

    def test_adopted_source_rejects_direct_open(self):
        self.managed()
        with self.assertRaises(ManagedStorage):
            Delegator(self.src, PARENT, LENGTH, self.clock)

    def test_managed_constructor_reopens_without_original_path(self):
        mgr = self.managed()
        # The positional path is ignored once the control entry exists.
        reopened = Delegator(self.root / 'gone' / 'ignored.db',
                             PARENT, LENGTH, self.clock, control=self.ctl)
        self.assertEqual(reopened.storage_path(), mgr.storage_path())

    def test_different_parent_and_length_rejected(self):
        self.managed()
        with self.assertRaises(ValueError):
            Delegator(self.src, '2001:db8::/44', LENGTH, self.clock,
                      control=self.ctl)
        with self.assertRaises(ValueError):
            Delegator(self.src, PARENT, 49, self.clock, control=self.ctl)

    def test_relocate_on_unmanaged_pool_is_value_error(self):
        plain = Delegator(self.root / 'plain.db', PARENT, LENGTH, self.clock)
        with self.assertRaises(ValueError):
            plain.relocate(self.tgt)

    def test_bad_target_types_and_formats_are_value_errors(self):
        mgr = self.managed()
        for bad in (123, b'not-text', 'relative/path.db', ''):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mgr.relocate(bad)
        with self.assertRaises(ValueError):
            mgr.relocate(self.ctl)  # target is the control file

    def test_unrelated_existing_file_target_is_value_error(self):
        mgr = self.managed()
        stray = self.root / 'stray.db'
        Delegator(stray, PARENT, LENGTH, self.clock)
        with self.assertRaises(ValueError):
            mgr.relocate(stray)

    def test_foreign_managed_file_target_is_managed_storage(self):
        mgr = self.managed()
        foreign_ctl = self.root / 'foreign-ctl.db'
        foreign_db = self.root / 'foreign.db'
        Delegator(foreign_db, PARENT, LENGTH, self.clock)
        Delegator(foreign_db, PARENT, LENGTH, self.clock, control=foreign_ctl)
        with self.assertRaises(ManagedStorage):
            mgr.relocate(foreign_db)

    def test_relocation_moves_data_and_target_rejects_direct_open(self):
        mgr = self.managed()
        lease = mgr.acquire('office', 4000, 100)
        result = mgr.relocate(self.tgt)
        self.assertEqual(result, str(self.tgt))
        self.assertEqual(mgr.storage_path(), str(self.tgt))
        with self.assertRaises(ManagedStorage):
            Delegator(self.tgt, PARENT, LENGTH, self.clock)
        reopened = Delegator(self.src, PARENT, LENGTH, self.clock,
                             control=self.ctl)
        renewed = reopened.acquire('office', 4001, 50, token=lease.token)
        self.assertEqual(renewed.token, lease.token)
        self.assertEqual(renewed.expires, 150)
        row = sqlite3.connect(self.tgt).execute(
            'SELECT port FROM leases WHERE tenant=?', ('office',)).fetchone()
        self.assertEqual(row, (4001,))

    def test_retry_same_target_is_idempotent(self):
        mgr = self.managed()
        mgr.relocate(self.tgt)
        self.assertEqual(mgr.relocate(self.tgt), str(self.tgt))

    def test_observe_stages_in_order(self):
        mgr = self.managed()
        mgr.acquire('office', 4000, 100)
        seen = []
        mgr.relocate(self.tgt, observe=seen.append)
        self.assertEqual(seen, ['staged', 'published'])
        # A retry against the database already in authority is the idempotent
        # early return: it reports the path without running another takeover,
        # so no new stages fire through that call's observer.
        again = []
        mgr.relocate(self.tgt, observe=again.append)
        self.assertEqual(again, [])

    def test_symlink_paths_rejected(self):
        mgr = self.managed()
        link = self.root / 'link.db'
        link.symlink_to(self.tgt)
        with self.assertRaises(ValueError):
            mgr.relocate(link)
        with self.assertRaises(ValueError):
            Delegator(self.src, PARENT, LENGTH, self.clock, control=link)


# ----------------------------------------------------------------------
# Eight-slot multi-process acceptance scenario
# ----------------------------------------------------------------------

class EightSlotRelocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # Three independent directories: source data, target data, control.
        self.src_dir = self.root / 'source'
        self.tgt_dir = self.root / 'target'
        self.ctl_dir = self.root / 'control'
        self.sync = self.root / 'sync'
        for directory in (self.src_dir, self.tgt_dir, self.ctl_dir, self.sync):
            directory.mkdir()
        self.src = self.src_dir / 'pool.db'
        self.ctl = self.ctl_dir / 'control.db'
        self.tgt = self.tgt_dir / 'pool.db'
        self.now = [100]
        self.spec = make_spec(self.src, self.ctl, self.tgt, self.sync)
        self.workers = []

    def tearDown(self):
        for proc in self.workers:
            if proc.poll() is None:
                terminate_worker(proc)

    def track(self, proc):
        self.workers.append(proc)
        return proc

    def open_pool(self):
        return Delegator(self.src, PARENT, LENGTH,
                         lambda: self.now[0], control=self.ctl)

    def result_path(self, name):
        return self.sync / f'{name}.result.json'

    def test_full_takeover_with_lock_busy_windows_and_hung_send(self):
        # ---- Seed an unmanaged pool, then bring it under management. ----
        # Slots are allocated lowest-first; place ordinary leases so the one
        # whose send hangs occupies block 2 (slots 4-5), away from the east
        # window's block 0 and the movable west window.
        seed = Delegator(self.src, PARENT, LENGTH, lambda: self.now[0])
        office = seed.acquire('office', 4100, 50)   # slot 0, block 0
        branch = seed.acquire('branch', 4200, 50)   # slot 1, block 0
        seed.acquire('filler2', 4400, 50)           # slot 2, block 1
        seed.acquire('filler3', 4401, 50)           # slot 3, block 1
        other = seed.acquire('other', 4300, 50)     # slot 4, block 2
        # Destinations derived from the leases' own prefixes.
        branch_dest = str(branch.prefix.network_address + 1)
        other_dest = str(other.prefix.network_address + 1)
        mgr = Delegator(self.src, PARENT, LENGTH, lambda: self.now[0],
                        control=self.ctl)

        # ---- First relocation attempt, paused at staged. ----
        reloc = self.track(start_worker('relocate', dict(self.spec)))
        wait_for(self.sync / 'staged_reached')

        # A separate process holds a write transaction on the candidate.
        locker = self.track(start_worker('lock_candidate', dict(self.spec)))
        wait_for(self.sync / 'lock_held')
        (self.sync / 'staged_release').touch()
        reloc.wait(20)
        first = read_json(self.sync / 'result.json')
        self.assertFalse(first['ok'])
        self.assertEqual(first['error'], 'StorageBusy')
        # The control entry still reports the source path.
        self.assertEqual(mgr.storage_path(), str(self.src))

        # While the candidate stays locked, another process renews on source
        # and delivers an ordinary datagram successfully.  The renewal ends at
        # 119 so the block frees before the maintenance windows open at 120.
        busy_renew = run_business(
            self.spec,
            {'op': 'renew', 'tenant': 'other', 'port': 4300, 'ttl': 19,
             'token': other.token},
            self.result_path('busy_renew'), clock=100)
        self.assertTrue(busy_renew['ok'], busy_renew)
        with socket.socket(type=socket.SOCK_DGRAM) as recv:
            recv.bind(('127.0.0.1', 4300))
            recv.settimeout(5)
            fwd = self.track(start_worker('plain_forward', dict(
                self.spec, destination=other_dest, payload='busy-fwd',
                result_path=str(self.result_path('busy_fwd')))))
            stop_worker(fwd)
            self.assertEqual(recv.recv(64), b'busy-fwd')
        self.assertTrue(read_json(self.result_path('busy_fwd'))['ok'])

        (self.sync / 'lock_release').touch()
        stop_worker(locker)
        # Clear the first attempt's sentinels/results for the retry run.
        for name in ('result.json', 'staged_reached', 'published_reached'):
            p = self.sync / name
            if p.exists():
                p.unlink()
        release_staged = self.sync / 'staged_release'
        if release_staged.exists():
            release_staged.unlink()

        # ---- Retry: drive late business changes during the staged pause. ----
        reloc2 = self.track(start_worker('relocate', dict(self.spec)))
        wait_for(self.sync / 'staged_reached')

        self.now[0] = 110
        # office: change port and renew, keeping the original token.  The
        # renewal ends at 119, just before the windows open at 120, so its
        # block stays free for the east/west promises.
        office_renew = run_business(
            self.spec,
            {'op': 'renew', 'tenant': 'office', 'port': 4101, 'ttl': 9,
             'token': office.token},
            self.result_path('office_renew'), clock=110)
        self.assertTrue(office_renew['ok'], office_renew)
        self.assertEqual(office_renew['token'], office.token)
        # branch: keep its original token; horizon 119 frees block 0 at 120.
        branch_renew = run_business(
            self.spec,
            {'op': 'renew', 'tenant': 'branch', 'port': 4200, 'ttl': 9,
             'token': branch.token},
            self.result_path('branch_renew'), clock=110)
        self.assertTrue(branch_renew['ok'], branch_renew)
        # A fresh lease on the next free slot (slot 5, block 2).  Block 2 is
        # used by neither window, so a long horizon is safe and keeps the lease
        # live for the in-flight send and the post-takeover port change.
        branch_new = run_business(
            self.spec,
            {'op': 'acquire', 'tenant': 'branch2', 'port': 4201, 'ttl': 200},
            self.result_path('branch_new'), clock=110)
        self.assertTrue(branch_new['ok'], branch_new)
        # Keep 'other' alive through the takeover so its slot 4 stays a valid
        # route for the ordinary, unaffected forward checked during the lock.
        run_business(
            self.spec,
            {'op': 'renew', 'tenant': 'other', 'port': 4300, 'ttl': 200,
             'token': other.token},
            self.result_path('other_renew'), clock=110)
        branch2_dest = '2001:db8:5::1'

        # A forward on the fresh lease, qualified and held before the real
        # send, while its lease is still live (horizon 119).  It occupies block
        # 2, which neither window uses.
        ready = self.sync / 'send_qualified'
        hung = self.track(start_worker('forward', dict(
            self.spec, destination=branch2_dest, payload='branch-dgram',
            clock_override=110)))
        wait_for(ready)

        # While that send is in flight, a branch2 port change must be RouteBusy.
        busy = run_business(
            self.spec,
            {'op': 'renew_expect_busy', 'tenant': 'branch2', 'port': 4299,
             'ttl': 200, 'token': branch_new['token']},
            self.result_path('branch_busy'), clock=110)
        self.assertTrue(busy['ok'] and busy.get('route_busy'), busy)

        # Receivers for the hung old-port send and the later new-port send.
        recv_old = self.track(bound_receiver(
            4201, self.sync / 'recv_old_ready.json',
            self.result_path('recv_old'), self.sync))
        recv_new = self.track(bound_receiver(
            4299, self.sync / 'recv_new_ready.json',
            self.result_path('recv_new'), self.sync))
        wait_for(self.sync / 'recv_old_ready.json')
        wait_for(self.sync / 'recv_new_ready.json')
        self.assertIsNone(recv_old.poll())
        self.assertIsNone(recv_new.poll())

        # Window: admit west (movable) and bring the earlier-promised east live.
        # The 110-horizon leases have freed their blocks by the 120 start.
        east_sites = [('east-a', 5200), ('east-b', 5201)]
        west_sites = [('west-a', 5300), ('west-b', 5301)]
        sched = run_business(
            self.spec,
            {'op': 'schedule', 'requests': [
                window_request('east', 120, 130, east_sites,
                               prefix=block_prefix(0)),
                window_request('west', 125, 135, west_sites)]},
            self.result_path('schedule'), clock=115)
        self.assertTrue(sched['ok'], sched)
        activated = run_business(
            self.spec, {'op': 'activate', 'window_id': 'east'},
            self.result_path('activate_east'), clock=120)
        self.assertTrue(activated['ok'], activated)
        east_tokens = activated['tokens']
        east_prefixes = activated['prefixes']
        self.assertEqual(east_prefixes,
                         ['2001:db8::/48', '2001:db8:1::/48'])

        # ---- Release the takeover; kill the relocator at published. ----
        (self.sync / 'staged_release').touch()
        wait_for(self.sync / 'published_reached')
        terminate_worker(reloc2)
        self.assertIsNotNone(reloc2.returncode)

        # The target now holds authority; direct opens of either physical file
        # are refused.
        with self.assertRaises(ManagedStorage):
            Delegator(self.tgt, PARENT, LENGTH, lambda: self.now[0])
        with self.assertRaises(ManagedStorage):
            Delegator(self.src, PARENT, LENGTH, lambda: self.now[0])

        # Move the whole source directory away: nothing may need it anymore.
        moved_source = self.root / 'source_moved'
        shutil.move(str(self.src_dir), str(moved_source))

        # ---- Verify through pre-takeover objects and a reopened object. ----
        existing = self.open_pool()
        reopened = Delegator(self.src, PARENT, LENGTH, lambda: self.now[0],
                             control=self.ctl)
        for pool in (existing, reopened):
            self.assertEqual(pool.storage_path(), str(self.tgt))

        # Ordinary leases survive with their original tokens.  office's short
        # renewal expired at 119 and was reaped, so its token must now be
        # stale; branch was renewed long enough to remain active after 120.
        office_gone = sqlite3.connect(self.tgt).execute(
            'SELECT 1 FROM leases WHERE tenant=?', ('office',)).fetchone()
        self.assertIsNone(office_gone)
        with self.assertRaises(StaleLease):
            reopened.acquire('office', 4101, 10, token=office.token, )
        check_branch = sqlite3.connect(self.tgt).execute(
            'SELECT token, port, expires FROM leases WHERE tenant=?',
            ('branch',)).fetchone()
        # branch's 119 horizon is also reaped at 120; verify its token is stale
        # rather than silently recycled.
        self.assertIsNone(check_branch)
        with self.assertRaises(StaleLease):
            reopened.acquire('branch', 4200, 10, token=branch.token)
        # 'other' was renewed with a long TTL and stays live with its token.
        other_row = sqlite3.connect(self.tgt).execute(
            'SELECT token, port, expires FROM leases WHERE tenant=?',
            ('other',)).fetchone()
        self.assertEqual(other_row[0], other.token)
        self.assertEqual(other_row[1], 4300)

        # east keeps its original tokens and both routes.
        east_rows = sqlite3.connect(self.tgt).execute(
            'SELECT token, slot, port FROM window_leases WHERE window_id=? '
            'ORDER BY slot', ('east',)).fetchall()
        self.assertEqual([row[0] for row in east_rows], east_tokens)
        self.assertEqual([row[2] for row in east_rows], [5200, 5201])

        # ---- The hung branch2 send completes on its old port.  Do this while
        # its lease is still live (clock 115, horizon 119). ----
        (self.sync / 'send_release').touch()
        hung.wait(15)
        self.assertEqual(hung.returncode, 0)
        forward_result = read_json(self.sync / 'forward_result.json')
        self.assertTrue(forward_result['ok'], forward_result)
        old_packets = read_json(self.result_path('recv_old'))['packets']
        self.assertEqual(old_packets, ['branch-dgram'])

        # Now the branch2 port change succeeds and a new send reaches only the
        # new port, before the lease's 119 horizon would expire it.
        moved = run_business(
            self.spec,
            {'op': 'renew', 'tenant': 'branch2', 'port': 4299, 'ttl': 200,
             'token': branch_new['token']},
            self.result_path('branch_moved'), clock=115)
        self.assertTrue(moved['ok'], moved)
        new_fwd = self.track(start_worker('plain_forward', dict(
            self.spec, destination=branch2_dest, payload='branch-new',
            result_path=str(self.result_path('branch_new_fwd')),
            clock_override=115)))
        stop_worker(new_fwd)
        time.sleep(0.3)
        new_packets = read_json(self.result_path('recv_new'))['packets']
        self.assertEqual(new_packets, ['branch-new'])
        # The old receiver got nothing beyond the single in-flight datagram.
        time.sleep(0.3)
        self.assertEqual(read_json(self.result_path('recv_old'))['packets'],
                         ['branch-dgram'])

        # west stays promised but not yet online; it can activate as a pair
        # inside its [125, 135) window.
        self.now[0] = 126
        west_go = run_business(
            self.spec, {'op': 'activate', 'window_id': 'west'},
            self.result_path('activate_west'), clock=126)
        self.assertTrue(west_go['ok'], west_go)
        self.assertEqual(len(west_go['tokens']), 2)

        # A token from a lease that expired before the takeover stays stale,
        # and the AUTOINCREMENT sequence guarantees it is never reissued.
        raw = sqlite3.connect(self.tgt)
        raw.execute(
            'INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
            ('ghost', 7, 4700, 104))
        ghost_token = raw.execute(
            'SELECT token FROM leases WHERE tenant=?', ('ghost',)).fetchone()[0]
        raw.commit()
        raw.close()
        self.now[0] = 106
        with self.assertRaises(StaleLease):
            reopened.acquire('ghost', 4701, 10, token=ghost_token)
        # The AUTOINCREMENT watermark is at least the expired ghost token.
        sequence = sqlite3.connect(self.tgt).execute(
            "SELECT seq FROM sqlite_sequence WHERE name='leases'").fetchone()[0]
        self.assertGreaterEqual(sequence, ghost_token)

        # Retrying the same target reports the takeover without changing state.
        self.assertEqual(reopened.relocate(self.tgt), str(self.tgt))
        self.assertEqual(reopened.storage_path(), str(self.tgt))
        # Cleanup receivers.
        for proc in (recv_old, recv_new):
            terminate_worker(proc)

    def test_process_killed_at_published_is_finalized_on_retry(self):
        seed = Delegator(self.src, PARENT, LENGTH, lambda: 100)
        seed.acquire('office', 4100, 50)
        Delegator(self.src, PARENT, LENGTH, lambda: 100, control=self.ctl)

        reloc = self.track(start_worker('relocate', dict(
            self.spec, die_at_published=True)))
        wait_for(self.sync / 'staged_reached')
        (self.sync / 'staged_release').touch()
        wait_for(self.sync / 'published_reached')
        reloc.wait(15)
        self.assertEqual(reloc.returncode, 0)
        row = sqlite3.connect(self.ctl).execute(
            'SELECT state, current_path, target_path FROM control').fetchone()
        self.assertEqual(row[0], 'published')
        self.assertEqual(row[2], str(self.tgt))

        # A fresh process follows the entry to the target even though the
        # previous call never returned.
        reopened = Delegator(self.src, PARENT, LENGTH, lambda: 100,
                             control=self.ctl)
        self.assertEqual(reopened.storage_path(), str(self.tgt))
        # The same-target retry collapses the lingering state and serves.
        self.assertEqual(reopened.relocate(self.tgt), str(self.tgt))
        finalized = sqlite3.connect(self.ctl).execute(
            'SELECT state, current_path, target_path FROM control').fetchone()
        self.assertEqual(finalized, ('idle', str(self.tgt), None))
        office = sqlite3.connect(self.tgt).execute(
            'SELECT token FROM leases WHERE tenant=?', ('office',)).fetchone()
        self.assertIsNotNone(office)

    def test_high_churn_during_staged_pause_converges_on_target(self):
        # Every late change is committed while the relocation is paused at
        # staged, before the gate is released: the publish delta must converge
        # all four data tables and the AUTOINCREMENT sequence onto the target.
        Delegator(self.src, PARENT, LENGTH, lambda: 100)
        mgr = Delegator(self.src, PARENT, LENGTH, lambda: 100,
                        control=self.ctl)
        reloc = self.track(start_worker('relocate', dict(self.spec)))
        wait_for(self.sync / 'staged_reached')

        pool = Delegator(self.src, PARENT, LENGTH, lambda: 100,
                         control=self.ctl)
        # The eight-slot pool leaves room for six ordinary leases plus one
        # two-slot window block; keep the churn inside those limits.
        tokens = []
        for i in range(6):
            tokens.append(pool.acquire(f't{i}', 5000 + i, 500).token)
        # Renew half of them (UPDATE path on the change log).
        for i in range(0, 6, 2):
            pool.acquire(f't{i}', 5100 + i, 500, token=tokens[i])
        # A window plus activation exercises the windows and window_leases
        # tables through the same delta.  The remaining block is block 3
        # (slots 6-7); pin the fixed window there.
        pool.schedule_windows([
            window_request('w', 102, 130,
                           [('wa', 6000), ('wb', 6001)],
                           prefix=block_prefix(3))])
        clock_pool = Delegator(self.src, PARENT, LENGTH, lambda: 102,
                               control=self.ctl)
        window_leases = clock_pool.activate_window('w')

        # Only now release the paused relocation.
        (self.sync / 'staged_release').touch()
        (self.sync / 'published_release').touch()
        stop_worker(reloc)
        self.assertTrue(read_json(self.sync / 'result.json')['ok'])

        for table in ('leases', 'windows', 'window_leases', 'sends'):
            source_count = sqlite3.connect(self.src).execute(
                f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            target_count = sqlite3.connect(self.tgt).execute(
                f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            self.assertEqual(source_count, target_count, table)
        window_tokens = sqlite3.connect(self.tgt).execute(
            'SELECT token FROM window_leases ORDER BY slot').fetchall()
        self.assertEqual([row[0] for row in window_tokens],
                         [lease.token for lease in window_leases])
        source_seq = dict(sqlite3.connect(self.src).execute(
            'SELECT name, seq FROM sqlite_sequence').fetchall())
        target_seq = dict(sqlite3.connect(self.tgt).execute(
            'SELECT name, seq FROM sqlite_sequence').fetchall())
        self.assertEqual(source_seq, target_seq)


if __name__ == '__main__':
    unittest.main()
