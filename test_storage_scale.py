"""Scale acceptance: 4,096-slot pool relocation across two file systems.

The source and target data directories live on file systems with different
``st_dev`` values.  The pool is pre-seeded with at least 3,800 active ordinary
leases whose 512-character synthetic tenant names alone exceed 768 KiB, so the
SQLite main file is genuinely multi-mebibyte rather than page-padded.

After ``staged`` only two small changes are made by separate business callers
(a short new lease and a renewal).  The cumulative rchar+wchar charged to the
relocation process from the moment the staged pause is released until the call
returns must stay under 768 KiB, because the final catch-up only reads the
change-log delta instead of recopying the database.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from delegation import Delegator

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'storage_workers.py'
PARENT = '2001:db8::/36'
LENGTH = 48
IO_BUDGET = 768 * 1024
MIN_LEASES = 3800
NAME_LEN = 512


def wait_for(path, timeout=60):
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise AssertionError(f'timed out waiting for {path}')
        time.sleep(0.02)


def read_json(path):
    wait_for(path)
    with open(path) as handle:
        return json.load(handle)


def distinct_filesystem_dirs():
    """Return three distinct-st_dev writable backing parent directories.

    Probe directories are created and removed again; only the parent paths are
    returned, so the test never leaves scratch directories behind.
    """
    by_dev = {}
    for base in ('/dev/shm', '/tmp', str(Path(tempfile.gettempdir())),
                 str(Path.cwd())):
        if not os.path.isdir(base) or not os.access(base, os.W_OK):
            continue
        try:
            probe = tempfile.mkdtemp(dir=base)
        except OSError:
            continue
        try:
            by_dev.setdefault(os.stat(probe).st_dev, base)
        finally:
            shutil.rmtree(probe, ignore_errors=True)
        if len(by_dev) >= 3:
            break
    if len(by_dev) < 3:
        return None
    return [(dev, base) for dev, base in list(by_dev.items())[:3]]


class LargePoolRelocationTests(unittest.TestCase):
    def setUp(self):
        self.fs = distinct_filesystem_dirs()
        if self.fs is None:
            self.skipTest('need three writable file systems with distinct st_dev')
        self.root = tempfile.mkdtemp()
        self.control_dir = Path(self.root) / 'control'
        self.sync = Path(self.root) / 'sync'
        for d in (self.control_dir, self.sync):
            d.mkdir()
        # Source and target backing directories are created directly on the two
        # genuinely different file systems, so their st_dev differs.
        self.source_dir = Path(tempfile.mkdtemp(
            prefix='reloc-src-', dir=self.fs[0][1]))
        self.target_dir = Path(tempfile.mkdtemp(
            prefix='reloc-tgt-', dir=self.fs[1][1]))
        self.src = self.source_dir / 'pool.db'
        self.tgt = self.target_dir / 'pool.db'
        self.ctl = self.control_dir / 'control.db'
        self.addCleanup(self._cleanup_dirs)

    def _cleanup_dirs(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.source_dir, ignore_errors=True)
        shutil.rmtree(self.target_dir, ignore_errors=True)

    def start_worker(self, name, spec):
        spec_path = self.sync / f'{name}-{os.getpid()}-{next(self._n)}.json'
        spec_path.write_text(json.dumps(spec))
        env = dict(os.environ, DELEGATION_PROJECT_DIR=str(PROJECT),
                   PYTHONPATH=str(PROJECT))
        proc = subprocess.Popen(
            [sys.executable, '-I', str(WORKER), name, str(spec_path)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return proc, spec_path

    def wait_ok(self, proc, timeout=30):
        proc.wait(timeout)
        if proc.returncode != 0:
            raise AssertionError(
                f'worker failed with exit code {proc.returncode}')

    _n = iter(range(100000))

    def test_large_pool_relocation_io_budget_and_cross_filesystem(self):
        # The source/target st_dev must actually differ.
        self.assertNotEqual(os.stat(self.source_dir).st_dev,
                            os.stat(self.target_dir).st_dev)

        clock = [1000]
        pool = Delegator(self.src, PARENT, LENGTH, lambda: clock[0])
        # Pre-seed MIN_LEASES active leases with long, 512-char tenant names.
        # Direct inserts keep setup fast while still exercising real schema.
        raw = sqlite3.connect(self.src)
        raw.execute('PRAGMA journal_mode=WAL')
        names_bytes = 0
        for slot in range(MIN_LEASES):
            name = (f'tenant-{slot:05d}-' + ('x' * NAME_LEN))[:NAME_LEN]
            names_bytes += len(name.encode())
            raw.execute(
                'INSERT INTO leases(tenant,slot,port,expires) VALUES (?,?,?,?)',
                (name, slot, 30000 + (slot % 20000), 100000))
        raw.commit()
        raw.close()
        self.assertGreater(names_bytes, 768 * 1024)

        # Adopt the populated database under management.
        mgr = Delegator(self.src, PARENT, LENGTH, lambda: clock[0],
                        control=self.ctl)
        # Close old connections and force a checkpoint so the main file holds
        # the full pool and exceeds 3 MiB on its own.
        checkpoint = sqlite3.connect(self.src)
        checkpoint.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        checkpoint.close()
        main_size = os.path.getsize(self.src)
        self.assertGreater(main_size, 3 * 1024 * 1024)

        spec = {'source': str(self.src), 'control': str(self.ctl),
                'target': str(self.tgt), 'parent': PARENT, 'length': LENGTH,
                'clock': clock[0], 'sync_dir': str(self.sync),
                'measure_io': True, 'wait_for_releases': False}
        reloc, spec_path = self.start_worker('relocate', spec)
        wait_for(self.sync / 'staged_reached')

        # Two small late changes from separate business callers, as required.
        short_spec = dict(spec, clock_override=2000)
        short_proc, short_path = self.start_worker('business', dict(
            short_spec,
            step={'op': 'acquire', 'tenant': 'late-short', 'port': 33333,
                  'ttl': 10},
            result_path=str(self.sync / 'late_short.json')))
        self.wait_ok(short_proc)
        short_result = read_json(self.sync / 'late_short.json')
        self.assertTrue(short_result['ok'], short_result)

        # A renewal of one existing seeded lease.  Reuse slot 0's tenant name.
        first_name = (f'tenant-00000-' + ('x' * NAME_LEN))[:NAME_LEN]
        first_token = sqlite3.connect(self.src).execute(
            'SELECT token FROM leases WHERE tenant=?', (first_name,)).fetchone()[0]
        renew_proc, _ = self.start_worker('business', dict(
            spec, clock_override=2000,
            step={'op': 'renew', 'tenant': first_name, 'port': 30000,
                  'ttl': 50000, 'token': first_token},
            result_path=str(self.sync / 'late_renew.json')))
        self.wait_ok(renew_proc)
        renew_result = read_json(self.sync / 'late_renew.json')
        self.assertTrue(renew_result['ok'], renew_result)

        # Release the staged pause; the measured segment runs to completion.
        (self.sync / 'staged_release').touch()
        reloc.wait(120)
        self.wait_ok(reloc)
        result = read_json(self.sync / 'result.json')
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['path'], str(self.tgt))
        io = result['io']
        total = io['total']
        self.assertLess(total, IO_BUDGET,
                        f'relocation I/O {total} bytes exceeds 768 KiB budget '
                        f'(rchar={io["rchar_delta"]}, wchar={io["wchar_delta"]})')

        # Move the source directory away; the target must serve both changes.
        shutil.move(str(self.source_dir),
                    str(Path(self.root) / 'source_gone'))
        reopened = Delegator(self.src, PARENT, LENGTH, lambda: 2000,
                             control=self.ctl)
        self.assertEqual(reopened.storage_path(), str(self.tgt))
        # The short lease's token is renewable on the target.
        again = reopened.acquire('late-short', 33333, 10,
                                 token=short_result['token'])
        self.assertEqual(again.token, short_result['token'])
        # The renewed seeded lease is present with the extended horizon.
        renewed_row = sqlite3.connect(self.tgt).execute(
            'SELECT token, expires FROM leases WHERE tenant=?',
            (first_name,)).fetchone()
        self.assertEqual(renewed_row[0], first_token)
        self.assertEqual(renewed_row[1], 2000 + 50000)
        # An untouched lease survived with identical data.
        untouched_name = (f'tenant-03799-' + ('x' * NAME_LEN))[:NAME_LEN]
        untouched = sqlite3.connect(self.tgt).execute(
            'SELECT slot, port, expires FROM leases WHERE tenant=?',
            (untouched_name,)).fetchone()
        self.assertEqual(untouched, (3799, 30000 + (3799 % 20000), 100000))
        # All seeded leases plus the late one are present.
        count = sqlite3.connect(self.tgt).execute(
            'SELECT COUNT(*) FROM leases').fetchone()[0]
        self.assertEqual(count, MIN_LEASES + 1)


if __name__ == '__main__':
    unittest.main()
