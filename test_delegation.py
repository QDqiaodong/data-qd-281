import multiprocessing as mp
import os
import socket
import sqlite3
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator, NoPrefix, NoRoute, RouteBusy, StaleLease
from demo import exercise

PARENT = '2001:db8::/46'
LENGTH = 48
DEST0 = '2001:db8::1'
DEST1 = '2001:db8:1::1'


def receiver():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(2)
    return sock


def wait(event, seconds=15):
    if not event.wait(seconds):
        raise AssertionError('synchronization point was not reached')


def forward_worker(arguments):
    """Run one forward in a separate process, stopping at explicit points.

    mode 'pre':   stop after qualification, before the real UDP send.
    mode 'post':  let the kernel accept the datagram, then stop before the
                  socket result is handed back to Delegator.forward.
    """
    (path, clock_value, destination, payload, mode,
     ready, accepted, release, finish, errors) = arguments
    try:
        pool = Delegator(path, PARENT, LENGTH, lambda: int(clock_value.value))

        def hook(sender, data, endpoint):
            ready.set()
            wait(release)
            if mode == 'pre':
                return sender.sendto(data, endpoint)
            count = sender.sendto(data, endpoint)
            accepted.set()
            wait(finish)
            return count

        pool._sendto = hook
        pool.forward(destination, payload)
    except BaseException as exc:  # surfaced to the parent through the queue
        errors.put(f'{type(exc).__name__}: {exc}')


class DelegationTests(unittest.TestCase):
    def test_reassignment_controls_real_delivery(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp) / 'pool.db'), (b'old-site', True, True, True, b'new-site'))

    def test_renewal_and_config_persistence(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            now = [10]
            pool = Delegator(path, '2001:db8::/63', 64, lambda: now[0])
            lease = pool.acquire('first', 5000, 10)
            now[0] = 15
            renewed = pool.acquire('first', 5001, 10, token=lease.token)
            self.assertEqual((renewed.token, renewed.prefix, renewed.expires), (lease.token, lease.prefix, 25))
            self.assertNotEqual(pool.acquire('other', 5002, 10).prefix, lease.prefix)
            with self.assertRaises(ValueError):
                Delegator(path, '2001:db8::/64', 64, lambda: now[0])

    def test_old_database_opens_with_leases_and_identity_intact(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'legacy.db'
            with receiver() as old_recv:
                port = old_recv.getsockname()[1]
                # Hand-build a database in the pre-upgrade schema.
                raw = sqlite3.connect(path)
                try:
                    raw.execute('CREATE TABLE pool (singleton INTEGER PRIMARY KEY, config TEXT)')
                    raw.execute('INSERT INTO pool VALUES (1, ?)', (f'{PARENT}:{LENGTH}',))
                    raw.execute('CREATE TABLE leases (token INTEGER PRIMARY KEY AUTOINCREMENT, '
                                'tenant TEXT UNIQUE NOT NULL, slot INTEGER UNIQUE NOT NULL, '
                                'port INTEGER NOT NULL, expires INTEGER NOT NULL)')
                    raw.execute('INSERT INTO leases(token,tenant,slot,port,expires) '
                                'VALUES (1,?,0,?,2000)', ('legacy', port))
                    raw.commit()
                finally:
                    raw.close()

                now = [1000]
                pool = Delegator(path, PARENT, LENGTH, lambda: now[0])
                renewed = pool.acquire('legacy', port, 10, token=1)
                self.assertEqual((renewed.token, str(renewed.prefix)), (1, '2001:db8::/48'))
                pool.forward(DEST0, b'legacy-payload')
                self.assertEqual(old_recv.recv(64), b'legacy-payload')
                with self.assertRaises(StaleLease):
                    pool.acquire('legacy', port, 10, token=2)


class HungSendTests(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context('fork')
        self.errors = self.ctx.Queue()

    def start_forward(self, path, clock, destination, payload, mode,
                      ready, accepted, release, finish):
        process = self.ctx.Process(
            target=forward_worker,
            args=((path, clock, destination, payload, mode,
                   ready, accepted, release, finish, self.errors),))
        process.start()
        return process

    def assert_no_worker_errors(self):
        failures = []
        while not self.errors.empty():
            failures.append(self.errors.get())
        self.assertEqual(failures, [])

    @staticmethod
    def _lease_token(path, tenant):
        return sqlite3.connect(path).execute(
            'SELECT token FROM leases WHERE tenant=?', (tenant,)).fetchone()[0]

    def test_two_hung_sends_isolate_their_prefix(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            clock = self.ctx.Value('q', 1000)
            with receiver() as old_recv, receiver() as b_recv, receiver() as b2_recv, \
                    receiver() as e_recv:
                a_port = old_recv.getsockname()[1]
                b_port, b2_port = b_recv.getsockname()[1], b2_recv.getsockname()[1]
                e_port = e_recv.getsockname()[1]

                pool = Delegator(path, PARENT, LENGTH, lambda: int(clock.value))
                lease_a = pool.acquire('A', a_port, 100)
                pool.acquire('B', b_port, 100)

                ready1, ready2 = self.ctx.Event(), self.ctx.Event()
                release1, release2 = self.ctx.Event(), self.ctx.Event()
                finish = self.ctx.Event()
                unused = self.ctx.Event()
                worker1 = self.start_forward(path, clock, DEST0, b'one', 'pre',
                                             ready1, unused, release1, finish)
                worker2 = self.start_forward(path, clock, DEST0, b'two', 'pre',
                                             ready2, unused, release2, finish)
                wait(ready1)
                wait(ready2)

                # Same-port renewal completes while both sends are suspended.
                renewed = pool.acquire('A', a_port, 200, token=lease_a.token)
                self.assertEqual(renewed.expires, 1200)

                # A port change is refused and leaves the old route untouched.
                with self.assertRaises(RouteBusy):
                    pool.acquire('A', e_port, 200, token=lease_a.token)
                row = sqlite3.connect(path).execute(
                    'SELECT port,expires FROM leases WHERE tenant=?', ('A',)).fetchone()
                self.assertEqual(row, (a_port, 1200))

                # Another prefix keeps full service, including a port change.
                # Renew far enough that B stays active after the clock jump.
                pool.acquire('B', b2_port, 300, token=self._lease_token(path, 'B'))
                pool.forward(DEST1, b'for-b2')
                self.assertEqual(b2_recv.recv(64), b'for-b2')
                with self.assertRaises(socket.timeout):
                    b_recv.recv(64)

                # Expiry withdraws the route but cannot remove the occupancy.
                clock.value = 1250
                with self.assertRaises(NoRoute):
                    pool.forward(DEST0, b'refused')
                lease_c = pool.acquire('C', b_port, 100)
                self.assertEqual(str(lease_c.prefix), '2001:db8:2::/48')
                pool.acquire('D', b_port, 100)
                with self.assertRaises(NoPrefix):
                    pool.acquire('E', e_port, 100)

                # Releasing only the first send still leaves slot 0 occupied.
                release1.set()
                worker1.join(15)
                self.assertFalse(worker1.is_alive())
                self.assertEqual(old_recv.recv(64), b'one')
                with self.assertRaises(NoPrefix):
                    pool.acquire('E', e_port, 100)

                release2.set()
                worker2.join(15)
                self.assertFalse(worker2.is_alive())
                self.assertEqual(old_recv.recv(64), b'two')

                # Slot 0 is reusable only after every send has returned.
                lease_e = pool.acquire('E', e_port, 100)
                self.assertEqual(str(lease_e.prefix), '2001:db8::/48')
                self.assertNotEqual(lease_e.token, lease_a.token)
                with self.assertRaises(StaleLease):
                    pool.acquire('A', a_port, 100, token=lease_a.token)

                pool.forward(DEST0, b'new')
                self.assertEqual(e_recv.recv(64), b'new')
                with self.assertRaises(socket.timeout):
                    old_recv.recv(64)
                self.assert_no_worker_errors()
                stored_port = sqlite3.connect(path).execute(
                    'SELECT port FROM leases WHERE tenant=?', ('B',)).fetchone()[0]
                self.assertEqual(stored_port, b2_port)

    def test_accepted_datagram_holds_prefix_until_process_death(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            clock = self.ctx.Value('q', 1000)
            with receiver() as old_recv, receiver() as new_recv, receiver() as spare:
                old_port = old_recv.getsockname()[1]
                new_port, spare_port = new_recv.getsockname()[1], spare.getsockname()[1]

                pool = Delegator(path, PARENT, LENGTH, lambda: int(clock.value))
                lease = pool.acquire('A', old_port, 100)

                ready, accepted, release, finish = (self.ctx.Event() for _ in range(4))
                worker = self.start_forward(path, clock, DEST0, b'landed', 'post',
                                            ready, accepted, release, finish)
                wait(ready)
                release.set()
                wait(accepted)
                # The kernel has already queued this datagram on the receiver.
                self.assertEqual(old_recv.recv(64), b'landed')

                # Expiry and reopen while the sender process is still alive:
                # the occupied prefix must not be reassigned.
                clock.value = 1300
                reopened = Delegator(path, PARENT, LENGTH, lambda: int(clock.value))
                other = reopened.acquire('B', spare_port, 100)
                self.assertEqual(str(other.prefix), '2001:db8:1::/48')
                reopened.acquire('C', spare_port, 100)
                reopened.acquire('D', spare_port, 100)
                with self.assertRaises(NoPrefix):
                    reopened.acquire('E', new_port, 100)

                worker.terminate()
                worker.join(15)
                self.assertIsNotNone(worker.exitcode)
                with self.assertRaises(ProcessLookupError):
                    os.kill(worker.pid, 0)

                # A fresh process reopens the database, reaps the dead sender
                # and may now take the prefix.
                recovery = Delegator(path, PARENT, LENGTH, lambda: int(clock.value))
                reborn = recovery.acquire('E', new_port, 100)
                self.assertEqual(str(reborn.prefix), '2001:db8::/48')
                with self.assertRaises(StaleLease):
                    recovery.acquire('A', old_port, 100, token=lease.token)

                recovery.forward(DEST0, b'fresh')
                self.assertEqual(new_recv.recv(64), b'fresh')
                # Nothing is resent and the old receiver gets no second packet.
                with self.assertRaises(socket.timeout):
                    old_recv.recv(64)
                self.assert_no_worker_errors()
                # finish gate was never set: termination, not release, ended it.
                self.assertFalse(finish.is_set())

    def test_send_error_releases_occupancy_and_allows_port_change(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            pool = Delegator(path, PARENT, LENGTH, lambda: 1000)
            with receiver() as new_recv:
                lease = pool.acquire('A', 4000, 100)

                def broken_send(sender, payload, endpoint):
                    raise OSError('controlled send failure')

                pool._sendto = broken_send
                with self.assertRaises(OSError):
                    pool.forward(DEST0, b'lost')

                # No permanent occupancy remains: the port change goes through
                # and a real send afterwards reaches the new receiver.
                new_port = new_recv.getsockname()[1]
                renewed = pool.acquire('A', new_port, 100, token=lease.token)
                self.assertEqual(renewed.token, lease.token)
                pool._sendto = Delegator._sendto.__get__(pool, Delegator)
                pool.forward(DEST0, b'recovered')
                self.assertEqual(new_recv.recv(64), b'recovered')
                leftover = sqlite3.connect(path).execute('SELECT COUNT(*) FROM sends').fetchone()[0]
                self.assertEqual(leftover, 0)

    def test_concurrent_sends_on_one_prefix_qualify_independently(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            with receiver() as recv:
                port = recv.getsockname()[1]

                class Halted(Delegator):
                    def __init__(self, *args, **kwargs):
                        super().__init__(*args, **kwargs)
                        self.gate = threading.Event()
                        self.seen = 0
                        self.both_qualified = threading.Event()
                        self.lock = threading.Lock()

                    def _sendto(self, sender, payload, endpoint):
                        with self.lock:
                            self.seen += 1
                            if self.seen == 2:
                                self.both_qualified.set()
                        self.gate.wait(15)
                        return sender.sendto(payload, endpoint)

                pool = Halted(path, PARENT, LENGTH, lambda: 1000)
                pool.acquire('A', port, 100)
                threads = [threading.Thread(target=pool.forward, args=(DEST0, b'x'))
                           for _ in range(2)]
                for thread in threads:
                    thread.start()
                wait(pool.both_qualified)
                self.assertEqual(pool.seen, 2)
                self.assertEqual(
                    sqlite3.connect(path).execute('SELECT COUNT(*) FROM sends').fetchone()[0], 2)
                pool.gate.set()
                for thread in threads:
                    thread.join(15)
                    self.assertFalse(thread.is_alive())
                self.assertEqual(recv.recv(64), b'x')
                self.assertEqual(recv.recv(64), b'x')
                self.assertEqual(
                    sqlite3.connect(path).execute('SELECT COUNT(*) FROM sends').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
