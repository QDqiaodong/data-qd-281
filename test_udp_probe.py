"""Acceptance tests for udp_probe.ProbeSite and udp_probe.ProbeRelay.

Real loopback UDP sockets, a real SQLite pool and real forked qualification
workers.  Sites use a ``GateSite`` whose ``handle`` can pause at a caller
synchronization point; the worker fault is a real ``os._exit`` of the PID
reported by ``status()``.  The relay's worker is deliberately killed only at
points built from the site's measurement and the worker's own exit, never by
peeking at internal frames or which process owns a UDP socket.
"""
import multiprocessing as mp
import os
import socket
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator, NoRoute, RouteBusy
from udp_probe import ProbeSite, ProbeRelay, ProbeBusy, ProbeTimeout

PARENT = '2001:db8::/46'      # four slots at /48
LENGTH = 48
OFFICE = '2001:db8::1'        # slot 0
BRANCH = '2001:db8:1::1'      # slot 1
THIRD = '2001:db8:2::1'       # slot 2 (unused by office/branch stories)


def receiver(timeout=3.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(timeout)
    return sock


def wait_for(predicate, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return False


class GateSite(ProbeSite):
    """A site whose measurement can pause at caller-built sync points.

    ``entered`` is set when a measurement starts and ``release`` gates it.
    The result is ``mark + b'|' + payload``.  ``before_reply`` optionally
    stops the answer just before the real UDP send back to the relay, and
    ``reply_reached`` reports that point.  ``calls`` records every handle
    invocation so a test can prove one measurement per probe.
    """

    def __init__(self, listener, *, mark, entered=None, release=None,
                 before_reply=None, reply_reached=None, fail_handle=False):
        self.mark = mark
        self.entered = entered
        self.release = release
        self.before_reply = before_reply
        self.reply_reached = reply_reached
        self.fail_handle = fail_handle
        self.calls = []
        self.calls_lock = threading.Lock()
        super().__init__(listener, self.handle)

    def handle(self, payload):
        with self.calls_lock:
            self.calls.append(bytes(payload))
        if self.entered is not None:
            self.entered.set()
        if self.release is not None and not self.release.is_set():
            self.release.wait(30)
        if self.fail_handle:
            raise RuntimeError('controlled measurement failure')
        return self.mark + b'|' + payload

    def _sendto(self, sock, data, endpoint):
        if self.before_reply is not None and not self.before_reply.is_set():
            if self.reply_reached is not None:
                self.reply_reached.set()
            self.before_reply.wait(30)
        return super()._sendto(sock, data, endpoint)

    def call_count(self):
        with self.calls_lock:
            return len(self.calls)


def kill_process(pid):
    os.kill(pid, 9)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.01)
    raise AssertionError('worker process did not die')


class Base(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context('fork')
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / 'pool.db')
        # A shared clock is required: the forked worker must read the same
        # monotonic lease time the caller advances.
        self.now = self.ctx.Value('q', 1000)
        self.pool = Delegator(self.db, PARENT, LENGTH, self.live_clock)
        self.sockets = []
        self.sites = []
        self.relay = None

    def make_socket(self):
        sock = receiver()
        self.sockets.append(sock)
        return sock

    def acquire(self, tenant, sock, ttl=300):
        return self.pool.acquire(tenant, sock.getsockname()[1], ttl)

    def live_clock(self):
        return int(self.now.value)

    def factory(self):
        return Delegator(self.db, PARENT, LENGTH, self.live_clock)

    def start_relay(self, max_active=4):
        self.relay = ProbeRelay(self.factory, max_active=max_active)
        return self.relay

    def add_site(self, site):
        self.sites.append(site)
        return site

    def _shutdown(self):
        for site in self.sites:
            try:
                site.close()
            except Exception:
                pass
        if self.relay is not None:
            try:
                self.relay.close()
            except Exception:
                pass
        self.relay = None
        for sock in self.sockets:
            try:
                sock.close()
            except Exception:
                pass
        self.sockets = []

    def tearDown(self):
        self._shutdown()


class ParameterTests(Base):
    def test_probe_value_errors(self):
        office = self.make_socket()
        self.acquire('office', office)
        relay = self.start_relay()
        site = self.add_site(ProbeSite(office, lambda p: b'm'))
        good = b'x'
        for payload in (b'', None, 'str', 5, b'x' * 1201):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    relay.probe(OFFICE, payload)
        for timeout in (0, -1, float('inf'), float('nan'), True, False, '1', 31, 30.0001):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    relay.probe(OFFICE, good, timeout=timeout)
        with self.assertRaises(ValueError):
            relay.probe('not-an-address', good)

    def test_max_active_validation(self):
        for kwargs in ({'max_active': 1}, {'max_active': 9}, {'max_active': True},
                       {'max_active': 2.0}, {'max_active': '4'}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    ProbeRelay(self.factory, **kwargs)

    def test_site_listener_validation(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
            with self.assertRaises(ValueError):
                ProbeSite(stream, lambda p: b'x')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unbound:
            with self.assertRaises(ValueError):
                ProbeSite(unbound, lambda p: b'x')
        office = self.make_socket()
        with self.assertRaises(ValueError):
            ProbeSite(office, 'not-callable')
        # A failed construction leaves the caller's socket untouched.
        self.add_site(ProbeSite(office, lambda p: b'ok'))


class RoundTripTests(Base):
    def _pair(self):
        office = self.make_socket()
        branch = self.make_socket()
        self.acquire('office', office)
        self.acquire('branch', branch)
        site_o = self.add_site(GateSite(office, mark=b'office'))
        site_b = self.add_site(GateSite(branch, mark=b'branch'))
        return site_o, site_b

    def test_round_trip_and_unrelated_reply(self):
        site_o, site_b = self._pair()
        relay = self.start_relay()
        self.assertEqual(relay.probe(OFFICE, b'hello'), b'office|hello')
        self.assertEqual(relay.probe(BRANCH, b'hello'), b'branch|hello')
        # A site may return content unrelated to the request, including at
        # the 1,200-byte limit.
        site_o.mark = b''
        self.assertEqual(relay.probe(OFFICE, b'ask'), b'|ask')
        self.assertEqual(site_o.call_count(), 2)
        self.assertEqual(site_b.call_count(), 1)

    def test_payload_limits(self):
        site_o, _site_b = self._pair()
        relay = self.start_relay()
        # A 1,200-byte request is valid; the measurement is capped at 1,200.
        def echo(payload):
            return payload
        site_o._handle = echo
        self.assertEqual(relay.probe(OFFICE, b'y' * 1200), b'y' * 1200)

    def test_outside_pool_and_withdrawn_route(self):
        site_o, _site_b = self._pair()
        relay = self.start_relay()
        with self.assertRaises(NoRoute):
            relay.probe('2001:db9::1', b'x')      # outside the pool parent
        self.now.value = 1300                        # office lease expires
        with self.assertRaises(NoRoute):
            relay.probe(OFFICE, b'x')

    def test_timeout_releases_occupancy_immediately(self):
        """Expiry after a measurement frees the slot for a new site now."""
        gate = self.ctx.Event()
        entered = self.ctx.Event()
        release = self.ctx.Event()
        office = self.make_socket()
        self.acquire('office', office)
        # The site measures; the relay call's own deadline expires.
        site = self.add_site(ProbeSite(office, lambda payload: (
            entered.set(), release.wait(30), b'measured')[2]))
        relay = self.start_relay()
        with self.assertRaises(ProbeTimeout):
            relay.probe(OFFICE, b'late', timeout=0.6)
        # The timed-out call freed the occupancy; expiry now frees the lease
        # too, so the original slot is assignable again.
        self.now.value = 1300
        third = self.make_socket()
        lease = self.pool.acquire('third', third.getsockname()[1], 300)
        self.assertEqual(str(lease.prefix), '2001:db8::/48')
        release.set()


class MutationTests(Base):
    def test_peer_waits_and_port_change_is_route_busy(self):
        office = self.make_socket()
        self.acquire('office', office)
        gate = self.ctx.Event()
        entered = self.ctx.Event()
        site = self.add_site(GateSite(office, mark=b'office', entered=entered,
                                      release=gate))
        relay = self.start_relay()
        result = {}

        def run():
            try:
                result['value'] = relay.probe(OFFICE, b'measure', timeout=20)
            except BaseException as exc:
                result['error'] = exc

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(entered.wait(10))
        # Same-port renewal still completes while the probe waits...
        renewed = self.pool.acquire('office', office.getsockname()[1], 200,
                                    token=self.pool_office_token())
        self.assertEqual(renewed.expires, 1200)
        # ...but a port change is RouteBusy until the measurement returns.
        other = self.make_socket()
        with self.assertRaises(RouteBusy):
            self.pool.acquire('office', other.getsockname()[1], 200,
                              token=renewed.token)
        gate.set()
        thread.join(20)
        self.assertNotIn('error', result)
        self.assertEqual(result['value'], b'office|measure')
        self.assertEqual(site.call_count(), 1)
        # After release the same-token port change commits.
        moved = self.pool.acquire('office', other.getsockname()[1], 200,
                                  token=renewed.token)
        self.assertEqual(moved.token, renewed.token)

    def pool_office_token(self):
        return sqlite3.connect(self.db).execute(
            'SELECT token FROM leases WHERE tenant=?', ('office',)).fetchone()[0]

    def test_expired_probe_slot_is_skipped_by_other_tenants(self):
        office = self.make_socket()
        self.acquire('office', office)
        gate = self.ctx.Event()
        entered = self.ctx.Event()
        site = self.add_site(GateSite(office, mark=b'office', entered=entered,
                                      release=gate))
        relay = self.start_relay()
        result = {}

        def run():
            try:
                result['value'] = relay.probe(OFFICE, b'measure', timeout=20)
            except BaseException as exc:
                result['error'] = exc

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(entered.wait(10))
        # Let the lease expire while the site is still measuring.
        self.now.value = 1400
        with self.assertRaises(NoRoute):
            relay.probe(OFFICE, b'new-probe')
        with self.assertRaises(NoRoute):
            self.pool.forward(OFFICE, b'new-forward')
        # A new tenant skips the probe-occupied slot and takes slot 1.
        other = self.make_socket()
        lease = self.pool.acquire('new', other.getsockname()[1], 200)
        self.assertEqual(str(lease.prefix), '2001:db8:1::/48')
        # The original probe still returns the original site's measurement.
        gate.set()
        thread.join(20)
        self.assertNotIn('error', result)
        self.assertEqual(result['value'], b'office|measure')
        self.assertEqual(site.call_count(), 1)
        # Once released, the slot is assignable again (slot 0).
        freed = self.pool.acquire('reuse', self.make_socket().getsockname()[1], 200)
        self.assertEqual(str(freed.prefix), '2001:db8::/48')


class WorkerExitTests(Base):
    def test_worker_exit_during_measurement_keeps_probe_and_serves_branch(self):
        office = self.make_socket()
        branch = self.make_socket()
        self.acquire('office', office)
        self.acquire('branch', branch)
        gate = self.ctx.Event()
        entered = self.ctx.Event()
        site_o = self.add_site(GateSite(office, mark=b'office', entered=entered,
                                       release=gate))
        site_b = self.add_site(GateSite(branch, mark=b'branch'))

        relay = self.start_relay(max_active=4)
        old_pid = relay.status()['worker_pid']
        self.assertIsInstance(old_pid, int)
        result = {}

        def run():
            try:
                result['value'] = relay.probe(OFFICE, b'measure', timeout=20)
            except BaseException as exc:
                result['error'] = exc

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(entered.wait(10))

        kill_process(old_pid)
        self.assertTrue(wait_for(lambda: relay.status()['worker_pid'] not in
                                 (None, old_pid), 10))
        new_pid = relay.status()['worker_pid']
        self.assertNotEqual(new_pid, old_pid)

        # The branch site answers through the replacement while office is
        # still paused; the original office call keeps its original deadline.
        self.assertEqual(relay.probe(BRANCH, b'branch-measure'),
                         b'branch|branch-measure')
        self.assertEqual(site_b.call_count(), 1)

        gate.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', result)
        self.assertEqual(result['value'], b'office|measure')
        self.assertEqual(site_o.call_count(), 1)




class ManagedTakeoverTests(unittest.TestCase):
    """The full narrative: worker exit, managed takeover, expiry, reuse."""

    def test_worker_exit_managed_takeover_expiry_and_reuse(self):
        import shutil
        ctx = mp.get_context('fork')
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        src_dir, tgt_dir = root / 'src', root / 'tgt'
        src_dir.mkdir(); tgt_dir.mkdir()
        src, tgt = src_dir / 'pool.db', tgt_dir / 'pool.db'
        control = root / 'control.db'
        now = ctx.Value('q', 1000)
        clock = lambda: int(now.value)

        plain = Delegator(src, PARENT, LENGTH, clock)
        office = receiver(); branch = receiver(); spare = receiver()
        office_port = office.getsockname()[1]
        branch_port = branch.getsockname()[1]
        spare_port = spare.getsockname()[1]
        for sock in (office, branch, spare):
            self.addCleanup(sock.close)
        plain.acquire('office', office_port, 300)
        plain.acquire('branch', branch_port, 300)
        pool = Delegator(src, PARENT, LENGTH, clock, control=control)
        office_calls = ctx.Value('i', 0)

        def office_handle(payload):
            with office_calls.get_lock():
                office_calls.value += 1
            entered.set()
            gate.wait(30)
            return b'office:' + payload

        gate = ctx.Event(); entered = ctx.Event()
        site_o = ProbeSite(office, office_handle)
        site_b = ProbeSite(branch, lambda p: b'branch:' + p)
        self.addCleanup(site_b.close)
        self.addCleanup(site_o.close)

        def factory():
            return Delegator(src, PARENT, LENGTH, clock, control=control)

        relay = ProbeRelay(factory, max_active=4)
        self.addCleanup(relay.close)
        old_pid = relay.status()['worker_pid']
        self.assertIsInstance(old_pid, int)
        result = {}

        def run_office():
            try:
                result['value'] = relay.probe(OFFICE, b'measure', timeout=20)
            except BaseException as exc:
                result['error'] = exc

        thread = threading.Thread(target=run_office)
        thread.start()
        self.assertTrue(entered.wait(10))

        # End the qualification worker reported by status(); keep relay/sites.
        kill_process(old_pid)
        self.assertTrue(wait_for(lambda: relay.status()['worker_pid'] not in
                                 (None, old_pid), 10))
        new_pid = relay.status()['worker_pid']
        self.assertNotEqual(new_pid, old_pid)

        # Another business object takes the managed pool to the new data dir;
        # the old directory is then moved away.
        takeover = Delegator(src, PARENT, LENGTH, clock, control=control)
        self.assertEqual(takeover.relocate(tgt), str(tgt))
        shutil.move(str(src_dir), str(root / 'src-gone'))

        # office is still paused: branch answers the same request bytes through
        # the replacement worker first.
        self.assertEqual(relay.probe(BRANCH, b'measure'), b'branch:measure')

        # The office lease has not expired yet: a port change is RouteBusy.
        token = sqlite3.connect(tgt).execute(
            'SELECT token FROM leases WHERE tenant=?', ('office',)).fetchone()[0]
        with self.assertRaises(RouteBusy):
            pool.acquire('office', spare_port, 100, token=token)

        # Advance the pool clock to office's expiry.
        now.value = 1300
        with self.assertRaises(NoRoute):
            relay.probe(OFFICE, b'late')
        with self.assertRaises(NoRoute):
            pool.forward(OFFICE, b'late-forward')
        # A new tenant skips the still probe-occupied slot 0 and gets slot 1.
        fresh = pool.acquire('fresh', spare_port, 200)
        self.assertEqual(str(fresh.prefix), '2001:db8:1::/48')

        # Release the measurement; the original call gets office's actual
        # result, and office measured exactly once.
        gate.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', result)
        self.assertEqual(result['value'], b'office:measure')
        self.assertEqual(office_calls.value, 1)

        # The cleaned slot 0 is assignable again; the new site there returns
        # its own result to a probe with the same request bytes.
        reclaimed_port_socket = receiver()
        reclaimed = pool.acquire('reclaimed', reclaimed_port_socket.getsockname()[1], 250)
        self.assertEqual(str(reclaimed.prefix), '2001:db8::/48')
        new_site = ProbeSite(reclaimed_port_socket, lambda p: b'new:' + p)
        self.addCleanup(new_site.close)
        self.assertEqual(relay.probe(OFFICE, b'again'), b'new:again')
        self.assertEqual(office_calls.value, 1)


class LateAnswerTests(Base):
    def test_late_measurement_never_completes_next_probe(self):
        old_gate = self.ctx.Event()
        old_reply_reached = self.ctx.Event()
        new_gate = self.ctx.Event()
        new_entered = self.ctx.Event()

        old = self.make_socket()
        self.acquire('old', old)
        old_site = GateSite(old, mark=b'old', before_reply=old_gate,
                            reply_reached=old_reply_reached)
        self.add_site(old_site)
        relay = self.start_relay()

        first = {}

        def run_first():
            try:
                first['value'] = relay.probe(OFFICE, b'same', timeout=0.6)
            except BaseException as exc:
                first['error'] = exc

        thread = threading.Thread(target=run_first)
        thread.start()
        self.assertTrue(old_reply_reached.wait(10))
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(type(first['error']), ProbeTimeout)
        self.assertEqual(old_site.call_count(), 1)

        # The timed-out slot is free again; give it to a new site after the
        # old lease expires.
        self.now.value = 1300
        new = self.make_socket()
        lease = self.pool.acquire('new', new.getsockname()[1], 300)
        self.assertEqual(str(lease.prefix), '2001:db8::/48')
        new_site = GateSite(new, mark=b'new', entered=new_entered,
                            release=new_gate)
        self.add_site(new_site)

        second = {}

        def run_second():
            try:
                second['value'] = relay.probe(OFFICE, b'same', timeout=10)
            except BaseException as exc:
                second['error'] = exc

        thread2 = threading.Thread(target=run_second)
        thread2.start()
        self.assertTrue(new_entered.wait(10))

        # Let the old answer reach its (now closed) socket first, then let
        # the new site measure.
        old_gate.set()
        time.sleep(0.3)
        new_gate.set()
        thread2.join(15)
        self.assertFalse(thread2.is_alive())
        self.assertNotIn('error', second)
        self.assertEqual(second['value'], b'new|same')
        self.assertEqual(new_site.call_count(), 1)
        self.assertEqual(old_site.call_count(), 1)


class AdmissionTests(Base):
    def test_max_active_probe_busy(self):
        office = self.make_socket()
        self.acquire('office', office)
        gate = self.ctx.Event()
        site = ProbeSite(office, lambda p: (gate.wait(30), b'office:' + p)[1])
        self.sites.append(site)
        relay = self.start_relay(max_active=2)
        threads = []
        results = []

        def run():
            try:
                results.append(relay.probe(OFFICE, b'x', timeout=10))
            except BaseException as exc:
                results.append(type(exc).__name__)

        for _ in range(2):
            t = threading.Thread(target=run)
            t.start(); threads.append(t)
        self.assertTrue(wait_for(lambda: self._probe_claims() == 2, 10))
        with self.assertRaises(ProbeBusy):
            relay.probe(OFFICE, b'y', timeout=10)
        gate.set()
        for t in threads:
            t.join(15)
        self.assertEqual(results, [b'office:x', b'office:x'])

    def _probe_claims(self):
        return sqlite3.connect(self.db).execute(
            'SELECT COUNT(*) FROM probes').fetchone()[0]

    def test_round_admission_limit(self):
        office = self.make_socket()
        self.acquire('office', office)
        site = ProbeSite(office, lambda p: p)
        self.sites.append(site)
        relay = self.start_relay(max_active=4)
        for _ in range(128):
            self.assertEqual(relay.probe(OFFICE, b'ping', timeout=5), b'ping')
        with self.assertRaises(ProbeBusy):
            relay.probe(OFFICE, b'over', timeout=5)




class LateAnswerTests(Base):
    def test_late_measurement_never_completes_next_probe(self):
        old_gate = self.ctx.Event()
        old_reply_reached = self.ctx.Event()
        new_gate = self.ctx.Event()
        new_entered = self.ctx.Event()

        old = self.make_socket()
        self.acquire('old', old)
        old_site = GateSite(old, mark=b'old', before_reply=old_gate,
                            reply_reached=old_reply_reached)
        self.add_site(old_site)
        relay = self.start_relay()

        first = {}

        def run_first():
            try:
                first['value'] = relay.probe(OFFICE, b'same', timeout=0.6)
            except BaseException as exc:
                first['error'] = exc

        thread = threading.Thread(target=run_first)
        thread.start()
        self.assertTrue(old_reply_reached.wait(10))
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(type(first['error']), ProbeTimeout)
        self.assertEqual(old_site.call_count(), 1)

        # The timed-out slot is free again; give it to a new site after the
        # old lease expires.
        self.now.value = 1300
        new = self.make_socket()
        lease = self.pool.acquire('new', new.getsockname()[1], 300)
        self.assertEqual(str(lease.prefix), '2001:db8::/48')
        new_site = GateSite(new, mark=b'new', entered=new_entered,
                            release=new_gate)
        self.add_site(new_site)

        # Hold the next probe's request just before the real UDP send so the
        # stale old answer can be placed on its socket first.
        send_reached = self.ctx.Event()
        allow_send = self.ctx.Event()

        def hooked(sock, data, endpoint):
            send_reached.set()
            self.assertTrue(allow_send.wait(10))
            return sock.sendto(data, endpoint)

        relay._sendto = hooked

        second = {}

        def run_second():
            try:
                second['value'] = relay.probe(OFFICE, b'same', timeout=10)
            except BaseException as exc:
                second['error'] = exc

        thread2 = threading.Thread(target=run_second)
        thread2.start()
        self.assertTrue(send_reached.wait(10))
        # Release the old measurement: it is actually sent to the relay's
        # socket, which no longer waits for that probe.
        old_gate.set()
        time.sleep(0.2)
        allow_send.set()
        self.assertTrue(new_entered.wait(10))
        new_gate.set()
        thread2.join(15)
        self.assertFalse(thread2.is_alive())
        self.assertNotIn('error', second)
        self.assertEqual(second['value'], b'new|same')
        self.assertEqual(new_site.call_count(), 1)
        self.assertEqual(old_site.call_count(), 1)


class WorkerExitDuringSendTests(Base):
    def test_worker_exit_after_claim_does_not_resend(self):
        """A worker dying after qualification must not make the site measure twice."""
        office = self.make_socket()
        self.acquire('office', office)
        site = GateSite(office, mark=b'office')
        self.add_site(site)
        relay = self.start_relay()

        send_reached = self.ctx.Event()
        allow_send = self.ctx.Event()

        def hooked(sock, data, endpoint):
            send_reached.set()
            self.assertTrue(allow_send.wait(10))
            return sock.sendto(data, endpoint)

        relay._sendto = hooked
        result = {}

        def run():
            try:
                result['value'] = relay.probe(OFFICE, b'x', timeout=20)
            except BaseException as exc:
                result['error'] = exc

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(send_reached.wait(10))
        # The claim committed; the request has not yet reached the site.
        old_pid = relay.status()['worker_pid']
        kill_process(old_pid)
        self.assertTrue(wait_for(lambda: relay.status()['worker_pid'] not in
                                 (None, old_pid), 10))
        allow_send.set()
        thread.join(20)
        self.assertNotIn('error', result)
        self.assertEqual(result['value'], b'office|x')
        self.assertEqual(site.call_count(), 1)
