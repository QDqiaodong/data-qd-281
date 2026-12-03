"""Acceptance tests for udp_ingress.UdpIngress.

Real loopback receivers, a real SQLite pool and real forked worker processes.
A fork-friendly factory returns a ``RecordingDelegator``; it reports each
send's payload and worker PID into a shared queue and can pause inside
``_sendto`` (after qualification, before the real UDP call) for the
long-running hold used throughout the narrative.
"""
import ipaddress
import multiprocessing as mp
import os
import queue
import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator, RouteBusy
from udp_ingress import UdpIngress, WorkerNotReady

PARENT = '2001:db8::/46'
LENGTH = 48
OFFICE = '2001:db8::1'       # slot 0, payload b'hold'
OFFICE_A = '2001:db8::2'     # slot 0, payload b'first'
OFFICE_B = '2001:db8::3'     # slot 0, payload b'second'
OFFICE_C = '2001:db8::4'     # slot 0, payload b'overflow'
BRANCH = '2001:db8:1::1'     # slot 1


def clock():
    return 1000


def receiver(timeout=3.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(timeout)
    return sock


def frame(destination, payload):
    return ipaddress.IPv6Address(destination).packed + payload


class RecordingDelegator(Delegator):
    """Delegator double that records real sends and can pause before one.

    ``records`` receives ``(payload, pid)`` for every send that reaches the
    socket seam.  A payload containing ``b'hold'`` waits on ``release`` after
    qualification and before the real UDP call, so the prefix keeps its
    registered occupancy exactly like an in-flight production send.  A
    payload ending in ``b'fail-send'`` raises a controlled local send error.
    """

    def __init__(self, path, parent, length, records, release, reached):
        super().__init__(path, parent, length, clock)
        self.records = records
        self.release = release
        self.reached = reached

    def _sendto(self, sender, payload, endpoint):
        if b'hold' in payload:
            self.reached.set()
            if not self.release.is_set():
                self.release.wait(30)
        if payload.endswith(b'fail-send'):
            raise OSError('controlled local send failure')
        count = sender.sendto(payload, endpoint)
        self.records.put((bytes(payload), os.getpid()))
        return count


class MarkedDelegator(RecordingDelegator):
    """A ``RecordingDelegator`` whose payloads identify its process kind.

    ``mark`` is prepended to the payload written to the receiver, so the
    acceptance can tell old-worker sends from new-worker sends without any
    caller-side events.
    """

    def __init__(self, *args, mark, **kwargs):
        super().__init__(*args, **kwargs)
        self.mark = mark

    def _sendto(self, sender, payload, endpoint):
        return super()._sendto(sender, self.mark + payload, endpoint)


class Factory:
    """Argument-free factory; every instance returns a fresh worker pool.

    ``start_gate`` pauses the candidate before it can report ready, and
    ``exit_before_ready`` ends the candidate without ever reporting.  These
    model a candidate with a slow startup and a candidate that dies early.
    """

    def __init__(self, path, records, release, reached,
                 started=None, start_gate=None, exit_before_ready=False,
                 mark=b''):
        self.path = path
        self.records = records
        self.release = release
        self.reached = reached
        self.started = started
        self.start_gate = start_gate
        self.exit_before_ready = exit_before_ready
        self.mark = mark

    def __call__(self):
        if self.started is not None:
            self.started.set()
        if self.start_gate is not None:
            self.start_gate.wait(30)
        if self.exit_before_ready:
            os._exit(7)
        pool = MarkedDelegator(self.path, PARENT, LENGTH,
                               self.records, self.release, self.reached,
                               mark=self.mark)
        return pool


class Pool:
    """Parent-side pool and receivers for one scenario."""

    def __init__(self, tmp):
        self.path = str(Path(tmp) / 'pool.db')
        self.office = receiver()
        self.branch = receiver()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listener.bind(('127.0.0.1', 0))
        # A separate upstream socket sends to the bound ingress address; the
        # ingress socket itself is never used as a sender.
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.upstream.bind(('127.0.0.1', 0))
        pool = Delegator(self.path, PARENT, LENGTH, clock)
        self.office_lease = pool.acquire('office', self.office.getsockname()[1], 300)
        self.branch_lease = pool.acquire('branch', self.branch.getsockname()[1], 300)
        self.pool = pool

    def send(self, destination, payload):
        self.upstream.sendto(frame(destination, payload),
                             ('127.0.0.1', self.port))

    def send_raw(self, datagram):
        self.upstream.sendto(datagram, ('127.0.0.1', self.port))

    @property
    def port(self):
        return self.listener.getsockname()[1]

    def received(self, timeout=3.0):
        return self.branch.recv(64)


def no_datagram(testcase, sock, timeout=0.5):
    sock.settimeout(timeout)
    try:
        data = sock.recv(64)
    except socket.timeout:
        return
    testcase.fail(f'expected no datagram, got {data!r}')


class ConstructionTests(unittest.TestCase):
    def test_parameter_and_listener_validation(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(('127.0.0.1', 0))
        self.addCleanup(listener.close)

        def factory():
            return Delegator('/tmp/never-used.db', PARENT, LENGTH, clock)

        for kwargs in ({'max_active': 1}, {'max_active': 9},
                       {'max_active': True}, {'max_active': 2.0},
                       {'max_waiting': 0}, {'max_waiting': 129},
                       {'max_waiting': False}, {'max_waiting': 3.5}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    UdpIngress(listener, factory, **kwargs)

    def test_failed_first_factory_leaves_listener_to_caller(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(('127.0.0.1', 0))
        self.addCleanup(listener.close)

        def bad_factory():
            raise RuntimeError('no pool')

        with self.assertRaises(WorkerNotReady):
            UdpIngress(listener, bad_factory)
        self.assertGreaterEqual(listener.fileno(), 0)
        listener.sendto(b'still-mine', listener.getsockname())
        self.assertEqual(listener.recv(64), b'still-mine')

    def test_bad_socket_types_are_rejected(self):
        def factory():
            return Delegator('/tmp/never-used.db', PARENT, LENGTH, clock)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
            with self.assertRaises(ValueError):
                UdpIngress(stream, factory)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unbound:
            with self.assertRaises(ValueError):
                UdpIngress(unbound, factory)   # not bound to 127.0.0.1


class IngressTests(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context('fork')
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pool = Pool(self.tmp.name)
        self.records = self.ctx.Queue()
        self.release = self.ctx.Event()
        self.reached = self.ctx.Event()
        self.gate = self.ctx.Event()
        self.started = self.ctx.Event()
        self.factory = Factory(self.pool.path, self.records, self.release,
                               self.reached, mark=b'<old>')
        self.ingress = UdpIngress(self.pool.listener, self.factory,
                                  max_active=2, max_waiting=2)
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        self.release.set()
        self.gate.set()
        self.ingress.close()
        self.pool.office.close()
        self.pool.branch.close()
        self.pool.upstream.close()

    def branch_round_trip(self, payload, mark=b'<old>', baseline=1, expect=Ellipsis):
        # Wait until the previous branch call has returned so the new
        # datagram finds a free concurrency slot and dispatches directly.
        wait_for(lambda: self.ingress.status()['in_flight'] == baseline, 5)
        self.pool.send(BRANCH, payload)
        if expect is None:
            no_datagram(self, self.pool.branch, timeout=0.5)
        else:
            if expect is Ellipsis:
                expect = mark + payload
            self.assertEqual(self.pool.branch.recv(64), expect)

    def drain_records(self, expected, timeout=5.0):
        found = []
        deadline = time.monotonic() + timeout
        while len(found) < expected and time.monotonic() < deadline:
            try:
                found.append(self.records.get(timeout=0.1))
            except queue.Empty:
                continue
            except Exception:
                break
        return found

    def test_full_replacement_narrative(self):
        status = self.ingress.status()
        old_worker = status['worker_pid']
        self.assertEqual(set(status), {'worker_pid', 'queued', 'in_flight',
                                       'overflow', 'invalid', 'failed'})
        self.assertEqual(status['queued'], 0)

        # 1) The hold qualifies the office prefix and stops before the real
        #    UDP send; two more addresses on that prefix line up, one drops.
        self.pool.send(OFFICE, b'hold')
        self.assertTrue(self.reached.wait(10))
        self.assertEqual(self.ingress.status()['in_flight'], 1)
        self.pool.send(OFFICE_A, b'first')
        self.pool.send(OFFICE_B, b'second')
        self.pool.send(OFFICE_C, b'overflow')
        time.sleep(0.2)
        deadline = time.monotonic() + 5
        while True:
            status = self.ingress.status()
            if (status['queued'], status['overflow']) == (2, 1):
                break
            if time.monotonic() > deadline:
                self.fail(f'queue did not settle: {status}')
            time.sleep(0.005)

        # Branch still delivers even though the waiting list is full.
        self.pool.send(BRANCH, b'branch-ok')
        self.assertEqual(self.pool.branch.recv(64), b'<old>branch-ok')
        wait_for(lambda: self.ingress.status()['in_flight'] == 1, 5)
        self.assertEqual(self.ingress.status(), {
            'worker_pid': old_worker, 'queued': 2, 'in_flight': 1,
            'overflow': 1, 'invalid': 0, 'failed': 0})

        # A port change on office hits the old send's occupancy.
        new_port = receiver()
        self.addCleanup(new_port.close)
        with self.assertRaises(RouteBusy):
            self.pool.pool.acquire('office', new_port.getsockname()[1], 300,
                                   token=self.pool.office_lease.token)
        # The original port still serves the held datagram later.

        # 2a) A candidate that dies before ready leaves everything intact.
        fail_factory = Factory(self.pool.path, self.records, self.release,
                               self.reached, exit_before_ready=True)
        self.branch_round_trip(b'branch-before-failed-replace')
        with self.assertRaises(WorkerNotReady):
            self.ingress.replace(fail_factory)
        status = self.ingress.status()
        self.assertEqual(status['worker_pid'], old_worker)
        self.assertEqual((status['queued'], status['overflow']), (2, 1))
        self.branch_round_trip(b'branch-after-failed-replace')

        # 2b) A successful candidate paused before ready: the old worker
        #     keeps serving; once ready the new PID takes over.
        self.gate.clear()
        slow_factory = Factory(self.pool.path, self.records, self.release,
                               self.reached, self.started, self.gate,
                               mark=b'<new>')
        result = {}

        def run_replace():
            try:
                result['pid'] = self.ingress.replace(slow_factory)
            except BaseException as exc:       # surfaced to the test thread
                result['error'] = exc

        thread = threading.Thread(target=run_replace)
        thread.start()
        self.assertTrue(self.started.wait(10))
        self.branch_round_trip(b'branch-old-while-ready-pending')
        self.gate.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', result)
        new_worker = result['pid']
        self.assertNotEqual(new_worker, old_worker)
        self.assertEqual(self.ingress.status()['worker_pid'], new_worker)

        # The office queue stays put: branch now dispatches to the new worker.
        self.branch_round_trip(b'branch-new-worker', mark=b'<new>')
        wait_for(lambda: self.ingress.status()['in_flight'] == 1, 5)
        status = self.ingress.status()
        self.assertEqual(status['queued'], 2)
        self.assertEqual(status['in_flight'], 1)   # only the old hold

        # 3) Release: hold finishes in the old worker, then first then second
        #    each exactly once in the new worker.  overflow never arrives.
        self.release.set()
        # Office received by the real receivers, in original read order.
        self.assertEqual(self.pool.office.recv(64), b'<old>hold')
        self.assertEqual(self.pool.office.recv(64), b'<new>first')
        self.assertEqual(self.pool.office.recv(64), b'<new>second')
        no_datagram(self, self.pool.office, timeout=0.5)

        deadline = time.monotonic() + 5
        while self.ingress.status()['queued'] and time.monotonic() < deadline:
            time.sleep(0.01)
        wait_for(lambda: self.ingress.status()['in_flight'] == 0, 5)

        # The old process is stopped and reaped once its call returned.
        deadline = time.monotonic() + 5
        while True:
            try:
                os.kill(old_worker, 0)
            except ProcessLookupError:
                break
            if time.monotonic() > deadline:
                self.fail('old worker process did not exit')
            time.sleep(0.01)

        # Sends that returned to their worker are recorded.  The branch
        # round trips are consumed (blocking recv) below; here we verify the
        # office ownership split and that overflow never went out.
        records = self.drain_records(12, timeout=3)
        self.assertGreaterEqual(len(records), 3)
        deliveries = {}
        for payload, pid in records:
            deliveries.setdefault(payload, []).append(pid)
        self.assertEqual(deliveries[b'<old>hold'], [old_worker])
        self.assertEqual(deliveries[b'<new>first'], [new_worker])
        self.assertEqual(deliveries[b'<new>second'], [new_worker])
        self.assertNotIn(b'branch-ok', deliveries)

        # An invalid datagram and a controlled local send error only touch
        # their own counters; the same prefix still delivers afterwards.
        before = self.ingress.status()
        self.pool.send_raw(b'\x00' * 15)                       # short header
        self.pool.send_raw(frame('2001:dba::1', b'outside'))    # parent miss
        self.pool.send_raw(frame(BRANCH, b'x' * 1201))          # too long
        self.branch_round_trip(b'fail-send', mark=b'<new>', baseline=0, expect=None)
        deadline = time.monotonic() + 5
        while self.ingress.status()['failed'] == before['failed'] \
                and time.monotonic() < deadline:
            time.sleep(0.01)
        status = self.ingress.status()
        self.assertEqual(status['invalid'], before['invalid'] + 3)
        self.assertEqual(status['failed'], before['failed'] + 1)
        self.assertEqual(status['overflow'], before['overflow'])
        self.branch_round_trip(b'after-fail', mark=b'<new>', baseline=0)

    def test_large_payload_limit(self):
        # 1,200 payload bytes is valid; 1,201 is not.
        self.pool.send(BRANCH, b'x' * 1200)
        self.assertEqual(self.pool.branch.recv(2048), b'<old>' + b'x' * 1200)
        before = self.ingress.status()['invalid']
        self.pool.send(BRANCH, b'x' * 1201)
        deadline = time.monotonic() + 3
        while self.ingress.status()['invalid'] == before and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.ingress.status()['invalid'], before + 1)


def wait_for(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return False


if __name__ == '__main__':
    unittest.main()
