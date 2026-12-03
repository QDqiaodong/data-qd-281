"""Persistent UDP ingress with replaceable real worker processes.

``UdpIngress`` owns a caller-bound loopback IPv4 UDP socket for its whole
lifetime.  Every inbound datagram carries a 16-byte network-order IPv6
destination followed by 1 to 1,200 payload bytes.  Datagrams whose length or
destination is invalid are dropped as ``invalid``; valid ones are routed to a
``Delegator.forward`` running in a separate worker process, one call per
delegation-length prefix at a time.

The entry point keeps reading while a prefix has a call pending: other
prefixes continue to be delivered whenever an active-call slot is free, and
same-prefix datagrams wait in read order.  Datagrams that have been read and
accepted are never lost merely because the operator replaces the worker:
``replace(factory)`` starts a candidate process in the background, keeps the
old worker serving until the candidate is ready, and then atomically moves
all future dispatch to the new process.  Calls already dispatched before the
switch finish once in the old process; the new process defers new dispatches
for a prefix while such an old call is still pending and continues with the
waiting datagrams afterwards in their original read order.
"""

import ipaddress
import multiprocessing as mp
import os
import pickle
import select
import socket
import struct
import threading
from collections import deque

__all__ = ['UdpIngress', 'WorkerNotReady']

_HEADER = 16
_MAX_PAYLOAD = 1200
_MIN_DATAGRAM = _HEADER + 1
_MAX_DATAGRAM = _HEADER + _MAX_PAYLOAD
_READ_CHUNK = 65535
_POLL_EOF = getattr(select, 'POLLHUP', 0) | getattr(select, 'POLLERR', 0)


class WorkerNotReady(Exception):
    """A replacement candidate failed before it reported itself ready.

    The old worker and its already accepted work are unaffected; start
    another ``replace`` call, typically after addressing the factory error.
    """


class _FrameCodec:
    """Pickled messages with a four-byte length prefix."""

    def __init__(self):
        self._buffer = bytearray()

    def feed(self, chunk):
        self._buffer += chunk
        messages = []
        while len(self._buffer) >= 4:
            (length,) = struct.unpack_from('<I', self._buffer, 0)
            if len(self._buffer) < 4 + length:
                break
            raw = bytes(self._buffer[4:4 + length])
            del self._buffer[:4 + length]
            messages.append(pickle.loads(raw))
        return messages


def _encode(message):
    raw = pickle.dumps(message, protocol=pickle.HIGHEST_PROTOCOL)
    return struct.pack('<I', len(raw)) + raw


def _close_inherited_fds(own, extra):
    """Close parent descriptors a forked worker must not retain.

    The worker keeps its two own pipe ends plus whatever the multiprocessing
    bootstrap itself holds (that bootstrap descriptor is not in ``extra``).
    In particular it must not keep the listener alive: otherwise closing the
    ingress could not release the bound port while a worker still exists.
    """
    for fd in extra:
        if fd in own:
            continue
        try:
            os.close(fd)
        except OSError:
            pass


class _Emitter:
    """Thread-safe framed writer used by one worker process."""

    def __init__(self, fd):
        self._fd = fd
        self._lock = threading.Lock()

    def send(self, message):
        data = _encode(message)
        with self._lock:
            while data:
                try:
                    written = os.write(self._fd, data)
                except InterruptedError:
                    continue
                except BrokenPipeError:
                    os._exit(1)
                data = data[written:]


def _worker_main(factory, task_fd, event_fd, extra_fds):
    """Worker process entry point (runs in the forked child)."""
    try:
        _close_inherited_fds((task_fd, event_fd), extra_fds)
        emitter = _Emitter(event_fd)
        try:
            pool = factory()
            parent = ipaddress.IPv6Network(pool.parent)
            length = pool.length
            if not isinstance(length, int) or isinstance(length, bool):
                raise TypeError('factory returned a pool without a length')
        except BaseException as exc:
            emitter.send(('notready', f'{type(exc).__name__}: {exc}'))
            os._exit(1)
        emitter.send(('ready', str(parent), int(length)))

        threads = []
        threads_lock = threading.Lock()

        def deliver(slot, destination, payload):
            failed = False
            try:
                pool.forward(destination, payload)
            except Exception:
                failed = True
            emitter.send(('done', slot, failed))
            with threads_lock:
                threads[:] = [t for t in threads
                              if t is not threading.current_thread()]

        codec = _FrameCodec()
        stopped = False
        while not stopped:
            raw = os.read(task_fd, 4096)
            if not raw:
                break
            for message in codec.feed(raw):
                if message[0] == 'task':
                    thread = threading.Thread(
                        target=deliver, args=message[1:])
                    with threads_lock:
                        threads.append(thread)
                    thread.start()
                elif message[0] == 'stop':
                    stopped = True
                    break
        with threads_lock:
            remaining = list(threads)
        for thread in remaining:
            thread.join()
    except BaseException:  # pragma: no cover - last-resort worker guard
        os._exit(1)
    os._exit(0)


class _Worker:
    """Controller-side handle for one approved worker process."""

    def __init__(self, process, task_fd, event_fd):
        self.process = process
        self.pid = process.pid
        self.task_fd = task_fd
        self.event_fd = event_fd
        self.sentinel = process.sentinel
        self.codec = _FrameCodec()
        self.active = 0
        self.slot_calls = set()
        self.stop_sent = False
        self.exited = False


class _Entry:
    __slots__ = ('slot', 'destination', 'payload')

    def __init__(self, slot, destination, payload):
        self.slot = slot
        self.destination = destination
        self.payload = payload


class UdpIngress:
    """A replaceable process-isolated UDP entry point for one prefix pool."""

    _POLL_TIMEOUT = 0.05
    _JOIN_TIMEOUT = 5.0

    def __init__(self, listener, factory, *, max_active=2, max_waiting=32):
        if (not isinstance(listener, socket.socket)
                or listener.family != socket.AF_INET
                or listener.type != socket.SOCK_DGRAM
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                == socket.SOCK_DGRAM):
            raise ValueError('listener must be a bound IPv4 UDP socket')
        try:
            address = listener.getsockname()
        except OSError as exc:
            raise ValueError('listener is not bound') from exc
        if not address or address[0] != '127.0.0.1':
            raise ValueError('listener must be bound to 127.0.0.1')
        try:
            listener.getpeername()
        except OSError:
            pass
        else:
            raise ValueError('listener must not be connected')
        if type(max_active) is not int or isinstance(max_active, bool) \
                or not 2 <= max_active <= 8:
            raise ValueError('max_active must be an integer between 2 and 8')
        if type(max_waiting) is not int or isinstance(max_waiting, bool) \
                or not 1 <= max_waiting <= 128:
            raise ValueError('max_waiting must be an integer between 1 and 128')

        try:
            self._context = mp.get_context('fork')
        except ValueError as exc:  # pragma: no cover - POSIX only target
            raise RuntimeError('UdpIngress requires the POSIX fork start method') from exc

        self._listener = listener
        self._factory = factory
        self._max_active = max_active
        self._max_waiting = max_waiting

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._waiting = deque()
        self._workers = []
        self._current = None
        self._parent = None
        self._length = None
        self._invalid = 0
        self._overflow = 0
        self._failed = 0

        self._closing = False
        self._closed = False
        self._io_stop = False
        self._replacing = False
        self._listen_paused = False

        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)

        # The first worker must be ready before construction succeeds; the
        # listener still belongs to the caller if this raises.
        try:
            worker, parent, length = self._spawn_ready(factory)
        except BaseException:
            self._close_wake()
            raise
        self._workers.append(worker)
        self._current = worker
        self._parent = parent
        self._length = length

        listener.setblocking(False)
        self._io_thread = threading.Thread(
            target=self._io_loop, name='udp-ingress-io', daemon=True)
        self._io_thread.start()

    # ------------------------------------------------------------------
    # Worker lifecycle
    # ------------------------------------------------------------------

    def _inherited_fds(self):
        """Descriptor numbers a newly forked worker must close."""
        fds = [self._wake_r, self._wake_w]
        if self._listener.fileno() >= 0:
            fds.append(self._listener.fileno())
        for worker in self._workers:
            fds.extend((worker.task_fd, worker.event_fd, worker.sentinel))
        return fds

    def _spawn(self, factory):
        task_r, task_w = os.pipe()
        event_r, event_w = os.pipe()
        inherited = self._inherited_fds() + [task_r, task_w, event_r, event_w]
        try:
            process = self._context.Process(
                target=_worker_main,
                args=(factory, task_r, event_w, inherited))
            process.start()
        except BaseException:
            for fd in (task_r, task_w, event_r, event_w):
                _quiet_close(fd)
            raise
        _quiet_close(task_r)
        _quiet_close(event_w)
        try:
            os.set_blocking(task_w, True)
            os.set_blocking(event_r, True)
        except OSError:  # pragma: no cover - descriptor already gone
            pass
        return _Worker(process, task_w, event_r)

    def _spawn_ready(self, factory):
        worker = self._spawn(factory)
        codec = _FrameCodec()
        try:
            while True:
                readable, _, _ = select.select(
                    [worker.event_fd, worker.sentinel], [], [])
                if worker.event_fd in readable:
                    chunk = os.read(worker.event_fd, 4096)
                    if not chunk:
                        raise WorkerNotReady('candidate worker exited before ready')
                    for message in codec.feed(chunk):
                        if message[0] == 'ready':
                            os.set_blocking(worker.event_fd, False)
                            try:
                                parent = ipaddress.IPv6Network(message[1])
                            except ValueError as exc:
                                raise WorkerNotReady(
                                    f'candidate reported an invalid prefix pool: {exc}')
                            length = message[2]
                            if type(length) is not int:
                                raise WorkerNotReady(
                                    'candidate reported an invalid delegation length')
                            return worker, parent, length
                        if message[0] == 'notready':
                            raise WorkerNotReady(message[1])
                elif worker.sentinel in readable:
                    worker.process.join(5)
                    # A candidate may write its failure just before exiting;
                    # drain whatever the pipe still holds.
                    try:
                        while True:
                            chunk = os.read(worker.event_fd, 4096)
                            if not chunk:
                                break
                            for message in codec.feed(chunk):
                                if message[0] == 'notready':
                                    raise WorkerNotReady(message[1])
                    except OSError:
                        pass
                    raise WorkerNotReady('candidate worker exited before ready')
        except BaseException:
            self._discard_worker(worker)
            raise

    def _discard_worker(self, worker):
        """Kill and fully reap a candidate that was never approved."""
        try:
            if worker.process.is_alive():
                worker.process.terminate()
            worker.process.join(10)
            if worker.process.is_alive():
                worker.process.kill()
                worker.process.join(5)
        except Exception:
            pass
        for fd in (worker.task_fd, worker.event_fd):
            _quiet_close(fd)

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    def replace(self, factory):
        """Start ``factory`` and, once ready, make it the serving worker.

        Returns the new worker PID.  The old worker keeps serving until the
        candidate reports ready; candidate failure raises ``WorkerNotReady``
        and leaves everything as it was.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError('ingress is closed')
            if self._replacing:
                raise RuntimeError('another replacement is already running')
            self._replacing = True
        try:
            try:
                worker, parent, length = self._spawn_ready(factory)
            except WorkerNotReady:
                raise
            except BaseException as exc:
                raise WorkerNotReady(f'candidate failed: {exc}') from exc

            with self._lock:
                if self._closing or self._closed:
                    self._discard_worker(worker)
                    raise RuntimeError('ingress is closed')
                if (parent, length) != (self._parent, self._length):
                    self._discard_worker(worker)
                    raise WorkerNotReady(
                        'candidate factory uses a different prefix pool')
                old = self._current
                self._workers.append(worker)
                self._current = worker
                # Every waiting datagram is now eligible for the new worker;
                # one whose prefix still has an old call pending waits for
                # that call's ``done`` event.
                self._pump()
                self._maybe_stop(old)
                self._cond.notify_all()
            self._wake()
            return worker.pid
        finally:
            with self._lock:
                self._replacing = False

    def status(self):
        """A snapshot of worker identity and cumulative ingress counters."""
        with self._lock:
            current = self._current
            return {
                'worker_pid': current.pid if current is not None and not current.exited else None,
                'queued': len(self._waiting),
                'in_flight': sum(w.active for w in self._workers if not w.exited),
                'overflow': self._overflow,
                'invalid': self._invalid,
                'failed': self._failed,
            }

    def close(self):
        """Stop receiving, deliver accepted datagrams, reap workers, release."""
        if threading.current_thread() is getattr(self, '_io_thread', None):
            raise RuntimeError('close must not run on the ingress I/O thread')
        with self._lock:
            if self._closed:
                return
            if self._closing:
                # Another caller is already closing; wait for it to finish.
                while not self._closed:
                    self._cond.wait()
                return
            self._closing = True
            self._listen_paused = True
            self._wake()
            while self._waiting or any(
                    w.active for w in self._workers if not w.exited):
                self._cond.wait()
            self._io_stop = True
            # A worker that is still running but has just gone idle is
            # stopped from here; the I/O thread also sends the same
            # idempotent stop marker when it observes ``_io_stop``.
            self._halt_workers_locked()
            self._wake()
            while any(not w.exited for w in self._workers):
                # Once the I/O thread stopped polling, reap newly exited
                # workers here so the final accounting is complete.
                for worker in list(self._workers):
                    if not worker.exited and not worker.process.is_alive():
                        self._reap_worker(worker)
                self._cond.wait(0.02)
            self._closed = True
            self._cond.notify_all()

        if self._io_thread.is_alive():
            self._io_thread.join()
        # Workers normally closed their pipes when reaped; close left-overs
        # only if an exit was not observed before the I/O thread stopped.
        for worker in self._workers:
            self._close_worker_pipes(worker)
        try:
            self._listener.close()
        finally:
            self._close_wake()

    def _close_wake(self):
        _quiet_close(self._wake_r)
        _quiet_close(self._wake_w)

    # ------------------------------------------------------------------
    # Controller-side dispatch
    # ------------------------------------------------------------------

    def _wake(self):
        try:
            os.write(self._wake_w, b'x')
        except (BlockingIOError, OSError):
            pass

    def _in_flight(self):
        return sum(w.active for w in self._workers if not w.exited)

    def _slot_busy(self, slot):
        for worker in self._workers:
            if not worker.exited and slot in worker.slot_calls:
                return True
        return False

    def _earlier_waiting_for(self, slot):
        for entry in self._waiting:
            if entry.slot == slot:
                return True
        return False

    def _can_start(self, slot, *, direct):
        if self._current is None or self._current.exited:
            return False
        if self._in_flight() >= self._max_active:
            return False
        if self._slot_busy(slot):
            return False
        if direct and self._earlier_waiting_for(slot):
            return False
        return True

    def _deliver(self, entry):
        worker = self._current
        data = _encode(('task', entry.slot, entry.destination, entry.payload))
        try:
            while data:
                try:
                    written = os.write(worker.task_fd, data)
                except InterruptedError:
                    continue
                data = data[written:]
        except OSError:
            # A running worker is expected to stay healthy; a freshly
            # replaced one only gets here if its task pipe vanished.  The
            # accepted datagram stays accounted for as queued (no duplicate
            # is ever written) so the operator can observe the failure.
            self._waiting.append(entry)
            self._cond.notify_all()
            return False
        worker.active += 1
        worker.slot_calls.add(entry.slot)
        return True

    def _pump(self):
        """Deliver the earliest dispatchable waiting datagrams.

        A pre-switch waiting datagram is promoted only once its own prefix
        is free on the new worker; other prefixes dispatch immediately.
        Datagrams accepted after the switch dispatch in read order.
        """
        if self._current is None:
            return
        while (self._waiting
               and self._in_flight() < self._max_active):
            chosen = None
            for index, entry in enumerate(self._waiting):
                if not self._slot_busy(entry.slot):
                    chosen = index
                    break
            if chosen is None:
                return
            entry = self._waiting[chosen]
            del self._waiting[chosen]
            if not self._deliver(entry):
                return
        self._cond.notify_all()

    def _accept(self, datagram):
        """Classify one raw datagram and either deliver or queue it."""
        if len(datagram) < _MIN_DATAGRAM or len(datagram) > _MAX_DATAGRAM:
            self._invalid += 1
            return
        packed = datagram[:_HEADER]
        payload = datagram[_HEADER:]
        try:
            address = ipaddress.IPv6Address(packed)
        except ValueError:  # pragma: no cover - any 16 bytes are an address
            self._invalid += 1
            return
        parent = self._parent
        if parent is None or address not in parent:
            self._invalid += 1
            return
        slot_size = 1 << (128 - self._length)
        slot = (int(address) - int(parent.network_address)) // slot_size
        entry = _Entry(slot, str(address), payload)

        if self._can_start(slot, direct=True):
            self._deliver(entry)
            return
        self._waiting.append(entry)
        if len(self._waiting) > self._max_waiting:
            # Keep earlier arrivals; the just-appended datagram is dropped.
            self._waiting.pop()
            self._overflow += 1
        self._cond.notify_all()

    def _halt_workers_locked(self):
        # Caller holds ``self._lock``; sends the stop marker to every worker
        # that is still running but not yet told to stop.
        for worker in self._workers:
            self._stop_worker(worker)

    def _stop_worker(self, worker):
        if worker.exited or worker.stop_sent:
            return
        worker.stop_sent = True
        try:
            _write_all(worker.task_fd, _encode(('stop',)))
        except OSError:
            pass

    def _maybe_stop(self, worker):
        if worker is None or worker is self._current:
            return
        if worker.active == 0:
            self._stop_worker(worker)

    # ------------------------------------------------------------------
    # I/O thread: listener reads, worker events, reaping
    # ------------------------------------------------------------------

    def _io_loop(self):
        listener_fd = self._listener.fileno()
        try:
            while True:
                self._claim_close_boundary()
                with self._lock:
                    if self._io_stop:
                        self._halt_workers_locked()
                        break
                    sources = ([] if self._listen_paused
                               else [(listener_fd, 'listener')])
                    sources.append((self._wake_r, 'wake'))
                    for worker in self._workers:
                        if worker.exited:
                            continue
                        sources.append((worker.event_fd, ('event', worker)))
                        sources.append((worker.sentinel, ('sentinel', worker)))
                poller = select.poll()
                for fd, _ in sources:
                    poller.register(fd, select.POLLIN)
                events = poller.poll(int(self._POLL_TIMEOUT * 1000))
                with self._lock:
                    if self._io_stop:
                        self._halt_workers_locked()
                        break
                    for fd, event in events:
                        if fd == self._wake_r:
                            self._drain_wake()
                            continue
                        if fd == listener_fd:
                            if not self._listen_paused:
                                self._read_listener()
                            continue
                        found = None
                        for source_fd, tag in sources:
                            if source_fd == fd and isinstance(tag, tuple):
                                found = tag
                                break
                        if found is None:
                            continue
                        kind, worker = found
                        if kind == 'sentinel':
                            self._reap_worker(worker)
                            self._close_worker_pipes(worker)
                            continue
                        self._read_worker_events(worker)
                        if not worker.exited and event & _POLL_EOF:
                            self._reap_worker(worker)
                            self._close_worker_pipes(worker)
                    if self._closing:
                        self._cond.notify_all()
        finally:
            with self._lock:
                self._cond.notify_all()

    @staticmethod
    def _close_worker_pipes(worker):
        _quiet_close(worker.event_fd)
        _quiet_close(worker.task_fd)

    def _claim_close_boundary(self):
        # ``close`` publishes this boundary; restating it from the I/O thread
        # keeps the flag visible for any later poll turn.
        if self._closing:
            self._listen_paused = True

    def _drain_wake(self):
        try:
            while True:
                chunk = os.read(self._wake_r, 4096)
                if not chunk:
                    break
        except BlockingIOError:
            pass
        except OSError:
            pass

    def _read_listener(self):
        # The I/O thread is the only reader and the I/O loop re-checks the
        # pause flag before every call, so no datagram is accepted after
        # ``close`` published its boundary and drained the poll batch.
        while True:
            try:
                datagram = self._listener.recv(_READ_CHUNK)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if not datagram:
                continue
            self._accept(datagram)

    def _read_worker_events(self, worker):
        """Drain currently available event messages from one worker."""
        while True:
            try:
                chunk = os.read(worker.event_fd, 4096)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if not chunk:
                # The worker's write end reached EOF: every ``done`` message
                # has been read, so reap the process now as well.
                self._reap_worker(worker)
                return
            for message in worker.codec.feed(chunk):
                self._handle_event(worker, message)

    def _handle_event(self, worker, message):
        if message[0] != 'done':
            return
        _, slot, failed = message
        if worker.active > 0:
            worker.active -= 1
        worker.slot_calls.discard(slot)
        if failed:
            self._failed += 1
        self._maybe_stop(worker)
        self._cond.notify_all()
        self._pump()

    def _reap_worker(self, worker):
        if worker.exited:
            return
        try:
            # EOF on the event pipe means the worker is exiting; wait for it
            # so its process slot is reclaimed, not merely polled.
            worker.process.join(self._JOIN_TIMEOUT)
            if worker.process.is_alive():  # pragma: no cover - defensive
                worker.process.kill()
                worker.process.join(self._JOIN_TIMEOUT)
        except Exception:
            pass
        # Drain the pipe to EOF so the final messages are applied before the
        # worker disappears from accounting.
        try:
            while True:
                chunk = os.read(worker.event_fd, 4096)
                if not chunk:
                    break
                for message in worker.codec.feed(chunk):
                    self._handle_event(worker, message)
        except (BlockingIOError, InterruptedError):
            pass
        except OSError:
            pass
        worker.exited = True
        worker.active = 0
        worker.slot_calls.clear()
        self._close_worker_pipes(worker)
        if worker in self._workers:
            self._workers.remove(worker)
        self._cond.notify_all()
        self._pump()


def _write_all(fd, data):
    while data:
        try:
            written = os.write(fd, data)
        except InterruptedError:
            continue
        data = data[written:]


def _quiet_close(fd):
    try:
        os.close(fd)
    except OSError:
        pass
