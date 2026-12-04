"""Local round-trip UDP probes that survive qualification-worker exit.

A caller locates a site through an existing IPv6 prefix pool, sends a probe
and waits for the site's measurement.  Unlike the one-shot delivery of
``Delegator.forward`` and ``UdpIngress``, a probe is a request/response round
trip: the site's ``handle`` runs exactly once per admitted probe and the
caller receives that measurement even if the relay's qualification worker
process dies while the site is still measuring.

``ProbeSite`` owns a caller-bound loopback IPv4 UDP socket.  Its port is the
site's lease port in the pool.  It accepts internal request frames, runs
``handle`` and replies from the bound site port.  ``ProbeRelay`` owns the
caller-side reply socket, so a late answer still reaches the original caller
when its worker has exited: the worker only qualifies the destination and
selects the site port in a short SQLite writer transaction, then reports the
port to the relay, which performs the UDP exchange itself.  SQLite is never
locked across the exchange or the site's measurement.

Every admission records a ``probes`` row in the pool's authoritative
database.  The row is keyed by the probe's request id, owned by the relay
process (not the transient worker) and carries the call's monotonic deadline.
It blocks reassignment and port changes while the probe waits, survives a
worker replacement, is copied by a managed-pool relocation and is removed
once the result is delivered, the call times out or its owner disappears.
"""

import ipaddress
import math
import multiprocessing as mp
import os
import pickle
import secrets
import select
import socket
import struct
import threading
import time
from collections import deque

from delegation import NoRoute, _ProbeExpired

__all__ = ['ProbeSite', 'ProbeRelay', 'ProbeBusy', 'ProbeTimeout']

_MAGIC_REQUEST = b'P1'
_MAGIC_REPLY = b'R1'
_REQUEST_ID = 8
_MAX_PAYLOAD = 1200
_MAX_REQUEST = len(_MAGIC_REQUEST) + _REQUEST_ID + _MAX_PAYLOAD
_MAX_REPLY = len(_MAGIC_REPLY) + _REQUEST_ID + _MAX_PAYLOAD
_READ_CHUNK = 65535
_MAX_TIMEOUT = 30.0
_MAX_ROUND = 128
_POLL_TIMEOUT = 0.05


class ProbeBusy(Exception):
    """The relay already has ``max_active`` probes or the round is full."""


class ProbeTimeout(Exception):
    """No site measurement arrived before the call's own deadline."""


# ----------------------------------------------------------------------
# Frame helpers
# ----------------------------------------------------------------------

def _request_frame(frame_id, payload):
    return _MAGIC_REQUEST + frame_id + payload


def _reply_frame(frame_id, result):
    return _MAGIC_REPLY + frame_id + result


def _split(datagram, magic, maximum):
    if len(datagram) < len(magic) + _REQUEST_ID + 1 or len(datagram) > maximum:
        return None
    if not datagram.startswith(magic):
        return None
    start = len(magic)
    frame_id = datagram[start:start + _REQUEST_ID]
    body = datagram[start + _REQUEST_ID:]
    if not 1 <= len(body) <= _MAX_PAYLOAD:
        return None
    return frame_id, body


def _parse_request(datagram):
    return _split(datagram, _MAGIC_REQUEST, _MAX_REQUEST)


def _parse_reply(datagram):
    return _split(datagram, _MAGIC_REPLY, _MAX_REPLY)


def _valid_listener(listener):
    if (not isinstance(listener, socket.socket)
            or listener.family != socket.AF_INET
            or listener.type != socket.SOCK_DGRAM
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            == socket.SOCK_DGRAM):
        return False
    try:
        address = listener.getsockname()
    except OSError:
        return False
    if not address or address[0] != '127.0.0.1':
        return False
    try:
        listener.getpeername()
    except OSError:
        return True
    return False


def _raise_mtu(sock, size):
    """Allow datagrams up to ``size`` bytes on a loopback UDP socket.

    The IPv4 UDP send buffer is independent of the receive buffer; without
    this a full 1,200-byte reply can fail with ``EMSGSIZE`` after the
    measurement has already run.
    """
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, max(size * 4, 4096))
    except OSError:  # pragma: no cover - defensive
        pass


def _quiet_close(fd):
    try:
        os.close(fd)
    except OSError:
        pass


def _open_fds():
    """Descriptors open in this process (POSIX /proc listing)."""
    try:
        return {int(name) for name in os.listdir('/proc/self/fd')}
    except (OSError, ValueError):  # pragma: no cover - non-Linux fallback
        return set()


def _write_all(fd, data):
    while data:
        try:
            written = os.write(fd, data)
        except InterruptedError:
            continue
        data = data[written:]


def _encode(message):
    raw = pickle.dumps(message, protocol=pickle.HIGHEST_PROTOCOL)
    return struct.pack('<I', len(raw)) + raw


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


# ----------------------------------------------------------------------
# Site adapter
# ----------------------------------------------------------------------

class ProbeSite:
    """A site adapter bound to the pool port that was leased to it.

    ``handle(payload)`` receives the original business bytes (1 to 1,200)
    and returns its measurement (1 to 1,200 bytes), which may be unrelated to
    the request.  The adapter replies from the site's bound port.  Each
    request id is handled at most once: a retransmission of a request that
    already completed replays the stored measurement, and one that arrives
    while the first measurement is still running is ignored (the first reply
    is already on its way to the same relay socket).
    """

    _POLL_TIMEOUT = 0.05

    def __init__(self, listener, handle):
        if not _valid_listener(listener):
            raise ValueError('listener must be a bound, unconnected 127.0.0.1 UDP socket')
        if not callable(handle):
            raise ValueError('handle must be callable')

        self._listener = listener
        self._handle = handle
        self._lock = threading.Lock()
        self._completed = {}
        self._active = set()
        self._threads = []
        self._closing = False

        listener.settimeout(self._POLL_TIMEOUT)
        self._thread = threading.Thread(
            target=self._loop, name='udp-probe-site', daemon=True)
        self._thread.start()

    def close(self):
        """Stop receiving and release the bound site port."""
        if threading.current_thread() is self._thread:
            raise RuntimeError('close must not run on the site I/O thread')
        with self._lock:
            if self._closing:
                return
            self._closing = True
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            threads = list(self._threads)
        for thread in threads:
            thread.join()
        try:
            self._listener.close()
        except OSError:
            pass

    def _sendto(self, sock, data, endpoint):
        """Actual reply send.  A test/application double may pause here."""
        return sock.sendto(data, endpoint)

    def _loop(self):
        while True:
            with self._lock:
                if self._closing:
                    return
            try:
                datagram, address = self._listener.recvfrom(_READ_CHUNK)
            except socket.timeout:
                continue
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                return
            parsed = _parse_request(datagram)
            if parsed is None:
                continue
            frame_id, payload = parsed
            dispatch = None
            with self._lock:
                if self._closing:
                    return
                done = self._completed.get(frame_id)
                if done is not None:
                    # A retransmission of an already-measured probe: replay
                    # the original result instead of measuring again.
                    dispatch = ('replay', done)
                elif frame_id in self._active:
                    # Still measuring.  Each probe has its own reply socket,
                    # so the first reply reaches the asking relay; never run
                    # the measurement twice.
                    continue
                else:
                    self._active.add(frame_id)
                    dispatch = ('measure', None)
            if dispatch[0] == 'replay':
                self._send(frame_id, dispatch[1], address)
                continue
            # Different probes of one site are independent measurements, so
            # each runs on its own thread; a slow measurement never holds up
            # another admitted probe to the same site.
            thread = threading.Thread(
                target=self._measure,
                args=(frame_id, bytes(payload), address),
                name='udp-probe-site-measure', daemon=True)
            with self._lock:
                self._threads = [t for t in self._threads if t.is_alive()]
                self._threads.append(thread)
            thread.start()

    def _measure(self, frame_id, payload, address):
        result = None
        try:
            candidate = self._handle(payload)
            if isinstance(candidate, bytes) and 1 <= len(candidate) <= _MAX_PAYLOAD:
                result = candidate
        except BaseException:  # noqa: BLE001 - a failed measurement has no reply
            result = None
        with self._lock:
            self._active.discard(frame_id)
            if result is None:
                return
            self._completed[frame_id] = result
            if self._closing:
                return
        self._send(frame_id, result, address)

    def _send(self, frame_id, result, address):
        try:
            self._sendto(self._listener, _reply_frame(frame_id, result), address)
        except OSError:
            pass


# ----------------------------------------------------------------------
# Worker process
# ----------------------------------------------------------------------

def _worker_main(factory, task_fd, event_fd, extra_fds):
    """Qualification worker: builds the pool, claims/releases probe slots."""
    try:
        for fd in extra_fds:
            if fd in (task_fd, event_fd):
                continue
            _quiet_close(fd)
        pool = factory()
        parent = ipaddress.IPv6Network(pool.parent)
        length = pool.length
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError('factory returned a pool without a length')
        _write_all(event_fd, _encode(('ready', str(parent), length)))
        codec = _FrameCodec()
        while True:
            raw = os.read(task_fd, 4096)
            if not raw:
                break
            for message in codec.feed(raw):
                if message[0] == 'claim':
                    _, generation, request_id, destination, deadline, owner_pid, round_id = message
                    try:
                        result = pool._claim_probe(
                            request_id, round_id, destination, owner_pid, deadline)
                    except NoRoute:
                        _write_all(event_fd, _encode(
                            ('claim_error', generation, request_id, 'NoRoute', '')))
                    except _ProbeExpired:
                        _write_all(event_fd, _encode(
                            ('claim_error', generation, request_id,
                             'ProbeTimeout', '')))
                    except BaseException as exc:  # noqa: BLE001
                        _write_all(event_fd, _encode(
                            ('claim_error', generation, request_id,
                             'Error', f'{type(exc).__name__}: {exc}')))
                    else:
                        slot, token, port, reused = result
                        _write_all(event_fd, _encode(
                            ('claim_ok', generation, request_id,
                             slot, token, port, reused)))
                elif message[0] == 'release':
                    _, generation, request_id = message
                    try:
                        pool._release_probe(request_id)
                    except BaseException:  # noqa: BLE001 - cleanup is best effort
                        pass
                    _write_all(event_fd, _encode(
                        ('release_ack', generation, request_id)))
    except BaseException:  # pragma: no cover - last-resort worker guard
        os._exit(1)
    os._exit(0)


class _Worker:
    """Controller-side handle for one serving qualification worker."""

    __slots__ = ('process', 'pid', 'task_fd', 'event_fd', 'sentinel',
                 'generation', 'codec', 'exited')

    def __init__(self, process, task_fd, event_fd, generation):
        self.process = process
        self.pid = process.pid
        self.task_fd = task_fd
        self.event_fd = event_fd
        self.sentinel = process.sentinel
        self.generation = generation
        self.codec = _FrameCodec()
        self.exited = False


class _Probe:
    __slots__ = ('request_id', 'frame_id', 'destination', 'payload',
                 'deadline', 'round_id', 'reply', 'port', 'result', 'error',
                 'claimed', 'claim_generation', 'release_done')

    def __init__(self, request_id, frame_id, destination, payload, deadline,
                 round_id):
        self.request_id = request_id
        self.frame_id = frame_id
        self.destination = destination
        self.payload = payload
        self.deadline = deadline
        self.round_id = round_id
        self.reply = None
        self.port = None
        self.result = None
        self.error = None
        self.claimed = False
        self.claim_generation = None
        self.release_done = False


# ----------------------------------------------------------------------
# Relay
# ----------------------------------------------------------------------

class ProbeRelay:
    """Caller-side manager of one round of local round-trip probes.

    ``factory`` is an argument-free callable that a real forked worker calls
    to build a pool connected to the same database and clock.  One worker
    process qualifies probes and selects site ports; the relay itself owns
    the UDP reply socket and performs the exchange, so a worker crash cannot
    lose a measurement the site has already produced.

    ``status()['worker_pid']`` is the serving qualification worker's PID, or
    ``None`` while no worker is serving.  A crashed worker is replaced
    automatically and unfinished qualifications are retried; the original
    probe deadline never restarts.
    """

    _ACK_TIMEOUT = 5.0

    def __init__(self, factory, *, max_active=4):
        if not callable(factory):
            raise ValueError('factory must be callable')
        if type(max_active) is not int or isinstance(max_active, bool) \
                or not 2 <= max_active <= 8:
            raise ValueError('max_active must be an integer between 2 and 8')
        try:
            self._context = mp.get_context('fork')
        except ValueError as exc:  # pragma: no cover - POSIX only target
            raise RuntimeError('ProbeRelay requires the POSIX fork start method') from exc

        self._factory = factory
        self._max_active = max_active
        self._owner_pid = os.getpid()
        self._round_id = secrets.token_hex(12)
        self._started = 0

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending = {}        # request_id (db key) -> _Probe
        self._queue = deque()     # tasks awaiting a serving worker
        self._worker = None
        self._generation = 0
        self._dispatched = set()  # (generation, kind, request_id)
        self._closing = False
        self._closed = False
        self._stop = False
        self._parent = None
        self._length = None

        worker, parent, length = self._spawn_ready()
        self._worker = worker
        self._parent = parent
        self._length = length

        self._monitor = threading.Thread(
            target=self._monitor_loop, name='udp-probe-relay-workers', daemon=True)
        self._monitor.start()

    # ------------------------------------------------------------------
    # Worker lifecycle
    # ------------------------------------------------------------------

    def _spawn(self):
        task_r, task_w = os.pipe()
        event_r, event_w = os.pipe()
        # Keep stdin/stdout/stderr (multiprocessing and diagnostics rely on
        # them) and the worker's own pipe ends.
        own = {task_r, task_w, event_r, event_w, 0, 1, 2}
        # A candidate worker must not keep any live reply socket alive, or the
        # receiving site could see its port still in use after a caller gave
        # up, and a dying relay could delay socket release.
        inherited = set()
        workers = set()
        worker = self._worker
        if worker is not None and not worker.exited:
            workers.update((worker.task_fd, worker.event_fd, worker.sentinel))
        for fd in _open_fds():
            if fd in own or fd in workers:
                continue
            inherited.add(fd)
        process = self._context.Process(
            target=_worker_main,
            args=(self._factory, task_r, event_w, inherited))
        process.start()
        _quiet_close(task_r)
        _quiet_close(event_w)
        return process, task_w, event_r

    def _spawn_ready(self):
        """Start a worker and wait until its factory has returned."""
        process, task_fd, event_fd = self._spawn()
        codec = _FrameCodec()
        try:
            while True:
                readable, _, _ = select.select([event_fd, process.sentinel], [], [])
                if event_fd in readable:
                    chunk = os.read(event_fd, 4096)
                    if not chunk:
                        raise RuntimeError('probe worker exited before ready')
                    for message in codec.feed(chunk):
                        if message[0] == 'ready':
                            parent = ipaddress.IPv6Network(message[1])
                            length = message[2]
                            if type(length) is not int:
                                raise RuntimeError('probe worker reported a bad length')
                            return _Worker(process, task_fd, event_fd,
                                           self._generation), parent, length
                elif process.sentinel in readable:
                    process.join(5)
                    raise RuntimeError('probe worker exited before ready')
        except BaseException:
            self._discard(process, task_fd, event_fd)
            raise

    @staticmethod
    def _discard(process, task_fd, event_fd):
        try:
            if process.is_alive():
                process.terminate()
            process.join(10)
            if process.is_alive():
                process.kill()
                process.join(5)
        except Exception:
            pass
        _quiet_close(task_fd)
        _quiet_close(event_fd)

    def _monitor_loop(self):
        while not self._stop:
            with self._lock:
                worker = self._worker
            if worker is None or worker.exited:
                time.sleep(_POLL_TIMEOUT)
                continue
            try:
                readable, _, _ = select.select(
                    [worker.event_fd, worker.sentinel], [], [], _POLL_TIMEOUT)
            except (OSError, ValueError):
                readable = [worker.sentinel]
            if worker.event_fd in readable:
                try:
                    chunk = os.read(worker.event_fd, 4096)
                except OSError:
                    chunk = b''
                if chunk:
                    self._apply_events(worker, chunk)
                else:
                    self._worker_died(worker)
                continue
            if worker.sentinel in readable:
                self._drain_worker(worker)
                self._worker_died(worker)

    def _apply_events(self, worker, chunk):
        for message in worker.codec.feed(chunk):
            self._on_worker_event(worker, message)

    def _drain_worker(self, worker):
        """Read every message still buffered before declaring the worker dead.

        A worker may commit a claim and exit before its reply is observed;
        the committed claim still counts and the relay may send the request.
        """
        try:
            os.set_blocking(worker.event_fd, False)
        except OSError:
            return
        while True:
            try:
                chunk = os.read(worker.event_fd, 4096)
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break
            if not chunk:
                break
            self._apply_events(worker, chunk)

    def _on_worker_event(self, worker, message):
        kind = message[0]
        if kind == 'ready':
            return
        generation, request_id = message[1], message[2]
        if worker.exited or generation != worker.generation:
            return
        with self._lock:
            probe = self._pending.get(request_id)
            release_orphan = False
            if kind == 'claim_ok':
                if probe is not None and not probe.claimed \
                        and probe.error is None:
                    probe.claimed = True
                    probe.port = message[5]
                    probe.claim_generation = generation
                elif probe is None:
                    # The caller already gave up, but the worker still
                    # committed the claim; release it promptly.
                    release_orphan = True
            elif kind == 'claim_error':
                if probe is not None and not probe.claimed and probe.error is None:
                    probe.error = (message[3], message[4])
            elif kind == 'release_ack':
                if probe is not None:
                    probe.release_done = True
            self._dispatched.discard((generation, kind, request_id))
            if release_orphan:
                self._queue.append(('release', request_id))
            self._cond.notify_all()

    def _worker_died(self, worker):
        if worker.exited:
            return
        try:
            worker.process.join(5)
            if worker.process.is_alive():  # pragma: no cover - defensive
                worker.process.kill()
                worker.process.join(5)
        except Exception:
            pass
        worker.exited = True
        _quiet_close(worker.task_fd)
        _quiet_close(worker.event_fd)
        with self._lock:
            if self._worker is worker:
                self._worker = None
            # Qualifications that never produced a claim result and releases
            # that never produced an acknowledgement are retried with the
            # replacement.  An already-sent probe keeps waiting on the relay's
            # reply socket and needs no new qualification or re-send.
            retry = deque()
            for task in self._queue:
                if task[0] == 'claim' and task[1] not in self._pending:
                    continue  # the caller has already stopped waiting
                retry.append(task)
            self._queue.clear()
            for (generation, kind, request_id) in list(self._dispatched):
                if generation != worker.generation:
                    continue
                probe = self._pending.get(request_id)
                if kind == 'claim':
                    if probe is not None and not probe.claimed and probe.error is None:
                        retry.append(('claim', request_id, probe.destination,
                                      probe.deadline, self._owner_pid,
                                      probe.round_id))
                elif kind == 'release':
                    if probe is not None and not probe.release_done:
                        retry.append(('release', request_id))
                self._dispatched.discard((generation, kind, request_id))
            self._queue.extend(retry)
            self._cond.notify_all()
        if self._stop:
            return
        # Bring a replacement online off the lock; status() and admissions
        # stay responsive and new sites do not wait for an older site.
        try:
            replacement, parent, length = self._spawn_ready()
        except BaseException:
            return
        with self._lock:
            if (parent, length) != (self._parent, self._length):
                replacement.exited = True
                self._discard(replacement.process, replacement.task_fd,
                              replacement.event_fd)
                return
            self._generation += 1
            replacement.generation = self._generation
            self._worker = replacement
            self._cond.notify_all()
        self._drain_queue()

    def _running_worker(self):
        worker = self._worker
        if worker is None or worker.exited:
            return None
        return worker

    def _send_task(self, task):
        kind = task[0]
        request_id = task[1]
        with self._lock:
            worker = self._running_worker()
            if worker is None:
                return False
            generation = self._generation
            payload = (kind, generation, *task[1:])
            try:
                _write_all(worker.task_fd, _encode(payload))
            except OSError:
                return False
            self._dispatched.add((generation, kind, request_id))
            return True

    def _drain_queue(self):
        while True:
            with self._lock:
                if self._running_worker() is None:
                    return
                task = None
                while self._queue:
                    candidate = self._queue.popleft()
                    if candidate[0] == 'claim' and candidate[1] not in self._pending:
                        continue  # the caller already gave up
                    task = candidate
                    break
                if task is None:
                    return
            if not self._send_task(task):
                with self._lock:
                    self._queue.appendleft(task)
                return

    def _enqueue(self, task):
        with self._lock:
            self._queue.append(task)
            running = self._running_worker() is not None
        if running:
            self._drain_queue()

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    def status(self):
        """A snapshot containing the serving worker PID (or ``None``).

        Reading it waits for neither a worker replacement nor a probe answer.
        """
        with self._lock:
            worker = self._worker
            if worker is None or worker.exited:
                return {'worker_pid': None}
            return {'worker_pid': worker.pid}

    def _sendto(self, sock, data, endpoint):
        """Actual request send.  A caller-side double may pause here."""
        return sock.sendto(data, endpoint)

    def probe(self, destination, payload, *, timeout=10.0):
        """Send one probe to ``destination`` and return the site's measurement."""
        if isinstance(destination, int) and not isinstance(destination, bool):
            # An integer is not a valid textual IPv6 address; refuse it
            # explicitly rather than letting IPv6Address coerce it.
            raise ValueError('destination must be an IPv6 address')
        try:
            parsed = ipaddress.IPv6Address(destination)
        except (ValueError, TypeError) as exc:
            raise ValueError('destination must be an IPv6 address') from exc
        if not isinstance(payload, bytes) or not 1 <= len(payload) <= _MAX_PAYLOAD:
            raise ValueError('payload must be 1 to 1200 bytes')
        if type(timeout) not in (int, float) or isinstance(timeout, bool) \
                or not math.isfinite(timeout) or not 0 < timeout <= _MAX_TIMEOUT:
            raise ValueError('timeout must be a finite number of seconds in (0, 30]')

        deadline = time.monotonic() + float(timeout)
        # Each probe gets its own reply socket, so a late answer for a timed
        # out probe can never be read by a later probe's socket.
        reply = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            reply.bind(('127.0.0.1', 0))
            reply.settimeout(_POLL_TIMEOUT)
        except OSError:
            reply.close()
            raise
        frame_id = secrets.token_bytes(_REQUEST_ID)
        request_id = secrets.token_hex(_REQUEST_ID)

        with self._lock:
            if self._closing or self._closed:
                reply.close()
                raise RuntimeError('relay is closed')
            if len(self._pending) >= self._max_active:
                reply.close()
                raise ProbeBusy('probe concurrency limit reached')
            if self._started >= _MAX_ROUND:
                reply.close()
                raise ProbeBusy('probe round admission limit reached')
            self._started += 1
            probe = _Probe(request_id, frame_id, str(parsed), payload,
                           deadline, self._round_id)
            probe.reply = reply
            self._pending[request_id] = probe
        self._enqueue(('claim', request_id, probe.destination, deadline,
                       self._owner_pid, probe.round_id))

        try:
            return self._finish(probe)
        finally:
            with self._lock:
                self._pending.pop(request_id, None)
                self._dispatched.discard((probe.claim_generation, 'claim',
                                          request_id))
                self._cond.notify_all()
            reply.close()

    def _finish(self, probe):
        # 1) Wait for qualification; a definite NoRoute may return early.
        while True:
            with self._lock:
                if probe.error is not None:
                    kind, message = probe.error
                    if kind == 'NoRoute':
                        raise NoRoute(probe.destination)
                    if kind == 'Closed':
                        raise RuntimeError(message or 'relay closed while waiting')
                    raise ProbeTimeout(message or 'probe qualification failed')
                if probe.claimed:
                    break
                remaining = probe.deadline - time.monotonic()
                if remaining <= 0:
                    self._release(probe, wait=True, timeout=0.5)
                    raise ProbeTimeout('probe deadline passed during qualification')
                self._cond.wait(remaining)

        if time.monotonic() >= probe.deadline:
            self._release(probe, wait=True, timeout=0.5)
            raise ProbeTimeout('probe deadline passed before sending')

        # 2) Exchange through this probe's own reply socket.  No SQLite lock
        # is held here.
        try:
            self._sendto(probe.reply,
                         _request_frame(probe.frame_id, probe.payload),
                         ('127.0.0.1', probe.port))
        except OSError:
            # The datagram was not handed to the kernel; report the local
            # socket error unchanged and release the occupancy.
            self._release(probe, wait=True, timeout=0.5)
            raise

        # 3) Wait for the measurement within the original deadline.  Only
        # this probe's own socket is read, so a late answer can never reach a
        # different probe.
        while True:
            with self._lock:
                if probe.result is not None:
                    break
                if self._closing:
                    self._release(probe, wait=False)
                    raise RuntimeError('relay closed while waiting')
                remaining = probe.deadline - time.monotonic()
                if remaining <= 0:
                    break
            try:
                probe.reply.settimeout(min(remaining, _POLL_TIMEOUT))
                datagram, _address = probe.reply.recvfrom(_READ_CHUNK)
            except socket.timeout:
                continue
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                raise ProbeTimeout('probe reply socket closed while waiting')
            parsed = _parse_reply(datagram)
            if parsed is None:
                continue
            frame_id, result = parsed
            with self._lock:
                if frame_id != probe.frame_id or probe.result is not None:
                    continue
                probe.result = result
                break
        with self._lock:
            if probe.result is None:
                timed_out = True
            else:
                timed_out = False
                result = probe.result
        if timed_out:
            # Release the occupancy before returning the timeout so the
            # expired slot is immediately assignable to another tenant.  A
            # worker already handling the release acknowledges it fast; if a
            # replacement is mid-flight the row's own passed deadline lets the
            # next acquire or claim reap it.
            self._release(probe, wait=True, timeout=0.5)
            raise ProbeTimeout('probe deadline passed while waiting')
        self._release(probe, wait=True)
        return result

    def _release(self, probe, *, wait, timeout=None):
        """Ask the worker to delete this probe's occupancy row."""
        with self._lock:
            probe.release_done = False
            self._queue.append(('release', probe.request_id))
            running = self._running_worker() is not None
        if running:
            self._drain_queue()
        if not wait:
            return
        budget = self._ACK_TIMEOUT if timeout is None else timeout
        deadline = time.monotonic() + budget
        with self._lock:
            while not probe.release_done:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                self._cond.wait(remaining)

    def close(self):
        """Reap the worker, stop the threads and release the reply socket."""
        if threading.current_thread() is self._monitor:
            raise RuntimeError('close must not run on a relay thread')
        with self._lock:
            if self._closed:
                return
            if self._closing:
                while not self._closed:
                    self._cond.wait()
                return
            self._closing = True
            self._cond.notify_all()
        self._stop = True
        self._monitor.join()
        with self._lock:
            worker = self._worker
            self._worker = None
        if worker is not None and not worker.exited:
            worker.exited = True
            self._discard(worker.process, worker.task_fd, worker.event_fd)
        with self._lock:
            # Any still-waiting call sees the relay as closed.
            self._closing = True
            for probe in self._pending.values():
                if probe.result is None and probe.error is None:
                    probe.error = ('Closed', 'relay closed while waiting')
            self._cond.notify_all()
            self._closed = True
            self._cond.notify_all()
