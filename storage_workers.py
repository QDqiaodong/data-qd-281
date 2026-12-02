"""Standalone worker processes for the managed-storage acceptance tests.

Every worker is launched as its own interpreter through ``subprocess`` so it
inherits no SQLite file descriptors or WAL shared-memory state from the test
harness.  Workers communicate through files, loopback sockets and simple JSON
status files, and block on sentinel files for deterministic synchronization.
"""
import json
import os
import socket
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, os.environ['DELEGATION_PROJECT_DIR'])
from delegation import Delegator, RouteBusy, StorageBusy  # noqa: E402


def _wait_for(path, timeout=30):
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise RuntimeError(f'timed out waiting for {path}')
        time.sleep(0.01)


def _touch(path):
    Path(path).touch()


def _write_json(path, payload):
    tmp = f'{path}.tmp'
    with open(tmp, 'w') as handle:
        json.dump(payload, handle)
    os.replace(tmp, path)


def _read_json(path):
    _wait_for(path)
    with open(path) as handle:
        return json.load(handle)


# ----------------------------------------------------------------------
# Relocation worker
# ----------------------------------------------------------------------

def _read_io():
    """Return (rchar, wchar) for this process from /proc, or None off Linux."""
    try:
        with open('/proc/self/io') as handle:
            values = {}
            for line in handle:
                name, _, amount = line.partition(':')
                values[name.strip()] = int(amount.strip())
            return values['rchar'], values['wchar']
    except OSError:
        return None


def relocate(args):
    """Run a relocate() call, pausing at staged/published sentinels."""
    spec = json.loads(Path(args[0]).read_text())
    sync = spec['sync_dir']
    pool = Delegator(spec['source'], spec['parent'], spec['length'],
                     lambda: spec['clock'], control=spec['control'])
    stages = []
    io_start = None

    def observe(stage):
        nonlocal io_start
        stages.append(stage)
        _write_json(f'{sync}/stage.json', {'stage': stage, 'stages': stages})
        _touch(f'{sync}/{stage}_reached')
        if spec.get('die_at_published') and stage == 'published':
            # Exit before the call could return success; authority has already
            # moved, so this emulates a process kill at the published point.
            _write_json(f'{sync}/result.json',
                        {'ok': False, 'error': 'TerminatedAtPublished',
                         'stages': stages})
            os._exit(0)
        if spec.get('wait_for_releases', True):
            _wait_for(f'{sync}/{stage}_release')
        if spec.get('measure_io') and stage == 'staged':
            # Measured segment begins the instant the staged pause ends.
            io_start = _read_io()

    try:
        result = pool.relocate(spec['target'], observe=observe)
        payload = {'ok': True, 'path': result, 'stages': stages}
        if spec.get('measure_io') and io_start is not None:
            io_end = _read_io()
            payload['io'] = {
                'rchar_delta': io_end[0] - io_start[0],
                'wchar_delta': io_end[1] - io_start[1],
                'total': (io_end[0] - io_start[0]) + (io_end[1] - io_start[1]),
            }
        _write_json(f'{sync}/result.json', payload)
    except BaseException as exc:  # noqa: BLE001 - surfaced to the parent
        _write_json(f'{sync}/result.json',
                    {'ok': False, 'error': type(exc).__name__,
                     'message': str(exc), 'stages': stages})


# ----------------------------------------------------------------------
# Candidate write-lock holder
# ----------------------------------------------------------------------

def lock_candidate(args):
    """Hold an IMMEDIATE write transaction on the candidate database."""
    spec = json.loads(Path(args[0]).read_text())
    sync = spec['sync_dir']
    db = sqlite3.connect(spec['target'], timeout=30)
    db.execute('BEGIN IMMEDIATE')
    _touch(f'{sync}/lock_held')
    _wait_for(f'{sync}/lock_release')
    db.rollback()
    db.close()
    _touch(f'{sync}/lock_released')


# ----------------------------------------------------------------------
# Business worker
# ----------------------------------------------------------------------

def business(args):
    """Run one scripted business step against the managed control entry."""
    spec = json.loads(Path(args[0]).read_text())
    clock_value = spec.get('clock_override', spec['clock'])
    pool = Delegator(spec['source'], spec['parent'], spec['length'],
                     lambda: clock_value, control=spec['control'])
    step = spec['step']
    try:
        if step['op'] == 'renew':
            lease = pool.acquire(step['tenant'], step['port'], step['ttl'],
                                 token=step['token'])
            result = {'ok': True, 'token': lease.token,
                      'expires': lease.expires}
        elif step['op'] == 'acquire':
            lease = pool.acquire(step['tenant'], step['port'], step['ttl'])
            result = {'ok': True, 'token': lease.token,
                      'expires': lease.expires,
                      'prefix': str(lease.prefix)}
        elif step['op'] == 'schedule':
            ids = pool.schedule_windows(step['requests'])
            result = {'ok': True, 'ids': list(ids)}
        elif step['op'] == 'activate':
            leases = pool.activate_window(step['window_id'])
            result = {'ok': True,
                      'tokens': [lease.token for lease in leases],
                      'prefixes': [str(lease.prefix) for lease in leases],
                      'expires': [lease.expires for lease in leases]}
        elif step['op'] == 'renew_expect_busy':
            try:
                pool.acquire(step['tenant'], step['port'], step['ttl'],
                             token=step['token'])
            except RouteBusy:
                result = {'ok': True, 'route_busy': True}
            else:
                result = {'ok': False, 'error': 'RouteBusy not raised'}
        else:
            raise ValueError(f'unknown step {step["op"]}')
    except BaseException as exc:  # noqa: BLE001
        result = {'ok': False, 'error': type(exc).__name__, 'message': str(exc)}
    _write_json(spec['result_path'], result)


# ----------------------------------------------------------------------
# UDP forward worker with an explicit pre-send gate
# ----------------------------------------------------------------------

def forward(args):
    """Qualify and hold a forward() call just before the real sendto()."""
    spec = json.loads(Path(args[0]).read_text())
    sync = spec['sync_dir']
    clock_value = spec.get('clock_override', spec['clock'])
    pool = Delegator(spec['source'], spec['parent'], spec['length'],
                     lambda: clock_value, control=spec['control'])

    def hooked_send(sender, payload, endpoint):
        _touch(f'{sync}/send_qualified')
        _wait_for(f'{sync}/send_release')
        return sender.sendto(payload, endpoint)

    pool._sendto = hooked_send
    try:
        count = pool.forward(spec['destination'], spec['payload'].encode())
        _write_json(f'{sync}/forward_result.json', {'ok': True, 'bytes': count})
    except BaseException as exc:  # noqa: BLE001
        _write_json(f'{sync}/forward_result.json',
                    {'ok': False, 'error': type(exc).__name__,
                     'message': str(exc)})


def plain_forward(args):
    """One ordinary forward() with no gate, used for unaffected traffic."""
    spec = json.loads(Path(args[0]).read_text())
    pool = Delegator(spec['source'], spec['parent'], spec['length'],
                     lambda: spec['clock'], control=spec['control'])
    try:
        count = pool.forward(spec['destination'], spec['payload'].encode())
        _write_json(spec['result_path'], {'ok': True, 'bytes': count})
    except BaseException as exc:  # noqa: BLE001
        _write_json(spec['result_path'],
                    {'ok': False, 'error': type(exc).__name__,
                     'message': str(exc)})


def receiver_loop(args):
    """Bind a loopback UDP port and record every datagram it receives."""
    spec = json.loads(Path(args[0]).read_text())
    received = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', spec['port']))
    sock.settimeout(spec.get('timeout', 20))
    _touch(spec['ready_path'])
    deadline = time.monotonic() + spec.get('duration', 30)
    while time.monotonic() < deadline:
        try:
            data, _addr = sock.recvfrom(4096)
        except socket.timeout:
            break
        received.append(data.decode())
        _write_json(spec['result_path'], {'packets': received})
        if len(received) >= spec.get('max_packets', 100):
            break
    sock.close()
    _write_json(spec['result_path'], {'packets': received})


WORKERS = {
    'relocate': relocate,
    'lock_candidate': lock_candidate,
    'business': business,
    'forward': forward,
    'plain_forward': plain_forward,
    'receiver_loop': receiver_loop,
}


if __name__ == '__main__':
    WORKERS[sys.argv[1]](sys.argv[2:])
