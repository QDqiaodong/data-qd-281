"""Minimal runnable example for udp_probe.ProbeSite and udp_probe.ProbeRelay.

Real loopback sites, a real SQLite pool and a real forked qualification
worker.  Run from the project directory:

    python3 -B probe_demo.py
"""
import socket
import tempfile
import time
from pathlib import Path

from delegation import Delegator, NoRoute
from udp_probe import ProbeRelay, ProbeSite, ProbeTimeout

PARENT = '2001:db8::/46'
LENGTH = 48


def main():
    now = [1000]
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / 'pool.db'
        pool = Delegator(db, PARENT, LENGTH, lambda: now[0])

        def bind(tenant):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            pool.acquire(tenant, sock.getsockname()[1], 300)
            return sock

        office_socket = bind('office')
        branch_socket = bind('branch')

        def office_handle(payload):
            if payload == b'slow':
                time.sleep(1.0)          # measured after the caller's deadline
            return b'office:' + payload

        site_office = ProbeSite(office_socket, office_handle)
        site_branch = ProbeSite(branch_socket, lambda payload: b'branch:' + payload)

        def factory():
            return Delegator(db, PARENT, LENGTH, lambda: now[0])

        relay = ProbeRelay(factory, max_active=4)
        print('worker:', relay.status()['worker_pid'])
        print(relay.probe('2001:db8::1', b'measure'))
        print(relay.probe('2001:db8:1::1', b'measure'))

        try:
            relay.probe('2001:db8::1', b'slow', timeout=0.3)
        except ProbeTimeout:
            print('timed out')

        try:
            relay.probe('2001:db9::1', b'x')
        except NoRoute:
            print('no route')

        relay.close()
        site_office.close()
        site_branch.close()


if __name__ == '__main__':
    main()
