"""Minimal runnable example for edge_routes.EdgePublisher.

A tiny in-process device double stands in for the real two-bank edge device;
the UDP receivers are real loopback sockets and the pool is a temporary
SQLite database.  Run from the project directory:

    python3 -B edge_demo.py
"""
import ipaddress
import socket
import tempfile
from pathlib import Path

from delegation import Delegator
from edge_routes import EdgePublisher, StaleEdgeRoute


class DemoDevice:
    """Minimal device contract: capacity, read/lookup and single-row ops."""

    capacity = 8  # hard total rows: both banks plus the public row

    def __init__(self):
        self.selected = 'a'
        self.banks = {'a': {}, 'b': {}}
        # Public row lives outside the managed region and is never modified.
        self.public = [('2001:db9::/64', True)]

    def read(self):
        rows = [(None, prefix, allow) for prefix, allow in self.public]
        for bank in ('a', 'b'):
            rows.extend((bank, prefix, allow)
                        for prefix, allow in self.banks[bank].items())
        return self.selected, rows

    def lookup(self, destination):
        addr = ipaddress.IPv6Address(destination)
        best = None  # (prefix length, allow) of the longest match
        candidates = list(self.public)
        candidates.extend(self.banks[self.selected].items())
        for prefix, allow in candidates:
            network = ipaddress.IPv6Network(prefix, strict=False)
            if addr in network and (best is None
                                    or network.prefixlen > best[0]):
                best = (network.prefixlen, allow)
        return bool(best[1]) if best is not None else False

    def put(self, bank, prefix, allow):
        self.banks[bank][prefix] = allow          # one add-or-change

    def erase(self, bank, prefix):
        self.banks[bank].pop(prefix, None)       # one removal

    def select(self, bank):
        self.selected = bank                      # one bank selection


def main():
    now = [1000]
    with tempfile.TemporaryDirectory() as tmp:
        pool = Delegator(Path(tmp) / 'pool.db',
                          '2001:db8::/45', 48, lambda: now[0])  # 8 slots

        with socket.socket(type=socket.SOCK_DGRAM) as recv0, \
                socket.socket(type=socket.SOCK_DGRAM) as recv1:
            recv0.bind(('127.0.0.1', 0))
            recv1.bind(('127.0.0.1', 0))
            recv0.settimeout(2)
            recv1.settimeout(2)
            port0 = recv0.getsockname()[1]
            port1 = recv1.getsockname()[1]

            # Two ordinary leases on slots 0 and 1.
            lease0 = pool.acquire('site-a', port0, 300)
            lease1 = pool.acquire('site-b', port1, 300)

            device = DemoDevice()
            # The already-configured old bank serves the aligned pair with
            # one aggregate allow rule.  ``installed`` names the identities
            # that were previously published for this region.
            device.banks['a']['2001:db8::/47'] = True
            edge = EdgePublisher(
                pool, '2001:db8::/45', device,
                installed=[(str(lease0.prefix), 'ordinary', lease0.token),
                           (str(lease1.prefix), 'ordinary', lease1.token)])

            # Edge forwarding consults the real device lookup and fences the
            # claim with the published (kind, token) identity.
            edge.forward('2001:db8::1', b'hello-slot0')
            edge.forward('2001:db8:1::1', b'hello-slot1')
            print('slot0 received:', recv0.recv(64))
            print('slot1 received:', recv1.recv(64))

            # A sampled image drives a convergence publish; the device ends
            # with the precise rules for exactly the image's slot set and
            # the unselected bank is empty.
            image = edge.snapshot()
            edge.publish(image)
            print('selected bank:', device.read()[0],
                  'rules:', device.banks[device.read()[0]])

            # Time passes: both leases expire.  The device rule still hits,
            # but the kind+token claim no longer matches a live lease, so
            # StaleEdgeRoute is raised and nothing is sent.
            now[0] = 1400
            try:
                edge.forward('2001:db8::1', b'late-packet')
            except StaleEdgeRoute as exc:
                print('stale fenced:', type(exc).__name__)


if __name__ == '__main__':
    main()
