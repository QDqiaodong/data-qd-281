import socket
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator, NoPrefix, NoRoute, StaleLease


def exercise(path):
    now = [10]
    with socket.socket(type=socket.SOCK_DGRAM) as first, socket.socket(type=socket.SOCK_DGRAM) as second:
        for site in (first, second):
            site.bind(('127.0.0.1', 0))
            site.settimeout(1)
        a, b = first.getsockname()[1], second.getsockname()[1]
        pool = Delegator(path, '2001:db8::/64', 64, lambda: now[0])
        legacy = pool.acquire('old', a, 4)
        destination = '2001:db8::10'
        pool.forward(destination, b'old-site')
        received = first.recv(64)
        try:
            pool.acquire('new', b, 6)
        except NoPrefix:
            full = True
        else:
            full = False
        now[0] = 14
        reopened = Delegator(path, '2001:db8::/64', 64, lambda: now[0])
        try:
            reopened.forward(destination, b'expired')
        except NoRoute:
            withdrawn = True
        else:
            withdrawn = False
        new = reopened.acquire('new', b, 6)
        assert new.prefix == legacy.prefix and new.token != legacy.token
        try:
            reopened.acquire('old', a, 15, token=legacy.token)
        except StaleLease:
            fenced = True
        else:
            fenced = False
        reopened.forward(destination, b'new-site')
        return received, full, withdrawn, fenced, second.recv(64)


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        result = exercise(Path(tmp) / 'pool.db')
        assert result == (b'old-site', True, True, True, b'new-site'), result
        print('before=%r full=%s withdrawn=%s stale_lease_rejected=%s after=%r' % result)
