# Lease-backed IPv6 prefix delegation

`Delegator.acquire` delegates equal-size IPv6 child networks from a fixed parent. An active lease reserves its slot. Renewal requires the same tenant and lease token. A renewal that keeps the same port always completes, even while sends to that prefix are in flight. A renewal that changes the port raises `RouteBusy` while an old send still occupies the prefix; the old port and expiry stay in place, and the same call can be retried once the send returns. Expiration withdraws the route and frees the slot for reassignment once no send occupies it. A token from a previous allocation cannot renew it.

`Delegator.forward` sends a payload to a real loopback UDP receiver using the active lease for a destination IPv6 address. It raises `NoRoute` if the destination has no lease whose `expires` is still in the future at qualification time. Once qualified, the send is bound to the port selected at that moment and completes even if the lease expires before the socket call runs; the system never resends data whose result is unknown. A successful send reports bytes accepted by the local socket. Delivery guarantees are those of UDP.

Each qualified send records its slot, token, port and process id in a `sends` table and clears the record when the socket call returns, including after a send error. SQLite writer transactions are short and never cover the UDP call, so a send that hangs blocks only its own prefix: other sites keep allocating, renewing and delivering. A prefix with an in-flight send cannot be reassigned, and a reopened database reclaims it once the sending process is confirmed dead (processes are stopped during upgrades, so no live sender is ever reaped early). Databases created by older versions open directly: the new table is created alongside the existing pool configuration, leases, ports and token identities, and WAL journaling is enabled on first open.

The application supplies a shared nondecreasing integer clock in seconds and uses trusted tenant IDs and loopback endpoints. The pool is limited to 4,096 slots and each pool supports at most 64 concurrent `forward` calls. This is a local application data plane. It uses no kernel route changes or DHCP messages. The demo uses synthetic addresses from `2001:db8::/32`, two loopback receivers and a temporary database.

Python 3.9+ and its standard library. No packages to install.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

```text
before=b'old-site' full=True withdrawn=True stale_lease_rejected=True after=b'new-site'
```

## Minimal example: retry `RouteBusy` and transient `NoPrefix`

`RouteBusy` means the prefix is healthy but an old send still holds it; retry the port change later. `NoPrefix` means every slot is currently leased or occupied; rechecking later may find one freed by expiry or a finished send. Save the returned token; only that token (plus the original tenant) can renew the lease. This example runs standalone against a temporary database:

```python
import tempfile
import time
from pathlib import Path

from delegation import Delegator, NoPrefix, RouteBusy

now = [1000]
with tempfile.TemporaryDirectory() as tmp:
    pool = Delegator(Path(tmp) / 'pool.db', '2001:db8::/46', 48, lambda: now[0])

    def allocate_with_retry(tenant, port, ttl):
        while True:
            try:
                return pool.acquire(tenant, port, ttl)
            except NoPrefix:
                now[0] += 1  # every slot is leased or held by an in-flight send

    def repoint_with_retry(tenant, token, new_port, ttl):
        while True:
            try:
                # Same tenant and token; the port change commits once no old
                # send is still using the prefix.
                return pool.acquire(tenant, new_port, ttl, token=token)
            except RouteBusy:
                time.sleep(0.01)  # old port and expiry remain valid meanwhile

    lease = allocate_with_retry('acme', 5000, 60)
    # A same-port renewal never raises RouteBusy, even with sends in flight.
    pool.acquire('acme', 5000, 60, token=lease.token)
    moved = repoint_with_retry('acme', lease.token, 5001, 60)
    assert moved.token == lease.token and moved.prefix == lease.prefix
```
