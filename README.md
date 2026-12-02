# Lease-backed IPv6 prefix delegation

`Delegator.acquire` delegates equal-size IPv6 child networks from a fixed parent. An active lease reserves its slot. Renewal requires the same tenant and lease token. A renewal that keeps the same port always completes, even while sends to that prefix are in flight. A renewal that changes the port raises `RouteBusy` while an old send still occupies the prefix; the old port and expiry stay in place, and the same call can be retried once the send returns. Expiration withdraws the route and frees the slot for reassignment once no send occupies it. A token from a previous allocation cannot renew it.

`Delegator.forward` sends a payload to a real loopback UDP receiver using the active lease for a destination IPv6 address. It raises `NoRoute` if the destination has no lease whose `expires` is still in the future at qualification time. Once qualified, the send is bound to the port selected at that moment and completes even if the lease expires before the socket call runs; the system never resends data whose result is unknown. A successful send reports bytes accepted by the local socket. Delivery guarantees are those of UDP.

Each qualified send records its slot, token, port and process id in a `sends` table and clears the record when the socket call returns, including after a send error. SQLite writer transactions are short and never cover the UDP call, so a send that hangs blocks only its own prefix: other sites keep allocating, renewing and delivering. A prefix with an in-flight send cannot be reassigned, and a reopened database reclaims it once the sending process is confirmed dead (processes are stopped during upgrades, so no live sender is ever reaped early). Databases created by older versions open directly: the new tables are created alongside the existing pool configuration, leases, ports and token identities, and WAL journaling is enabled on first open.

Maintenance windows reserve aligned two-prefix blocks ahead of time through `schedule_windows` and publish their two leases atomically with `activate_window`. Window admission, ordinary allocation, renewal and activation run one shared feasibility judgement inside the same short writer transaction, so concurrent trusted processes can never commit two separately plausible changes that together break a promise. Window rows and their leases are removed once the window horizon has passed, making their ids and site tenants reusable, while tokens issued earlier stay unrenewable.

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

## Maintenance windows: admission, activation and conflict handling

A maintenance window reserves an aligned block of two ordinary-length prefixes so two UDP receivers can be brought online together. Submit windows ahead of time with `schedule_windows`. Each request carries `id`, `start`, `end`, `prefix` (`None` lets the pool choose a movable block, or a canonical CIDR one bit shorter than an ordinary lease pins a fixed block) and two `(tenant, port)` sites ordered by slot. The batch is accepted only when every existing and new promise can be delivered at once; otherwise nothing is committed and the returned `WindowConflict` tells the caller to revise the request. Identity clashes (window id or site tenant already used by an open window) and the per-pool quotas (at most six movable and 32 fixed open windows) raise the same exception, while malformed requests raise `ValueError`.

Ordinary `acquire` shares the same capacity judgement: it picks the smallest free slot whose full lease still leaves every window deliverable, raises `NoPrefix` when no slot is physically free, and `WindowConflict` when free slots exist but each would break a promise. A renewal that would break a promise raises `WindowConflict` and keeps the old port and expiry; if an in-flight send also blocks the port change, `RouteBusy` keeps its original precedence.

At `activate_window(id)` the two ordinary-length leases are issued atomically (or the existing ones returned on a repeated call, even after reopening the database). A movable window takes the smallest currently deliverable block that keeps every other commitment feasible. If an in-flight send temporarily occupies every otherwise-feasible block, activation raises `RouteBusy` without publishing either route; the promise stays valid and the same call can simply be retried. `WindowNotReady` means the window is unknown, not yet open or already closed.

```python
import socket
import tempfile
from pathlib import Path

from delegation import Delegator, RouteBusy, WindowConflict, WindowNotReady

now = [1000]
with tempfile.TemporaryDirectory() as tmp:
    # /46 delegated at /48: four slots, i.e. two aligned two-slot blocks.
    pool = Delegator(Path(tmp) / 'windows.db', '2001:db8::/46', 48, lambda: now[0])
    sites = [('bridge-a', 6100), ('bridge-b', 6101)]

    # 1) Admission: None asks for a movable block chosen at activation.
    try:
        pool.schedule_windows([
            {'id': 'bridge', 'start': 1100, 'end': 1200,
             'prefix': None, 'sites': sites}])
    except WindowConflict:
        # Another open promise makes the batch undeliverable; reschedule it
        # for a later interval or free the conflicting leases. No partial
        # commitment was stored.
        raise

    # A long ordinary lease that would consume the only deliverable block is
    # refused with the promise intact; a short lease before the window is fine.
    try:
        pool.acquire('other', 6200, 500)
    except WindowConflict:
        pass
    pool.acquire('short', 6201, 50)          # expires at 1050, before 1100

    # 2) Activation inside the window interval.
    now[0] = 1100
    try:
        leases = pool.activate_window('bridge')
    except WindowNotReady:
        raise                                  # unknown id, too early or too late
    except RouteBusy:
        # An in-flight send still occupies every feasible block; the promise
        # is untouched, so retry once that send returns.
        leases = pool.activate_window('bridge')
    assert len(leases) == 2 and all(lease.expires == 1200 for lease in leases)

    # Repeating activation returns the same two tokens, also after a reopen.
    assert [lease.token for lease in pool.activate_window('bridge')] == \
           [lease.token for lease in leases]

    # 3) Delivery uses the existing forward() against real loopback receivers.
    with socket.socket(type=socket.SOCK_DGRAM) as receiver:
        receiver.bind(('127.0.0.1', 6100))
        pool.forward(leases[0].prefix.network_address + 1, b'hello')
        assert receiver.recv(64) == b'hello'
```

Promises, window leases and ordinary leases all live in the same SQLite database and survive a process restart; reopening it reaps sends whose owning process is gone and drops windows and leases whose horizon has passed, after which their ids and site tenants may be reused.

## Managed storage: adopting a pool and relocating its data directory

A pool normally opens through the single database path passed to the constructor. To move that database between two local data directories while the pool keeps issuing prefixes, admitting windows and delivering UDP, construct the pool with an additional keyword-only `control` path. The control file is a small fixed SQLite database that names the pool's current authoritative database; every managed process re-resolves that name on each writer turn, so a takeover takes effect without restarting or reconfiguring any business object.

First stop the old single-database callers, then adopt the database they left behind. The adoption adds a management marker and a change log to that file and creates the control entry. Once a database is managed it can only be opened through its control entry: pointing a plain constructor (or any other control entry) at one of its physical files raises `ManagedStorage`. An old, never-adopted database still opens directly.

```python
import tempfile
from pathlib import Path

from delegation import Delegator, ManagedStorage, StorageBusy

with tempfile.TemporaryDirectory() as old, tempfile.TemporaryDirectory() as new:
    source = Path(old) / 'pool.db'
    control = Path(old) / 'control.db'
    target = Path(new) / 'pool.db'

    # A pool created with the old single-database interface.
    pool = Delegator(source, '2001:db8::/46', 48, lambda: 100)
    lease = pool.acquire('office', 5000, 60)

    # Adopt it.  After this, the positional path is only the original database
    # used to build the entry; later constructions ignore it and follow control.
    managed = Delegator(source, '2001:db8::/46', 48, lambda: 100,
                        control=control)
    try:
        Delegator(source, '2001:db8::/46', 48, lambda: 100)   # direct open
    except ManagedStorage:
        pass  # a managed physical file must go through its control entry

    # Business keeps running while the candidate is built and caught up.
    result = managed.relocate(target)
    assert result == str(target) == managed.storage_path()

    # The old directory can now be unmounted; existing and reopened objects
    # already use the target.  The original lease token stays valid.
    reopened = Delegator(source, '2001:db8::/46', 48, lambda: 100,
                         control=control)
    assert reopened.storage_path() == str(target)
    reopened.acquire('office', 5001, 60, token=lease.token)
```

### Recognizing `StorageBusy` and retrying

Only one relocation runs per pool at a time, and the candidate must accept a write transaction for the final, tiny catch-up. If another relocation is already running, or a separate process holds a write transaction on the candidate, `relocate` raises `StorageBusy` within two seconds without making other processes wait: they keep leasing and forwarding on the current database. The source stays authoritative and every commit already made on it remains in force. Retry the same target; the prepared candidate is reused and only the rows that changed while it was staged are copied. A retry against the database already in authority simply reports the current path.

```python
while True:
    try:
        new_path = managed.relocate(target)
        break
    except StorageBusy:
        time.sleep(0.05)   # another relocation, or a candidate write lock
```

Bad target types, relative or symlinked paths, and an unrelated existing file raise `ValueError`; a foreign pool's managed file raises `ManagedStorage`. Calling `relocate` on a pool that was never constructed with a `control` entry also raises `ValueError`.

### When the old directory can be unmounted, and what to do on an unknown result

`relocate` returns only after the target is authoritative for every process using the control entry. Until that return (or a `StorageBusy`/other error), keep the old data directory mounted: the source database is still serving. After a successful return the source directory is no longer needed and may be moved away or unmounted; in-flight UDP sends finish on their already-selected loopback ports and release their occupancy through the new database, so they never require the source directory to remain reachable.

If the calling process dies or the result of a `relocate` call is otherwise unknown, do not guess from the local return value. Open the pool through the same control entry and ask for the authoritative path; then retry against that path. The retry is idempotent: if the authority flip already happened it finalizes the entry and reports the target, otherwise it continues or restarts the takeover using the pool's single retained candidate.

```python
pool = Delegator(source, '2001:db8::/46', 48, lambda: 100, control=control)
current = pool.storage_path()                 # where authority is right now
pool.relocate(Path(current))                  # safe no-op once already there
```

### Observation points

`relocate(target, observe=callback)` optionally calls `observe('staged')` once the target candidate holds a consistent committed snapshot but before it is authorized, and `observe('published')` once the target already serves requests, even though the call has not yet returned. Neither callback holds a lock that can block business: while a `staged` callback is paused, other callers continue to commit on the old database, and those commits are caught up before authority moves. Tokens, expiries, ports, the two leases of each maintenance window, unactivated window promises and the AUTOINCREMENT token sequence all carry across unchanged, so an expired token stays stale after the move.

