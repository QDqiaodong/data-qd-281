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


## Edge publishing: `edge_routes.EdgePublisher`

A finite-table edge device sits in front of the pool: it holds two rule banks `a` and `b`, only one of which participates in lookup, plus immutable public rows outside the managed region. `EdgePublisher(pool, region, device, *, installed=())` publishes a snapshot-shaped image of the pool's active leases onto that device and fences forwarding against identity reuse. The new exceptions `StaleEdgeRoute`, `EdgeInterrupted` and `EdgeCapacity` are imported from `edge_routes`; the existing `NoRoute` is re-raised from `delegation`.

`region` is a canonical IPv6 CIDR inside the pool parent, aligned to pool slots and containing 1–4,096 complete slots (for a `/48` slot pool, an 8-slot region is e.g. `2001:db8::/45`). One publisher object manages exactly one region; parallel releases, controller restarts and third-party device edits are outside the supported model. `installed` is the identity tuple already published for the region when the operator attaches a configured device (`()` means the region has no routes yet). At attach the non-selected bank must be empty and every installed identity's slot must actually pass `device.lookup`; otherwise construction raises `ValueError` and touches nothing.

### Device contract

The injected device (an in-process double in tests, a real controller behind the same methods in production) exposes:

- `device.capacity` — hard total row limit, 1–4,096, counting **both banks and the public rows, including the unselected bank**.
- `device.read() -> (selected, rows)` where each row is `(bank, prefix, allow)` and public rows have `bank=None`.
- `device.lookup(canonical_ipv6_string) -> bool` — longest-prefix match over the selected bank plus the public rows; no match is deny. A more specific deny overrides a broader allow. Bank CIDRs are canonical, lie inside the region and are no longer than a slot prefix.
- `device.put(bank, prefix, allow)`, `device.erase(bank, prefix)`, `device.select(bank)` — each call changes exactly one row or the selected bank. A call that raises `OSError` may have applied completely or not at all; afterwards `read()` and `lookup()` report the real state.

The publisher plans a minimal precise allow/deny rule set for the image's slot set with a trie dynamic program (aggregate positive blocks and broad-allow-plus-specific-deny mixes are both considered), then migrates by preparing those rows in the currently unselected bank (writes there do not affect lookup), switching selection in one operation, and erasing the previous bank's residual rows. Common slots stay reachable throughout; slots in neither the old nor the target image never become reachable; target-new slots once opened are never withdrawn and old-only slots once revoked are never reopened. Every `publish` starts from `read()`, so a retry converges from reality instead of replaying assumed effects.

### Minimal runnable example

The following standalone script uses an in-process device and a real loopback UDP receiver; the same code is also runnable as `python3 -B edge_demo.py`:

```python
import ipaddress
import socket
import tempfile
from pathlib import Path

from delegation import Delegator
from edge_routes import EdgePublisher, StaleEdgeRoute


class Device:
    capacity = 8

    def __init__(self):
        self.selected = 'a'
        self.banks = {'a': {}, 'b': {}}
        self.public = [('2001:db9::/64', True)]  # outside the region

    def read(self):
        rows = [(None, p, a) for p, a in self.public]
        rows += [(b, p, a) for b in ('a', 'b')
                 for p, a in self.banks[b].items()]
        return self.selected, rows

    def lookup(self, destination):
        addr = ipaddress.IPv6Address(destination)
        best = None
        for prefix, allow in self.public + list(self.banks[self.selected].items()):
            net = ipaddress.IPv6Network(prefix, strict=False)
            if addr in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, allow)
        return bool(best[1]) if best else False

    def put(self, bank, prefix, allow):
        self.banks[bank][prefix] = allow

    def erase(self, bank, prefix):
        self.banks[bank].pop(prefix, None)

    def select(self, bank):
        self.selected = bank


now = [1000]
with tempfile.TemporaryDirectory() as tmp:
    pool = Delegator(Path(tmp) / 'pool.db', '2001:db8::/45', 48, lambda: now[0])
    with socket.socket(type=socket.SOCK_DGRAM) as recv:
        recv.bind(('127.0.0.1', 0))
        recv.settimeout(2)
        lease = pool.acquire('site-a', recv.getsockname()[1], 300)

        device = Device()
        device.banks['a']['2001:db8::/47'] = True  # one rule for slots 0-1
        edge = EdgePublisher(
            pool, '2001:db8::/45', device,
            installed=[('2001:db8::/48', 'ordinary', lease.token)])

        edge.forward('2001:db8::1', b'hello')     # device hit + identity claim
        assert recv.recv(64) == b'hello'

        image = edge.snapshot()                    # one consistent DB point
        edge.publish(image)                        # converges the device to image

        now[0] = 1400                              # lease has expired
        try:
            edge.forward('2001:db8::1', b'late')   # old device rule still hits
        except StaleEdgeRoute:
            pass                                   # nothing is sent to the site
        else:
            raise AssertionError('stale identity was not fenced')
```

`snapshot()` returns an immutable tuple of `(canonical_slot_prefix, kind, token)` sorted by prefix address, containing only `expires > now` published ordinary and window leases from the pool's current authoritative database; unactivated window promises never appear, and a managed pool follows its control entry after a relocation. `publish(image)` accepts any sequence of at most 4,096 such items (a snapshot, or an image whose entries have since gone stale); malformed region/image data raises `ValueError` before any device call and returns `None` on success.

### Insufficient device margin: `EdgeCapacity`

Before issuing a mutation the publisher checks the migration peak — public rows plus the current selected bank plus the target rule set being prepared in the other bank — against `device.capacity`. If the guaranteed swap cannot fit, it raises `EdgeCapacity` **before the first `put`/`erase`/`select`**, so the device keeps the current image and no change is executed. A compact precise representation matters here: for a 16-slot region whose target is slots `0–6` and `12–13`, four positive CIDR rows (or a whole-region allow plus four exception rows) need five writable rows alongside the old route, while the mix `allow 2001:db8::/45`, `deny 2001:db8:7::/48`, `allow 2001:db8:c::/47` is only three rows and fits a five-row device (one public row included). Handle `EdgeCapacity` by revising the target/rule plan or enlarging the device; the previous forwarding state remains intact.

```python
try:
    edge.publish(image)
except EdgeCapacity:
    current = device.read()          # unchanged; keep serving the old image
    ...                              # compact the representation or add rows
```

### Unknown command result: `EdgeInterrupted` and same-image retry

Any `OSError` from a device call is wrapped as `EdgeInterrupted`. The command may already have taken effect — the acceptance fault injects a lost reply exactly when the first new slot becomes reachable, and the command is left hung after its effect while forwarding proceeds. Retry the **same image**; do not switch images between attempts. The retry reads the actual state, keeps every change that already applied, completes only the missing edits and cleans residual rows from the unselected bank, so operation counts stay within the compact-expansion budget (`log2(N) + 1` changes for the power-of-two `N`-slot expansion).

```python
while True:
    try:
        edge.publish(image)
        break
    except EdgeInterrupted:
        selected, rows = device.read()   # observe real convergence if desired
        continue                        # idempotent retry of the same image
```

Already-effective target-only routes keep working even before the retry succeeds: `forward` qualifies a slot opened by an interrupted/in-flight publish with that image's target identity, while shared slots keep the previous identity until the publish converges. A first command lost *before* execution is likewise handled: the retry simply performs the whole plan.

### How a stale snapshot changes forwarding

`EdgePublisher.forward(destination, payload)` first maps the address to its region slot and consults the **real** `device.lookup`; a destination outside the region or a lookup miss raises the existing `NoRoute`. It then resolves the slot's published identity and performs **one** short writer transaction that checks all three facts together — the matching table for `kind` (`leases` for `ordinary`, `window_leases` for `window`), the numeric `token`, and `expires > now` — and inserts the `sends` occupancy row. A mismatch raises `StaleEdgeRoute` without any UDP send; matching is never reduced to the numeric ticket, so an expired `ordinary#1` and a live `window#1` on the same reused slot are distinct identities and the old packet cannot reach the new window site. The send then runs outside the database lock using the port captured by the claim (it still completes if the lease expires first), the `sends` row is deleted in a `finally` cleanup, and send errors release the occupancy exactly as in `Delegator.forward`. A send held just before the local UDP call therefore still makes a same-token port change raise `RouteBusy` until the send returns; the in-flight payload reaches only the originally claimed port, and a later repoint directs new payloads to the new port.

The edge scenarios are covered by `test_edge_routes.py` (managed-pool takeover with a reachability-based lost reply, the N=8/N=4096 compact expansion budgets, mixed allow/deny coverage, capacity refusal and the RouteBusy repoint path); the full suite runs with `python3 -B -m unittest`.
