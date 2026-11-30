# Lease-backed IPv6 prefix delegation

`Delegator.acquire` delegates equal-size IPv6 child networks from a fixed parent. An active lease reserves its slot. Renewal requires the same tenant and lease token, and can repoint the same prefix to a different site port. Expiration withdraws the route and frees the slot for reassignment. A token from a previous allocation cannot renew it. SQLite persists the pool configuration and active allocations across reopen.

`Delegator.forward` sends a payload to a real loopback UDP receiver using the active lease for a destination IPv6 address. It raises `NoRoute` if the destination has no active lease. Allocation changes and outgoing sends use the same SQLite writer lock to serialize the lookup and send with respect to renewal or reassignment. A successful send reports bytes accepted by the local socket. Delivery guarantees are those of UDP.

The application supplies a shared nondecreasing integer clock in seconds and uses trusted tenant IDs and loopback endpoints. The pool is limited to 4,096 slots. This is a local application data plane. It uses no kernel route changes or DHCP messages. The demo uses synthetic addresses from `2001:db8::/32`, two loopback receivers and a temporary database.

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
