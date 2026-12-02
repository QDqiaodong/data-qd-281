"""Edge route publishing for a finite-table IPv6 edge device.

An ``EdgePublisher`` owns one slot-aligned IPv6 region inside a
``Delegator`` pool.  Its job is to keep the two rule banks of an injected
edge device aligned with a *published image*: a tuple of
``(canonical_slot_prefix, kind, token)`` identities exactly like
``Delegator``'s active-lease snapshot.

The forwarding path is deliberately identity-fenced.  ``EdgePublisher.forward``
first asks the device what the real lookup decides, then claims the slot in
the pool's authoritative database in one short writer transaction that checks
all three identity facts at once -- lease kind (ordinary vs. window), numeric
token and ``expires > now`` -- and records the send occupancy.  A device rule
that still hits an older generation therefore can never deliver a packet to a
site that has since reused the slot: the stale ``(kind, token)`` no longer
matches a live lease and ``StaleEdgeRoute`` is raised without sending.

Device commands are single-row operations whose reply may be lost after the
command has already taken effect.  Every publish is therefore convergence
based: it reads the actual device state, computes a minimal precise
allow/deny rule set for the target slot set and migrates via the two-bank
swap (plus read-back reconciliation on retry).  An ``OSError`` from a device
call surfaces as ``EdgeInterrupted``; retrying the same image converges from
the real state and never withdraws a route that has already opened.

No database lock is held across the UDP send, and the send/occupancy/release
mechanics are the same ones ``Delegator.forward`` uses.
"""
import ipaddress
import os
import socket
import threading

from delegation import NoRoute


class StaleEdgeRoute(Exception):
    """The device still routes a slot to an identity the pool no longer has."""


class EdgeInterrupted(Exception):
    """A device command raised OSError; its effect is unknown or partial.

    Retry ``publish`` with the same image; the next attempt reads the actual
    device state and converges instead of assuming the failed call's outcome.
    """


class EdgeCapacity(Exception):
    """The planned rule migration cannot fit the device's hard row budget.

    Raised before any mutating device call, so the device is left untouched.
    """


_KINDS = ('ordinary', 'window')
_MAX_SLOTS = 4096


class EdgePublisher:
    def __init__(self, pool, region, device, *, installed=()):
        self.pool = pool
        self.device = device

        parent = pool.parent
        slot_length = pool.length
        self._slot_length = slot_length
        self._slot_size = 1 << (128 - slot_length)

        self._region = self._parse_region(region, parent, slot_length)
        self._region_text = str(self._region)
        self._base_global = (
            int(self._region.network_address) - int(parent.network_address)
        ) // self._slot_size
        self._nslots = 1 << (slot_length - self._region.prefixlen)
        if not 1 <= self._nslots <= _MAX_SLOTS:
            raise ValueError('edge region must contain 1 to 4096 slots')
        if self._base_global + self._nslots > len(pool.prefixes):
            raise ValueError('edge region lies outside the pool')
        self._slot_prefixes = tuple(
            str(pool.prefixes[self._base_global + i])
            for i in range(self._nslots))

        self._installed = self._validate_image(installed, what='installed')
        self._active = {}
        for prefix, kind, token in self._installed:
            self._active[self._slot_index_of_prefix(prefix)] = (kind, token)

        # Guards the identity maps only; it is never held across a device
        # call or a UDP send, so a publish stuck in a device command does
        # not block forwarding.
        self._state_lock = threading.Lock()
        # Publishes of one object are serialized; concurrent publishes are
        # outside the supported model (no parallel release orchestration).
        self._publish_lock = threading.Lock()
        # Identity map of the image currently being published (or left by
        # an interrupted attempt).  Target-only slots the device has already
        # opened are qualified with this identity even before publish returns.
        self._pending = None

        # Attach-time device reconciliation.  The unselected bank must be
        # empty and every previously published identity must still be
        # actually reachable through the device's real lookup.
        try:
            selected, rows = device.read()
        except OSError as exc:
            raise EdgeInterrupted('device read failed while attaching') from exc
        if selected not in ('a', 'b'):
            raise ValueError('device must select bank a or bank b')
        other = 'b' if selected == 'a' else 'a'
        if any(row[0] == other for row in rows):
            raise ValueError('the unselected device bank must be empty')
        for i, (kind, token) in self._active.items():
            probe = str(ipaddress.IPv6Address(
                int(self._region.network_address) + i * self._slot_size + 1))
            if not device.lookup(probe):
                raise ValueError(
                    f'device reachable set does not match installed identity '
                    f'{self._slot_prefixes[i]} {kind}#{token}')

    # ------------------------------------------------------------------
    # Validation and geometry
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_region(region, parent, slot_length):
        if isinstance(region, ipaddress.IPv6Network):
            network = region
        else:
            if not isinstance(region, str):
                raise ValueError('region must be a canonical IPv6 CIDR string')
            try:
                network = ipaddress.IPv6Network(region, strict=True)
            except ValueError as exc:
                raise ValueError('invalid edge region CIDR') from exc
            if str(network) != region:
                raise ValueError('edge region must be a canonical IPv6 CIDR')
        if network.version != 6:
            raise ValueError('edge region must be IPv6')
        if network.prefixlen > slot_length:
            raise ValueError('region cannot be more specific than a pool slot')
        try:
            if not network.subnet_of(parent):
                raise ValueError('edge region must lie inside the pool parent')
        except TypeError as exc:
            raise ValueError('edge region must be IPv6') from exc
        offset = int(network.network_address) - int(parent.network_address)
        if offset % (1 << (128 - slot_length)):
            raise ValueError('edge region must be aligned to pool slots')
        return network

    def _slot_index_of_prefix(self, prefix):
        """Region-relative slot index of an exact canonical slot prefix."""
        for i, text in enumerate(self._slot_prefixes):
            if text == prefix:
                return i
        raise ValueError(f'prefix {prefix!r} is not a slot of the region')

    def _validate_image(self, image, *, what='image'):
        if isinstance(image, (str, bytes, dict)) or not isinstance(
                image, (tuple, list)):
            raise ValueError(f'{what} must be a sequence of identity tuples')
        if len(image) > _MAX_SLOTS:
            raise ValueError(f'{what} contains more than {_MAX_SLOTS} items')
        seen = set()
        items = []
        for item in image:
            if not isinstance(item, (tuple, list)) or len(item) != 3:
                raise ValueError(
                    f'each {what} item must be (prefix, kind, token)')
            prefix, kind, token = item
            if not isinstance(prefix, str):
                raise ValueError(f'{what} prefix must be a string')
            if kind not in _KINDS:
                raise ValueError(f'{what} kind must be "ordinary" or "window"')
            if type(token) is not int or token < 1:
                raise ValueError(f'{what} token must be a positive integer')
            if prefix not in self._slot_prefixes:
                raise ValueError(
                    f'{what} prefix {prefix!r} is not a canonical region slot')
            index = self._slot_index_of_prefix(prefix)
            if index in seen:
                raise ValueError(f'{what} repeats slot prefix {prefix}')
            seen.add(index)
            items.append((prefix, kind, token))
        return tuple(items)

    def _slot_index_for_address(self, address):
        addr = ipaddress.IPv6Address(address)
        offset = int(addr) - int(self._region.network_address)
        if offset < 0 or offset >= self._region.num_addresses:
            return None
        return offset // self._slot_size

    # ------------------------------------------------------------------
    # Snapshot
    # ------------------------------------------------------------------

    def snapshot(self):
        """Immutable active-lease identities of this region at one DB point.

        Only leases with ``expires > now`` are included, taken from the
        pool's current authoritative database in a single short read turn;
        unactivated window promises never appear.  Ordered by prefix
        address ascending.
        """
        pool = self.pool
        now = pool.clock()
        lo = self._base_global
        hi = lo + self._nslots
        with pool._writer() as db:
            rows = db.execute(
                'SELECT slot, token, kind FROM ('
                '  SELECT slot, token, \'ordinary\' AS kind, expires '
                '  FROM leases WHERE slot >= ? AND slot < ?'
                '  UNION ALL'
                '  SELECT slot, token, \'window\' AS kind, expires '
                '  FROM window_leases WHERE slot >= ? AND slot < ?'
                ') WHERE expires > ? ORDER BY slot',
                (lo, hi, lo, hi, now)).fetchall()
        return tuple(
            (self._slot_prefixes[slot - lo], kind, token)
            for slot, token, kind in rows)

    # ------------------------------------------------------------------
    # Device rule planning
    # ------------------------------------------------------------------

    def _plan_rules(self, target_slots):
        """Minimum precise LPM rule set realizing ``target_slots``.

        The device resolves overlapping CIDRs by longest prefix match with
        default deny, so a compact allow/deny mix (broad allow plus more
        specific deny exceptions, or positive aligned blocks) is expressed
        exactly by a DP over the region's aligned slot trie.  Returns a
        tuple of ``(canonical_prefix, allow)`` rows for one bank.
        """
        target = [i in target_slots for i in range(self._nslots)]
        memo = {}
        slot_length = self._slot_length

        def solve(start, size, inherited_allow):
            key = (start, size, inherited_allow)
            cached = memo.get(key)
            if cached is not None or key in memo:
                return memo[key]
            first = target[start]
            uniform = True
            for pos in range(start + 1, start + size):
                if target[pos] != first:
                    uniform = False
                    break
            if uniform and first == inherited_allow:
                memo[key] = ()
                return ()
            if size == 1:
                memo[key] = ((start, 1, target[start]),)
                return memo[key]
            half = size // 2
            best = (solve(start, half, inherited_allow)
                    + solve(start + half, half, inherited_allow))
            for allow in (True, False):
                candidate = (((start, size, allow),)
                             + solve(start, half, allow)
                             + solve(start + half, half, allow))
                if len(candidate) < len(best):
                    best = candidate
            memo[key] = best
            return best

        rules = solve(0, self._nslots, False)
        result = []
        for start, size, allow in rules:
            log_size = size.bit_length() - 1
            prefixlen = slot_length - log_size
            # Sanity: the block must sit at the trie level implied by size.
            network_address = (
                int(self._region.network_address) + start * self._slot_size)
            network = ipaddress.IPv6Network(
                (network_address, prefixlen), strict=False)
            text = str(network)
            result.append((text, bool(allow)))
        return tuple(result)

    # ------------------------------------------------------------------
    # Publishing
    # ------------------------------------------------------------------

    def publish(self, image):
        items = self._validate_image(image)
        target_map = {
            self._slot_index_of_prefix(prefix): (kind, token)
            for prefix, kind, token in items
        }
        rules = self._plan_rules(set(target_map))

        # One publish at a time; forward() never takes this lock.
        with self._publish_lock:
            with self._state_lock:
                self._pending = dict(target_map)
            try:
                self._converge_device(rules)
            except EdgeCapacity:
                with self._state_lock:
                    self._pending = None
                raise
            except OSError as exc:
                # A command may have fully taken effect before the reply was
                # lost.  Keep _pending so already-opened target slots keep
                # delivering with the target identity; the caller retries
                # the same image and _converge_device reads reality back.
                raise EdgeInterrupted('edge device command failed') from exc
            with self._state_lock:
                self._active = dict(target_map)
                self._pending = None
        return None

    def _converge_device(self, rules):
        """Move the actual device to ``rules`` with the other bank empty.

        Every attempt starts from ``read()`` so a retry after a lost reply
        only performs the edits reality still needs.  The migration builds
        the target rule set in the bank that is currently unselected (those
        writes do not participate in lookup), switches selection in one
        operation, then empties the previous bank.  If the selected bank
        already equals the target (typical retry after the switch's reply
        was lost), only stale rows of the other bank are removed.
        """
        selected, rows = self.device.read()
        banks = {'a': {}, 'b': {}}
        public_rows = 0
        for bank, prefix, allow in rows:
            if bank is None:
                public_rows += 1
                continue
            banks.setdefault(bank, {})[prefix] = bool(allow)
        if selected not in banks:
            raise OSError(f'device selected an unknown bank: {selected!r}')
        current = selected
        other = 'b' if current == 'a' else 'a'
        wanted = {prefix: allow for prefix, allow in rules}

        # Fast convergence: the selected bank already realizes the image.
        if banks[current] == wanted:
            for prefix in list(banks[other]):
                self.device.erase(other, prefix)
            return

        # Hard capacity counts both banks and the immutable public rows,
        # including rows in the unselected bank.  The swap peak is the old
        # selected bank plus the target bank being prepared.  Refuse before
        # the first mutating call when the peak cannot fit.
        peak_rows = (public_rows
                     + len(banks[current])
                     + max(len(banks[other]), len(wanted)))
        capacity = self.device.capacity
        if peak_rows > capacity:
            raise EdgeCapacity(
                f'edge migration needs a peak of {peak_rows} device rows '
                f'but capacity is {capacity}')

        # Prepare the target rules in the unselected bank.  Erasing its
        # stale rows first keeps the row count bounded during the edits.
        for prefix in list(banks[other]):
            if prefix not in wanted:
                self.device.erase(other, prefix)
        for prefix, allow in wanted.items():
            if banks[other].get(prefix) != allow:
                self.device.put(other, prefix, allow)

        # The single effective transition: lookup now uses the target bank.
        self.device.select(other)

        # The old bank is now unselected; remove every residual row so it
        # neither occupies capacity nor lingers as a stale ruleset.
        for prefix in list(banks[current]):
            self.device.erase(current, prefix)

    # ------------------------------------------------------------------
    # Forwarding through the device and the pool claim path
    # ------------------------------------------------------------------

    def forward(self, destination, payload):
        slot = self._slot_index_for_address(destination)
        if slot is None:
            raise NoRoute(destination)
        # The device's real table decision, not a software mirror.
        if not self.device.lookup(str(ipaddress.IPv6Address(destination))):
            raise NoRoute(destination)

        with self._state_lock:
            identity = self._active.get(slot)
            if identity is None and self._pending is not None:
                # Target-only slot that an in-flight/interrupted publish has
                # actually opened: qualify with the image identity captured
                # for that slot, never a later-refreshed ticket.
                identity = self._pending.get(slot)
        if identity is None:
            # The device permits a region slot this publisher never published
            # an identity for (e.g. an unexplained table state): do not send.
            raise StaleEdgeRoute(
                f'no published edge identity for slot {self._slot_prefixes[slot]}')
        kind, token = identity
        global_slot = self._base_global + slot
        table = 'leases' if kind == 'ordinary' else 'window_leases'

        pool = self.pool
        # One short writer transaction: check kind+token+expiry together and
        # occupy the slot with the send row.  No UDP work happens here and
        # the writer lock is released before the socket call.
        with pool._writer() as db:
            pool._reap_dead_sends(db)
            now = pool.clock()
            route = db.execute(
                f'SELECT port FROM {table} '
                f'WHERE slot = ? AND token = ? AND expires > ?',
                (global_slot, token, now)).fetchone()
            if route is None:
                raise StaleEdgeRoute(
                    f'edge route identity {kind}#{token} on '
                    f'{self._slot_prefixes[slot]} is not a live lease')
            (port,) = route
            send_id = db.execute(
                'INSERT INTO sends(slot, token, port, pid) '
                'VALUES (?, ?, ?, ?)',
                (global_slot, token, port, os.getpid())).lastrowid

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.settimeout(1)
                # The port selected by the claim stays fixed even if the
                # lease expires before the socket call runs.  The pool's
                # send seam keeps the same hooked/direct semantics as
                # Delegator.forward.
                return pool._sendto(
                    sender, payload, ('127.0.0.1', port))
        finally:
            with pool._writer() as cleanup:
                cleanup.execute('DELETE FROM sends WHERE id = ?', (send_id,))
