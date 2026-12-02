"""Acceptance tests for edge_routes.EdgePublisher.

Mirrors the online IPv6 edge-publishing acceptance: the eight-slot region
inside a sixteen-slot managed pool with a lost-reply expansion, the
log2(N)+1 compact expansion budgets at N=8 and N=4096, the three-rule mixed
coverage representation, capacity refusal and the identity-fenced forward
path (StaleEdgeRoute, early target delivery, RouteBusy repoint).
"""
import ipaddress
import shutil
import socket
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator, NoRoute, RouteBusy
from edge_routes import (EdgeCapacity, EdgeInterrupted, EdgePublisher,
                         StaleEdgeRoute)

PUB_OUTSIDE = '2001:db9::/64'   # public route, outside every 2001:db8 region
PUB_PROBE = '2001:db9::1'


def receiver(timeout=2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(timeout)
    return sock


def assert_no_datagram(testcase, sock, timeout=0.35):
    sock.settimeout(timeout)
    try:
        sock.recv(4096)
    except socket.timeout:
        return
    finally:
        sock.settimeout(2.0)
    testcase.fail('unexpected datagram on receiver')


def slot_address(prefix_parent_base, index, slot_length=48):
    """Canonical address of slot ``index`` for a /slot_length pool."""
    slot_size = 1 << (128 - slot_length)
    base = int(ipaddress.IPv6Address(prefix_parent_base)) \
        if ':' in prefix_parent_base and '/' not in prefix_parent_base \
        else int(ipaddress.IPv6Network(prefix_parent_base, strict=False).network_address)
    return str(ipaddress.IPv6Address(base + index * slot_size + 1))


class InProcessDevice:
    """Faithful in-process edge device double.

    Rows are ``(bank, prefix, allow)``; public rows use bank ``None``.
    Lookup applies longest-prefix match over the selected bank plus the
    immutable public rows; no match means deny.
    """

    def __init__(self, capacity, public=(), selected='a'):
        self.capacity = capacity
        self.public = [(prefix, bool(allow)) for prefix, allow in public]
        self.banks = {'a': {}, 'b': {}}
        self.selected = selected
        # Operation accounting (the acceptance budgets count these).
        self.mutation_calls = 0
        self.applied_calls = 0
        self.peak_rows = len(self.public)
        self.calls_log = []
        self.vectors = []
        self._watch = None
        self._reach_probes = None
        self._reach_gate = None
        self._reach_reached = None
        self._reach_fired = False
        self._first_loss = False

    # -- the documented device contract ---------------------------------
    def read(self):
        rows = [(None, prefix, allow) for prefix, allow in self.public]
        for bank in ('a', 'b'):
            for prefix, allow in self.banks[bank].items():
                rows.append((bank, prefix, allow))
        return self.selected, rows

    def lookup(self, destination):
        addr = ipaddress.IPv6Address(destination)
        best = None  # (prefixlen, allow)
        candidates = list(self.public)
        candidates.extend(self.banks[self.selected].items())
        for prefix, allow in candidates:
            network = ipaddress.IPv6Network(prefix, strict=False)
            if addr in network and (best is None or network.prefixlen > best[0]):
                best = (network.prefixlen, bool(allow))
        return best[1] if best is not None else False

    def put(self, bank, prefix, allow):
        self.mutation_calls += 1
        self.calls_log.append(('put', bank, prefix, bool(allow)))
        if self._first_loss:
            self._first_loss = False
            raise OSError('simulated lost reply: command not executed')
        self.banks[bank][prefix] = bool(allow)
        self.applied_calls += 1
        self._after_change()

    def erase(self, bank, prefix):
        self.mutation_calls += 1
        self.calls_log.append(('erase', bank, prefix))
        if self._first_loss:
            self._first_loss = False
            raise OSError('simulated lost reply: command not executed')
        self.banks[bank].pop(prefix, None)
        self.applied_calls += 1
        self._after_change()

    def select(self, bank):
        self.mutation_calls += 1
        self.calls_log.append(('select', bank))
        if self._first_loss:
            self._first_loss = False
            raise OSError('simulated lost reply: selection not executed')
        self.selected = bank
        self.applied_calls += 1
        self._after_change()

    # -- test harness hooks ------------------------------------------------
    def seed_bank(self, bank, prefix, allow):
        """Seed initial state without counting as a publish change."""
        self.banks[bank][prefix] = bool(allow)
        self.peak_rows = max(self.peak_rows, self._row_count())

    def bank_rows(self, bank):
        return dict(self.banks[bank])

    def _row_count(self):
        return len(self.public) + sum(len(rows) for rows in self.banks.values())

    def watch_slots(self, addresses):
        self._watch = list(addresses)

    def arm_reach_fault(self, probes, gate, reached):
        """Inject a lost reply (after the op took effect) at the first op
        after which any probe address becomes lookup-reachable."""
        self._reach_probes = list(probes)
        self._reach_gate = gate
        self._reach_reached = reached
        self._reach_fired = False

    def arm_first_call_loss(self):
        self._first_loss = True

    def _after_change(self):
        self.peak_rows = max(self.peak_rows, self._row_count())
        if self._watch is not None:
            self.vectors.append(tuple(self.lookup(a) for a in self._watch))
        if (self._reach_probes is not None and not self._reach_fired
                and any(self.lookup(a) for a in self._reach_probes)):
            self._reach_fired = True
            self._reach_reached.set()
            if not self._reach_gate.wait(20):
                raise AssertionError('fault release gate was not opened')
            raise OSError('simulated lost reply after effective command')


def run_in_thread(fn):
    box = {}

    def target():
        try:
            box['result'] = fn()
        except BaseException as exc:  # noqa: BLE001 - surfaced to test
            box['error'] = exc

    thread = threading.Thread(target=target)
    thread.start()
    return thread, box


class DeviceContractTests(unittest.TestCase):
    def test_lpm_allow_deny_and_public_rows(self):
        dev = InProcessDevice(capacity=10, public=[(PUB_OUTSIDE, True)])
        dev.seed_bank('a', '2001:db8::/45', True)       # broad allow region
        dev.seed_bank('a', '2001:db8:7::/48', False)    # specific deny slot7
        dev.selected = 'a'
        self.assertTrue(dev.lookup('2001:db8::1'))
        self.assertTrue(dev.lookup('2001:db8:6::1'))
        self.assertFalse(dev.lookup('2001:db8:7::1'))
        self.assertTrue(dev.lookup('2001:db9::1'))      # public always on
        self.assertFalse(dev.lookup('2001:db8:8::1'))   # outside broad /45
        # The unselected bank does not participate.
        dev.seed_bank('b', '2001:db8::/44', False)
        self.assertTrue(dev.lookup('2001:db8::1'))
        dev.select('b')
        self.assertFalse(dev.lookup('2001:db8::1'))
        self.assertTrue(dev.lookup('2001:db9::1'))


class ConstructionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'pool.db'
        self.pool = Delegator(self.path, '2001:db8::/44', 48, lambda: 1000)
        self.region = '2001:db8::/45'

    def device_with_old_route(self, capacity=4):
        dev = InProcessDevice(capacity=capacity,
                              public=[(PUB_OUTSIDE, True)], selected='a')
        dev.seed_bank('a', '2001:db8::/47', True)  # slots 0-1 aggregate
        return dev

    def test_attach_accepts_aggregate_rule_beyond_installed_slot(self):
        # The old device row allows the aligned pair 0-1 while the published
        # identity tuple names only the lease on slot 0.
        dev = self.device_with_old_route()
        edge = EdgePublisher(
            self.pool, self.region, dev,
            installed=[('2001:db8::/48', 'ordinary', 1)])
        self.assertEqual(edge.snapshot(), ())  # no leases seeded here

    def test_unselected_bank_nonempty_rejected(self):
        dev = self.device_with_old_route()
        dev.seed_bank('b', '2001:db8:2::/48', True)
        with self.assertRaises(ValueError):
            EdgePublisher(self.pool, self.region, dev,
                          installed=[('2001:db8::/48', 'ordinary', 1)])

    def test_unreachable_installed_identity_rejected(self):
        dev = InProcessDevice(capacity=4, public=[(PUB_OUTSIDE, True)],
                              selected='a')
        dev.seed_bank('a', '2001:db8::/48', True)  # only slot 0
        with self.assertRaises(ValueError):
            EdgePublisher(self.pool, self.region, dev,
                          installed=[('2001:db8:2::/48', 'ordinary', 1)])

    def test_invalid_region_and_installed(self):
        dev = self.device_with_old_route()
        bad_regions = ['not-a-cidr', '2001:DB8::/45', '2001:db9::/45',
                       '2001:db8:1::/45', '2001:db8::/49', '2001:db8::/43']
        for region in bad_regions:
            with self.subTest(region=region):
                with self.assertRaises(ValueError):
                    EdgePublisher(self.pool, region, dev, installed=())
        bad_installed = [
            [('2001:db8::/48', 'odd', 1)],          # bad kind
            [('2001:db8::/48', 'ordinary', 0)],    # non-positive token
            [('2001:db8::/48', 'ordinary', '1')],    # token not int
            [('2001:db8:9::/48', 'ordinary', 1)],    # outside region
            [('2001:db8::/47', 'ordinary', 1)],     # not a slot prefix
            [('2001:db8::/48', 'ordinary', 1),
             ('2001:db8::/48', 'window', 2)],        # duplicate slot
            'not-a-sequence',
        ]
        for installed in bad_installed:
            with self.subTest(installed=installed):
                with self.assertRaises(ValueError):
                    EdgePublisher(self.pool, self.region, dev,
                                   installed=installed)


class SnapshotTests(unittest.TestCase):
    def test_snapshot_order_filtering_and_kinds(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            now = [1000]
            pool = Delegator(path, '2001:db8::/45', 48, lambda: now[0])  # 8 slots
            # Expired ordinary lease on slot 0 (direct seed).
            raw = sqlite3.connect(path)
            raw.execute('INSERT INTO leases(tenant,slot,port,expires) '
                        'VALUES (?,?,?,?)', ('old', 0, 4001, 1000))
            raw.execute('INSERT INTO leases(tenant,slot,port,expires) '
                        'VALUES (?,?,?,?)', ('live', 3, 4002, 2000))
            raw.commit()
            raw.close()
            pool.schedule_windows([
                {'id': 'future', 'start': 1100, 'end': 1200,
                 'prefix': '2001:db8::/47',
                 'sites': [('fa', 5100), ('fb', 5101)]}])
            now[0] = 1100
            pool.activate_window('future')  # slots 0-1 window leases, end 1200
            dev = InProcessDevice(capacity=10)
            edge = EdgePublisher(pool, '2001:db8::/45', dev, installed=())
            snap = edge.snapshot()
            self.assertEqual(
                snap,
                (('2001:db8::/48', 'window', 1),
                 ('2001:db8:1::/48', 'window', 2),
                 ('2001:db8:3::/48', 'ordinary', 2)))
            self.assertIsInstance(snap, tuple)


class ForwardIdentityTests(unittest.TestCase):
    def test_outside_region_and_lookup_miss_are_no_route(self):
        with TemporaryDirectory() as tmp:
            pool = Delegator(Path(tmp) / 'p.db', '2001:db8::/44', 48,
                             lambda: 1000)
            dev = InProcessDevice(capacity=4, public=[(PUB_OUTSIDE, True)])
            edge = EdgePublisher(pool, '2001:db8::/45', dev, installed=())
            with self.assertRaises(NoRoute):
                edge.forward('2001:db8:9::1', b'outside')   # beyond region /45
            with self.assertRaises(NoRoute):
                edge.forward('2001:db8::1', b'miss')        # device denies

    def test_stale_kind_token_collision_never_reaches_new_site(self):
        # Minimal replay of the acceptance identity collision: old ordinary
        # token 1 on slot 0 expires exactly when fixed window west activates
        # on the aligned pair, issuing window token 1 on slot 0.
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            now = [1000]
            pool = Delegator(path, '2001:db8::/47', 48, lambda: now[0])  # 2 slots
            with receiver() as old_recv, receiver() as wa_recv, \
                    receiver() as wb_recv:
                old_port = old_recv.getsockname()[1]
                wa_port, wb_port = (wa_recv.getsockname()[1],
                                    wb_recv.getsockname()[1])
                old_lease = pool.acquire('office-old', old_port, 10)
                self.assertEqual((old_lease.token, str(old_lease.prefix)),
                                 (1, '2001:db8::/48'))
                pool.schedule_windows([
                    {'id': 'west', 'start': 1010, 'end': 1100,
                     'prefix': '2001:db8::/47',
                     'sites': [('west-a', wa_port), ('west-b', wb_port)]}])
                dev = InProcessDevice(capacity=4,
                                      public=[(PUB_OUTSIDE, True)], selected='a')
                dev.seed_bank('a', '2001:db8::/47', True)
                edge = EdgePublisher(
                    pool, '2001:db8::/47', dev,
                    installed=[('2001:db8::/48', 'ordinary', 1)])

                pool.forward('2001:db8::1', b'old-path')
                self.assertEqual(old_recv.recv(64), b'old-path')

                now[0] = 1010
                leases = pool.activate_window('west')
                self.assertEqual(
                    [(l.token, str(l.prefix)) for l in leases],
                    [(1, '2001:db8::/48'), (2, '2001:db8:1::/48')])

                with self.assertRaises(StaleEdgeRoute):
                    edge.forward('2001:db8::1', b'old-via-edge')
                assert_no_datagram(self, wa_recv)
                assert_no_datagram(self, old_recv)

                # Publishing the current snapshot switches identities.
                image = edge.snapshot()
                self.assertEqual(
                    image,
                    (('2001:db8::/48', 'window', 1),
                     ('2001:db8:1::/48', 'window', 2)))
                edge.publish(image)
                edge.forward('2001:db8::1', b'new-to-west-a')
                self.assertEqual(wa_recv.recv(64), b'new-to-west-a')
                assert_no_datagram(self, old_recv)
                edge.forward('2001:db8:1::1', b'new-to-west-b')
                self.assertEqual(wb_recv.recv(64), b'new-to-west-b')

    def test_forward_occupies_slot_and_releases_after_send(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            pool = Delegator(path, '2001:db8::/46', 48, lambda: 1000)  # 4 slots
            with receiver() as recv:
                port = recv.getsockname()[1]
                lease = pool.acquire('site', port, 100)
                dev = InProcessDevice(capacity=4)
                dev.seed_bank('a', '2001:db8::/48', True)
                edge = EdgePublisher(
                    pool, '2001:db8::/48', dev,
                    installed=[(str(lease.prefix), 'ordinary', lease.token)])
                edge.forward('2001:db8::1', b'hello-edge')
                self.assertEqual(recv.recv(64), b'hello-edge')
                leftover = sqlite3.connect(path).execute(
                    'SELECT COUNT(*) FROM sends').fetchone()[0]
                self.assertEqual(leftover, 0)
                # No lingering occupancy: a same-token port change is allowed.
                with receiver() as new_recv:
                    new_port = new_recv.getsockname()[1]
                    pool.acquire('site', new_port, 100, token=lease.token)
                    edge.forward('2001:db8::1', b'after-repoint')
                    self.assertEqual(new_recv.recv(64), b'after-repoint')


class MainAcceptanceScenarioTests(unittest.TestCase):
    """The full sixteen-slot-pool / eight-slot-region acceptance narrative."""

    def test_managed_takeover_expansion_lost_reply_and_route_busy(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        src_dir = root / 'src'
        tgt_dir = root / 'tgt'
        src_dir.mkdir()
        tgt_dir.mkdir()
        src = src_dir / 'pool.db'
        tgt = tgt_dir / 'pool.db'
        control = root / 'control.db'
        now = [1000]
        parent = '2001:db8::/44'     # 16 pool slots at /48
        region = '2001:db8::/45'     # first 8 slots are the managed region
        region_slots = 8

        old_recv = receiver()
        wa_recv = receiver()
        wb_recv = receiver()
        slot_recvs = [receiver() for _ in range(5)]   # slots 2..6
        new_port_recv = receiver()
        self.addCleanup(lambda: [s.close() for s in
                                 [old_recv, wa_recv, wb_recv, new_port_recv]
                                 + slot_recvs])
        old_port = old_recv.getsockname()[1]
        wa_port = wa_recv.getsockname()[1]
        wb_port = wb_recv.getsockname()[1]
        slot_ports = [s.getsockname()[1] for s in slot_recvs]
        new_port = new_port_recv.getsockname()[1]

        # Old data path: one ordinary lease on slot 0 (token 1).
        plain = Delegator(src, parent, 48, lambda: now[0])
        old_lease = plain.acquire('office-old', old_port, 10)
        self.assertEqual((old_lease.token, str(old_lease.prefix)),
                         (1, '2001:db8::/48'))
        # Previously admitted fixed window west on aligned block 0 (slots 0-1),
        # starting exactly when office-old expires.
        plain.schedule_windows([
            {'id': 'west', 'start': 1010, 'end': 1100,
             'prefix': '2001:db8::/47',
             'sites': [('west-a', wa_port), ('west-b', wb_port)]}])

        # Adopt the database under management; the edge object is created
        # BEFORE the later takeover and keeps following the control entry.
        pool = Delegator(src, parent, 48, lambda: now[0], control=control)

        dev = InProcessDevice(capacity=4,
                              public=[(PUB_OUTSIDE, True)], selected='a')
        dev.seed_bank('a', '2001:db8::/47', True)  # one row: slots 0-1
        edge = EdgePublisher(
            pool, region, dev,
            installed=[('2001:db8::/48', 'ordinary', old_lease.token)])

        # The old ordinary packet first travels the original UDP path.
        pool.forward('2001:db8::1', b'old-office')
        self.assertEqual(old_recv.recv(64), b'old-office')

        # At expiry the fixed window comes online on slots 0-1; both the
        # old ordinary ticket and west-a's window ticket are numeric 1.
        now[0] = 1010
        west_leases = pool.activate_window('west')
        self.assertEqual(
            [(l.token, str(l.prefix)) for l in west_leases],
            [(1, '2001:db8::/48'), (2, '2001:db8:1::/48')])

        # The old device rule still hits: edge forwarding must fence the
        # stale ordinary identity and must not deliver to west-a.
        with self.assertRaises(StaleEdgeRoute):
            edge.forward('2001:db8::1', b'old-again')
        assert_no_datagram(self, wa_recv)
        assert_no_datagram(self, old_recv)

        # Another object takes the managed pool to the new data path; the
        # source directory is then moved away.
        takeover = Delegator(src, parent, 48, lambda: now[0],
                             control=control)
        self.assertEqual(takeover.relocate(tgt), str(tgt))
        shutil.move(str(src_dir), str(root / 'src-gone'))

        # Ordinary leases for slots 2..6 on the authoritative target DB.
        now[0] = 1050
        new_leases = []
        for k, port in enumerate(slot_ports):
            lease = pool.acquire(f'site{2 + k}', port, 500)
            new_leases.append(lease)
        self.assertEqual(
            [str(l.prefix) for l in new_leases],
            [f'2001:db8:{i:x}::/48' for i in range(2, 7)])
        lease_slot2 = new_leases[0]
        self.assertEqual(str(lease_slot2.prefix), '2001:db8:2::/48')

        # The pre-migration edge object samples the current authoritative DB
        # and publishes the target image; slot 7 stays empty.
        image = edge.snapshot()
        self.assertEqual(len(image), 7)
        self.assertEqual(image[0], ('2001:db8::/48', 'window', 1))
        self.assertEqual(image[1], ('2001:db8:1::/48', 'window', 2))
        self.assertEqual(image[2], ('2001:db8:2::/48', 'ordinary',
                                    lease_slot2.token))
        self.assertEqual([item[0] for item in image],
                         [str(pool.prefixes[i]) for i in range(7)])

        # Fault injection is reachability based: the first op after which a
        # target-new slot is reachable loses its reply after taking effect.
        gate = threading.Event()
        reached = threading.Event()
        probes = [f'2001:db8:{i:x}::1' for i in range(2, 7)]
        dev.arm_reach_fault(probes, gate, reached)
        pub_thread, pub_box = run_in_thread(lambda: edge.publish(image))
        self.assertTrue(reached.wait(10), 'first new slot never became reachable')

        # While the command is hung after its effect, the real device state
        # shows old slots and the public route reachable, slot 7 denied.
        self.assertEqual(dev.read()[0], 'b')
        for i in (0, 1):
            self.assertTrue(dev.lookup(f'2001:db8:{i:x}::1'))
        self.assertTrue(dev.lookup(PUB_PROBE))
        self.assertFalse(dev.lookup('2001:db8:7::1'))
        for i in range(2, 7):
            self.assertTrue(dev.lookup(f'2001:db8:{i:x}::1'))
        self.assertLessEqual(dev._row_count(), dev.capacity)

        # New-slot probe delivery works with the target identity even though
        # publish has not returned and the control command is still held.
        edge.forward('2001:db8:2::1', b'probe-slot2')
        self.assertEqual(slot_recvs[0].recv(64), b'probe-slot2')

        # Release the held command: its lost reply surfaces as EdgeInterrupted.
        gate.set()
        pub_thread.join(15)
        self.assertFalse(pub_thread.is_alive())
        self.assertIsInstance(pub_box.get('error'), EdgeInterrupted, pub_box)

        # Read back the already-effective new slots and retry the same image;
        # the retry must not withdraw them and must converge with one erase.
        for i in range(2, 7):
            self.assertTrue(dev.lookup(f'2001:db8:{i:x}::1'))
        calls_at_interrupt = dev.mutation_calls
        edge.publish(image)  # retry in the caller thread
        self.assertEqual(dev.bank_rows('a'), {})
        self.assertEqual(dev.read()[0], 'b')

        # Final per-slot device truth: exactly slots 0..6 allowed.
        for i in range(region_slots):
            self.assertEqual(dev.lookup(f'2001:db8:{i:x}::1'), i <= 6, i)
        # No idle rows remain in the unselected bank; hard row budget held.
        _, rows = dev.read()
        self.assertEqual(sum(1 for row in rows if row[0] == 'a'), 0)
        self.assertLessEqual(dev.peak_rows, 4)
        # Whole expansion (including the lost-reply attempt and its retry)
        # issued at most log2(8)+1 = 4 mutating/selection operations.
        self.assertLessEqual(dev.mutation_calls,
                             calls_at_interrupt + 1)  # retry only erases
        self.assertLessEqual(dev.mutation_calls, 4, dev.calls_log)

        # Edge forwarding the same slot-0 identity now reaches west-a; the old
        # office-old port receives no new datagram.
        edge.forward('2001:db8::1', b'new-to-west-a')
        self.assertEqual(wa_recv.recv(64), b'new-to-west-a')
        assert_no_datagram(self, old_recv)

        # A gated edge-qualified ordinary send holds the slot; a normal
        # acquire repoint must report RouteBusy without moving the port.
        qualified = threading.Event()
        release_send = threading.Event()

        def hooked_send(sender, data, endpoint):
            qualified.set()
            self.assertTrue(release_send.wait(10))
            return sender.sendto(data, endpoint)

        pool._sendto = hooked_send
        send_thread, send_box = run_in_thread(
            lambda: edge.forward('2001:db8:2::1', b'gated-payload'))
        self.assertTrue(qualified.wait(10))
        with self.assertRaises(RouteBusy):
            pool.acquire('site2', new_port, 500, token=lease_slot2.token)
        row = sqlite3.connect(tgt).execute(
            'SELECT port, expires FROM leases WHERE tenant=?',
            ('site2',)).fetchone()
        self.assertEqual(row, (slot_ports[0], now[0] + 500))

        release_send.set()
        send_thread.join(15)
        self.assertFalse(send_thread.is_alive())
        self.assertNotIn('error', send_box, send_box)
        self.assertEqual(slot_recvs[0].recv(64), b'gated-payload')
        assert_no_datagram(self, new_port_recv)

        # After the send releases, the port change commits; new payloads use
        # the new port and the old receiver stays silent.
        renewed = pool.acquire('site2', new_port, 500,
                               token=lease_slot2.token)
        self.assertEqual(renewed.token, lease_slot2.token)
        del pool._sendto
        edge.forward('2001:db8:2::1', b'after-repoint')
        self.assertEqual(new_port_recv.recv(64), b'after-repoint')
        assert_no_datagram(self, slot_recvs[0])
        assert_no_datagram(self, slot_recvs[1])


class CompactExpansionScaleTests(unittest.TestCase):
    def _run_compact(self, n, capacity, fault_mode):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / 'big.db'
        now = [1000]
        log_n = n.bit_length() - 1
        parent = f'2001:db8::/{48 - log_n}'  # pool holds exactly n /48 slots
        pool = Delegator(path, parent, 48, lambda: now[0])
        self.assertEqual(len(pool.prefixes), n)
        target_count = n - 1  # slots 0..n-2, last slot always empty
        raw = sqlite3.connect(path)
        raw.execute('PRAGMA journal_mode=WAL')
        for slot in range(target_count):
            raw.execute(
                'INSERT INTO leases(tenant,slot,port,expires) '
                'VALUES (?,?,?,?)',
                (f'big{slot}', slot, 20000 + (slot % 20000), 200000))
        raw.commit()
        raw.close()

        dev = InProcessDevice(capacity=capacity,
                              public=[(PUB_OUTSIDE, True)], selected='a')
        dev.seed_bank('a', '2001:db8::/47', True)  # old aligned pair 0-1
        edge = EdgePublisher(
            pool, parent, dev,
            installed=[('2001:db8::/48', 'ordinary', 1)])
        image = edge.snapshot()
        self.assertEqual(len(image), target_count)

        if fault_mode == 'first-not-executed':
            dev.arm_first_call_loss()
            with self.assertRaises(EdgeInterrupted):
                edge.publish(image)
            self.assertEqual(dev.mutation_calls, 1)
            self.assertEqual(dev.applied_calls, 0)
            edge.publish(image)
        else:
            gate = threading.Event()
            reached = threading.Event()
            probes = [slot_address(parent, i) for i in range(2, min(n, 8))]
            dev.arm_reach_fault(probes, gate, reached)
            thread, box = run_in_thread(lambda: edge.publish(image))
            self.assertTrue(reached.wait(10))
            gate.set()
            thread.join(15)
            self.assertFalse(thread.is_alive())
            self.assertIsInstance(box.get('error'), EdgeInterrupted, box)
            edge.publish(image)

        # Budget and capacity.
        self.assertLessEqual(dev.mutation_calls, log_n + 1, dev.calls_log)
        self.assertLessEqual(dev.applied_calls, log_n + 1)
        self.assertLessEqual(dev.peak_rows, capacity)
        # Final per-slot truth.
        for i in range(n):
            self.assertEqual(dev.lookup(slot_address(parent, i)),
                             i < target_count, i)
        selected, rows = dev.read()
        self.assertEqual(selected, 'b')
        self.assertEqual(dev.bank_rows('a'), {})
        return dev

    def test_compact_n8_reach_fault_budget(self):
        self._run_compact(8, capacity=4, fault_mode='reach')

    def test_compact_n4096_first_command_lost_unexecuted(self):
        dev = self._run_compact(4096, capacity=13,
                                 fault_mode='first-not-executed')
        self.assertEqual(len(dev.bank_rows('b')), 2)


class MixedCoverageTests(unittest.TestCase):
    def test_three_rule_precise_representation_with_five_rows(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            pool = Delegator(path, '2001:db8::/44', 48, lambda: 1000)  # 16 slots
            region = '2001:db8::/44'
            target_slots = list(range(0, 7)) + [12, 13]
            dev = InProcessDevice(capacity=5,
                                  public=[(PUB_OUTSIDE, True)], selected='a')
            dev.seed_bank('a', '2001:db8::/47', True)  # old route 0-1
            watch = [f'2001:db8:{i:x}::1' for i in range(16)]
            dev.watch_slots(watch)
            edge = EdgePublisher(
                pool, region, dev,
                installed=[('2001:db8::/48', 'ordinary', 1)])
            image = tuple(
                (str(pool.prefixes[i]), 'ordinary', 100 + i)
                for i in target_slots)
            edge.publish(image)

            # Every intermediate effective vector keeps 0-1 reachable and
            # every hole (7, 8-11, 14-15) unreachable.
            holes = [7, 8, 9, 10, 11, 14, 15]
            for vector in dev.vectors:
                self.assertTrue(all(vector[0:2]), vector)
                self.assertFalse(any(vector[i] for i in holes), vector)
            # Final exact coverage.
            for i in range(16):
                self.assertEqual(dev.lookup(watch[i]), i in target_slots, i)
            self.assertEqual(len(dev.bank_rows('b')), 3)
            self.assertEqual(dev.bank_rows('a'), {})
            self.assertLessEqual(dev.peak_rows, 5)
            self.assertEqual(dev.read()[0], 'b')


class CapacityRefusalTests(unittest.TestCase):
    def test_no_writable_bank_quota_refuses_before_any_change(self):
        with TemporaryDirectory() as tmp:
            pool = Delegator(Path(tmp) / 'p.db', '2001:db8::/44', 48,
                             lambda: 1000)
            # One public row already consumes the single row of capacity.
            dev = InProcessDevice(capacity=1,
                                  public=[(PUB_OUTSIDE, True)], selected='a')
            edge = EdgePublisher(pool, '2001:db8::/45', dev, installed=())
            image = (('2001:db8::/48', 'ordinary', 1),
                     ('2001:db8:1::/48', 'ordinary', 2))
            with self.assertRaises(EdgeCapacity):
                edge.publish(image)
            self.assertEqual(dev.mutation_calls, 0)
            self.assertEqual(dev.applied_calls, 0)
            selected, rows = dev.read()
            self.assertEqual(selected, 'a')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], None)


class EmptyAndIdentityUpdateTests(unittest.TestCase):
    def test_empty_first_publish_withdraw_and_identity_update(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            pool = Delegator(path, '2001:db8::/44', 48, lambda: 1000)
            region = '2001:db8::/45'

            # Empty region first publish on a bare device.
            dev = InProcessDevice(capacity=10, public=[(PUB_OUTSIDE, True)])
            edge = EdgePublisher(pool, region, dev, installed=())
            image = (('2001:db8::/48', 'ordinary', 1),
                     ('2001:db8:1::/48', 'window', 1),
                     ('2001:db8:2::/48', 'ordinary', 7))
            edge.publish(image)
            for i in range(8):
                self.assertEqual(dev.lookup(f'2001:db8:{i:x}::1'), i < 3)
            self.assertEqual(dev.bank_rows('a'), {})
            self.assertEqual(dev.read()[0], 'b')
            first_calls = dev.mutation_calls

            # Same slot set, new identities: the rule set is unchanged, so
            # convergence issues no device operations and swaps the identity
            # map for forwarding.
            updated = (('2001:db8::/48', 'window', 9),
                       ('2001:db8:1::/48', 'ordinary', 3),
                       ('2001:db8:2::/48', 'ordinary', 8))
            edge.publish(updated)
            self.assertEqual(dev.mutation_calls, first_calls)
            for i in range(8):
                self.assertEqual(dev.lookup(f'2001:db8:{i:x}::1'), i < 3)

            # Withdraw everything: switch to an empty bank and clean the old.
            edge.publish(())
            for i in range(8):
                self.assertFalse(dev.lookup(f'2001:db8:{i:x}::1'))
            self.assertEqual(dev.bank_rows('b'), {})
            self.assertEqual(dev.read()[0], 'a')  # swapped again


if __name__ == '__main__':
    unittest.main()
