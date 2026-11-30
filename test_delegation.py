import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from delegation import Delegator
from demo import exercise


class DelegationTests(unittest.TestCase):
    def test_reassignment_controls_real_delivery(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp) / 'pool.db'), (b'old-site', True, True, True, b'new-site'))

    def test_renewal_and_config_persistence(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pool.db'
            now = [10]
            pool = Delegator(path, '2001:db8::/63', 64, lambda: now[0])
            lease = pool.acquire('first', 5000, 10)
            now[0] = 15
            renewed = pool.acquire('first', 5001, 10, token=lease.token)
            self.assertEqual((renewed.token, renewed.prefix, renewed.expires), (lease.token, lease.prefix, 25))
            self.assertNotEqual(pool.acquire('other', 5002, 10).prefix, lease.prefix)
            with self.assertRaises(ValueError):
                Delegator(path, '2001:db8::/64', 64, lambda: now[0])
