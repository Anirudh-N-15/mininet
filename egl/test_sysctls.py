"""Unit tests for the sysctl recorder.  python3 -m unittest egl.test_sysctls"""

import unittest

from egl import sysctls


class SysctlTest(unittest.TestCase):
    def test_collect_returns_every_key(self):
        data = sysctls.collect()
        self.assertEqual(set(data), set(sysctls.KEYS))

    def test_values_are_strings_or_none(self):
        # absent keys (kernel-dependent) read as None; present ones as text
        for v in sysctls.collect().values():
            self.assertTrue(v is None or isinstance(v, str))

    def test_missing_key_is_none(self):
        self.assertIsNone(sysctls._read("net.ipv4.does_not_exist_xyz"))


if __name__ == "__main__":
    unittest.main()
