"""Tests for the Lamport OTP scheme. Run with: python -m unittest -v"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lamport import LamportClient, LamportServer, build_chain, new_seed


class TestChain(unittest.TestCase):
    def test_chain_length_and_links(self):
        seed = b"seed"
        chain = build_chain(seed, 4)
        self.assertEqual(len(chain), 5)
        self.assertEqual(chain[0], seed)
        # each entry is the hash of the one before it
        import hashlib
        for i in range(4):
            self.assertEqual(chain[i + 1], hashlib.sha256(chain[i]).digest())

    def test_rejects_zero_length(self):
        with self.assertRaises(ValueError):
            build_chain(b"seed", 0)


class TestAuthentication(unittest.TestCase):
    def setUp(self):
        self.seed = new_seed()
        self.length = 6
        self.client = LamportClient(self.seed, self.length)
        self.server = LamportServer(self.client.anchor, self.length)

    def test_full_chain_authenticates(self):
        for _ in range(self.length):
            self.assertTrue(self.server.verify(self.client.next_password()))
        self.assertEqual(self.server.remaining, 0)

    def test_chain_exhausts(self):
        for _ in range(self.length):
            self.client.next_password()
        with self.assertRaises(RuntimeError):
            self.client.next_password()

    def test_replay_is_rejected(self):
        first = self.client.next_password()
        self.assertTrue(self.server.verify(first))
        # the same password must not work a second time
        self.assertFalse(self.server.verify(first))

    def test_forged_password_is_rejected(self):
        self.assertFalse(self.server.verify(b"wrong"))
        # a rejected attempt does not consume a step
        self.assertEqual(self.server.remaining, self.length)

    def test_out_of_order_password_is_rejected(self):
        passwords = [self.client.next_password() for _ in range(self.length)]
        fresh_server = LamportServer(self.client.anchor, self.length)
        # the second password should not verify against the initial anchor
        self.assertFalse(fresh_server.verify(passwords[1]))


if __name__ == "__main__":
    unittest.main()
