"""Lamport one-time password scheme.

This is the hash chain that S/KEY is built on, first described by Leslie
Lamport in 1981. The idea:

  1. Start from a secret seed and hash it n times with a one-way function.
       h0 = seed
       h1 = H(h0)
       ...
       hn = H(h(n-1))
  2. The server stores only the final hash hn, called the anchor. The seed
     and the rest of the chain stay on the client.
  3. To log in, the client reveals the chain in reverse order. The first
     password is h(n-1), the next is h(n-2), and so on down to the seed.
  4. The server accepts a password p if H(p) equals the anchor it currently
     holds, then replaces the anchor with p.

Security comes from H being one-way. An attacker who captures a used
password h(k) cannot compute the next one h(k-1), because that would mean
inverting the hash. Each password works exactly once, so replaying a
captured one fails.
"""

from __future__ import annotations

import hashlib
import hmac
import os


def _hash(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def build_chain(seed: bytes, length: int) -> list[bytes]:
    """Return [h0, h1, ..., h(length)] where h0 is the seed.

    The chain has length + 1 entries. The last entry is the anchor the
    server stores at registration.
    """
    if length < 1:
        raise ValueError("chain length must be at least 1")
    chain = [seed]
    for _ in range(length):
        chain.append(_hash(chain[-1]))
    return chain


def new_seed() -> bytes:
    """A fresh 32-byte random seed."""
    return os.urandom(32)


class LamportClient:
    """Holds the secret seed and produces one-time passwords in reverse order."""

    def __init__(self, seed: bytes, length: int) -> None:
        self._chain = build_chain(seed, length)
        self._length = length
        self._used = 0

    @property
    def anchor(self) -> bytes:
        """The public anchor h(n) handed to the server at registration."""
        return self._chain[self._length]

    @property
    def remaining(self) -> int:
        return self._length - self._used

    def next_password(self) -> bytes:
        """Return the next unused password, working backwards along the chain."""
        if self._used >= self._length:
            raise RuntimeError("chain exhausted, a new seed is required")
        index = self._length - 1 - self._used
        self._used += 1
        return self._chain[index]


class LamportServer:
    """Stores only the latest accepted hash and verifies each new password.

    The server never sees the seed and never stores the full chain. It keeps
    one hash and a count of how many passwords remain.
    """

    def __init__(self, anchor: bytes, length: int) -> None:
        self._anchor = anchor
        self._remaining = length

    @property
    def remaining(self) -> int:
        return self._remaining

    def verify(self, password: bytes) -> bool:
        """Accept the password if it hashes to the stored anchor.

        On success the anchor advances to the supplied password and the
        remaining count drops by one. Comparison is constant time to avoid
        leaking information through timing.
        """
        if self._remaining <= 0:
            return False
        if hmac.compare_digest(_hash(password), self._anchor):
            self._anchor = password
            self._remaining -= 1
            return True
        return False
