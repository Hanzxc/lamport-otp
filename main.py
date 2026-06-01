"""A runnable walk-through of a Lamport OTP session.

Run it with:

    python main.py
    python main.py --length 8 --seed demo

It registers a client with a server, logs in until the chain is used up,
then shows that a replayed password and a wrong password are both rejected.
"""

from __future__ import annotations

import argparse
import hashlib

from lamport import LamportClient, LamportServer, new_seed


def short(value: bytes) -> str:
    """First 16 hex characters of a hash, enough to read on screen."""
    return value.hex()[:16] + "..."


def run(length: int, seed: bytes) -> None:
    print(f"Seed (kept secret by the client): {short(seed)}")

    client = LamportClient(seed, length)
    server = LamportServer(client.anchor, length)
    print(f"Anchor (stored by the server):    {short(client.anchor)}")
    print(f"Chain length: {length}\n")

    print("Logging in until the chain is exhausted:")
    captured = None
    for attempt in range(1, length + 1):
        password = client.next_password()
        if attempt == 2:
            captured = password  # pretend an attacker sniffed this one
        accepted = server.verify(password)
        verdict = "accepted" if accepted else "rejected"
        print(f"  login {attempt}: {short(password)}  ->  {verdict}"
              f"  ({server.remaining} left)")

    print("\nReplay attack: attacker resends a password captured earlier.")
    print(f"  replay {short(captured)}  ->  "
          f"{'accepted' if server.verify(captured) else 'rejected'}")

    print("\nForged password: attacker guesses a random value.")
    forged = hashlib.sha256(b"not the real pre-image").digest()
    print(f"  forged {short(forged)}  ->  "
          f"{'accepted' if server.verify(forged) else 'rejected'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lamport OTP demonstration")
    parser.add_argument("--length", type=int, default=5,
                        help="number of one-time passwords in the chain")
    parser.add_argument("--seed",
                        help="optional text seed for a reproducible run")
    args = parser.parse_args(argv)

    if args.length < 1:
        print("error: length must be at least 1")
        return 1

    seed = hashlib.sha256(args.seed.encode()).digest() if args.seed else new_seed()
    run(args.length, seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
