# Lamport OTP

This repo implements a Lamport one-time password scheme in standard-library Python. It is a small teaching project, not a production authentication system.

## What it is

A Lamport OTP uses a hash chain to authenticate without sending a reusable password. The client starts with a secret seed, hashes it many times, and the server stores only the final hash as an anchor.

Because hashes are one-way, seeing one used password does not let an attacker compute the next valid password.

## How the scheme works

1. The client creates a secret seed.
2. The client builds a chain by hashing the seed repeatedly:

   ```text
   h0 = seed
   h1 = H(h0)
   h2 = H(h1)
   ...
   hn = H(h(n-1))
   ```

3. The server stores only `hn`, the final hash. This is the initial anchor.
4. Logins reveal the chain in reverse order:
   - first login sends `h(n-1)`
   - next login sends `h(n-2)`
   - this continues down to `h0`
5. The server verifies a password `p` by checking whether `H(p)` equals the stored anchor.
6. If verification passes, the server replaces the anchor with `p`.

Each password works once. After the chain is exhausted, the client needs a new seed and a new server anchor.

## Files

- `lamport.py` contains the hash-chain logic, client, and server verifier.
- `main.py` runs a full demo session.
- `tests/test_lamport.py` contains unit tests for chain construction, valid login, replay rejection, forged password rejection, out-of-order rejection, and chain exhaustion.

## Run it

Requires Python 3.8 or newer. No external packages are needed.

```bash
python3 main.py --length 5 --seed demo
```

Example output shape:

```text
Seed (kept secret by the client): 2a97516c354b6884...
Anchor (stored by the server):    b2e07a478cd7467f...
Chain length: 5

Logging in until the chain is exhausted:
  login 1: c9e347df8b725fe9...  ->  accepted  (4 left)
  login 2: e27454afd4571a60...  ->  accepted  (3 left)
  login 3: 5e2a90a840823b54...  ->  accepted  (2 left)
  login 4: 175939018983abca...  ->  accepted  (1 left)
  login 5: 2a97516c354b6884...  ->  accepted  (0 left)

Replay attack: attacker resends a password captured earlier.
  replay e27454afd4571a60...  ->  rejected

Forged password: attacker guesses a random value.
  forged 7a783e288520602c...  ->  rejected
```

Use a random seed by omitting `--seed`:

```bash
python3 main.py --length 8
```

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Security properties

- The server does not store the client seed.
- A captured password cannot be reused after it has been accepted.
- A captured password should not reveal the next valid password unless the hash function is broken.
- Verification uses constant-time comparison for the hash check.

## Limits

- This is an in-memory demo. It does not include accounts, persistence, transport security, rate limiting, lockouts, or recovery flows.
- The client stores the full chain for clarity. A real implementation may derive values differently to reduce storage.
- If the seed or client state is stolen, the remaining passwords are compromised.
- The chain has a fixed length. Once used up, it must be replaced.
