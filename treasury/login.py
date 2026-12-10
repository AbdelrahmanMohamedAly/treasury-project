"""Milestone 1 proof-of-knowledge login (Schnorr identification).

The member proves it knows x_M with X_M = g^x_M mod p, without sending x_M:
  interactive:      member -> R = g^k;  server -> random 128-bit e;  member -> z = k + e*x_M mod q
  non-interactive:  server -> fresh 128-bit N;  member -> (R, z) with e = H("login", name, X_M, R, N)
The server accepts if g^z = R * X_M^e mod p.
All secret random values come from `secrets`.
"""
import secrets

from .encoding import H

CHALLENGE_BITS = 128


def _element_ok(u: int, p: int, q: int) -> bool:
    """Overview rule: 1 < u < p and u^q mod p = 1."""
    return isinstance(u, int) and 1 < u < p and pow(u, q, p) == 1


def _random_exponent(q: int) -> int:
    return secrets.randbelow(q - 1) + 1


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """Choose x_M in Z_q and return (secret x_M, public X_M = g^x_M mod p)."""
    x_M = _random_exponent(q)
    return x_M, pow(g, x_M, p)


def make_login_commitment(p: int, q: int, g: int) -> tuple[int, int]:
    """Interactive login, step 1 (member): fresh k, R = g^k mod p. Returns (k, R); k stays secret."""
    k = _random_exponent(q)
    return k, pow(g, k, p)


def make_challenge() -> int:
    """Interactive login, step 2 (server): random 128-bit challenge e."""
    return secrets.randbits(CHALLENGE_BITS)


def make_interactive_response(x_M: int, challenge: int, q: int, k: int) -> int:
    """Interactive login, step 3 (member): z = k + e*x_M mod q."""
    return (k + challenge * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """Check R and X_M are group elements, then g^z = R * X_M^e mod p."""
    if not (_element_ok(R, p, q) and _element_ok(X_M, p, q)):
        return False
    if not (isinstance(z, int) and 0 <= z < q):
        return False
    return pow(g, z, p) == R * pow(X_M, e, p) % p


def make_nonce() -> int:
    """Non-interactive login (server): fresh random 128-bit N."""
    return secrets.randbits(CHALLENGE_BITS)


def login_hash(name: str, X_M: int, R: int, N: int, q: int) -> int:
    """e = H("login", name, X_M, R, N). GROUP enters through encoding.H."""
    return H("login", name, X_M, R, N, q=q)


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int,
                                 p: int, q: int, g: int) -> tuple[int, int]:
    """Non-interactive login (member): fresh k, R = g^k, e = H("login", name, X_M, R, N), z = k + e*x_M."""
    k = _random_exponent(q)
    R = pow(g, k, p)
    e = login_hash(name, X_M, R, N, q)
    return R, (k + e * x_M) % q


def verify_noninteractive_login(name: str, X_M: int, R: int, z: int, N: int,
                                p: int, q: int, g: int) -> bool:
    """Server: recompute e from (name, X_M, R, N), then the same check as the interactive login.
    The caller must also accept each N only once."""
    if not _element_ok(R, p, q):
        return False
    return verify_interactive_login(R, z, login_hash(name, X_M, R, N, q), X_M, p, q, g)
