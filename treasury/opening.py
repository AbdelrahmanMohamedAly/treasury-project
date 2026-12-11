"""Milestone 2 verifiable decryption shares. A5 is mandatory."""

import secrets

from treasury.config import G, P, Q, group_element_ok
from treasury.encoding import H
from treasury.sharing import lagrange_coefficient


def make_decryption_share(
    share: int,
    member_index: int,
    c1: int,
    h_i: int,
    weak: frozenset[str] = frozenset(),
    cheat: bool = False,
) -> dict:
    """Compute d_i = c1^{s_i} mod p and a Chaum-Pedersen DLEQ proof:
    w random, T1 = g^w, T2 = c1^w, e = H("dec", i, c1, h_i, d_i, T1, T2), z = w + e*s_i mod q.
    If cheat is True, multiply d_i by G.
    If 'no-proof' is in weak, return proof=None.
    """
    if not (group_element_ok(c1) and group_element_ok(h_i)):
        raise ValueError("Invalid group element in make_decryption_share")

    s_i = share % Q
    d_i = pow(c1, s_i, P)
    if cheat:
        d_i = (d_i * G) % P

    if "no-proof" in weak:
        return {"i": member_index, "d": d_i, "proof": None}

    w = secrets.randbelow(Q - 1) + 1
    t1 = pow(G, w, P)
    t2 = pow(c1, w, P)
    c = H("dec", member_index, c1, h_i, d_i, t1, t2, q=Q)
    z = (w + c * s_i) % Q

    return {"i": member_index, "d": d_i, "proof": {"T1": t1, "T2": t2, "z": z}}


def verify_decryption_share(
    member_index: int,
    c1: int,
    h_i: int,
    d: int,
    proof: dict | None,
    weak: frozenset[str] = frozenset(),
) -> bool:
    """Verify both Chaum-Pedersen proof equations before accepting d_i."""
    if "no-proof" in weak:
        return group_element_ok(d)
    if proof is None or not (group_element_ok(c1) and group_element_ok(h_i) and group_element_ok(d)):
        return False

    t1 = proof.get("T1")
    t2 = proof.get("T2")
    z = proof.get("z")
    if not (isinstance(t1, int) and isinstance(t2, int) and isinstance(z, int)):
        return False
    if not (group_element_ok(t1) and group_element_ok(t2)):
        return False

    c = H("dec", member_index, c1, h_i, d, t1, t2, q=Q)
    ok1 = pow(G, z, P) == (t1 * pow(h_i, c, P)) % P
    ok2 = pow(c1, z, P) == (t2 * pow(d, c, P)) % P
    return ok1 and ok2


def combine_decryption_shares(c2: int, shares: dict[int, int]) -> int:
    """Lagrange-combine t accepted decryption shares and recover m."""
    if not group_element_ok(c2):
        raise ValueError("Invalid c2")
    indices = sorted(shares.keys())
    combined = 1
    for i in indices:
        d_i = shares[i]
        if not group_element_ok(d_i):
            raise ValueError(f"Invalid share element for index {i}")
        lam = lagrange_coefficient(i, indices, Q)
        combined = (combined * pow(d_i, lam, P)) % P
    return (c2 * pow(combined, -1, P)) % P
