"""Milestone 2 Shamir sharing and public commitments."""
import secrets
from treasury.config import G, P, Q, group_element_ok


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """Evaluate f(x) = a0 + a1*x + ... modulo q using Horner's method."""
    acc = 0
    x_mod = x % q
    for coeff in reversed(coefficients):
        acc = (acc * x_mod + (coeff % q)) % q
    return acc


def make_shares(secret: int, t: int, n: int, q: int = Q) -> tuple[list[int], list[int]]:
    """Generate random degree-(t-1) polynomial with f(0) = secret mod q;
    return (coefficients, shares) where shares[i - 1] = f(i) for i = 1..n.
    """
    if t < 1 or t > n:
        raise ValueError("Threshold t must satisfy 1 <= t <= n")
    coefficients = [secret % q] + [secrets.randbelow(q) for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def make_commitments(coefficients: list[int], p: int = P, g: int = G) -> list[int]:
    """Feldman-style commitments C_k = g^{a_k} mod p for k = 0..t-1."""
    return [pow(g, a_k % (p - 1), p) for a_k in coefficients]


def verification_key(commitments: list[int], i: int, p: int = P) -> int:
    """Compute h_i = prod_{k=0}^{t-1} C_k^{i^k} mod p for member index i >= 1."""
    if i < 1:
        raise ValueError("Member index i must be >= 1")
    acc = 1
    i_pow = 1
    for c_k in commitments:
        acc = (acc * pow(c_k, i_pow, p)) % p
        i_pow *= i
    return acc


def verify_share(
    share: int,
    member_index: int,
    commitments: list[int],
    p: int = P,
    q: int = Q,
    g: int = G,
    weak: frozenset[str] = frozenset(),
) -> bool:
    """Verify g^{share} == h_i mod p unless 'no-share-check' is in weak."""
    if "no-share-check" in weak:
        return True
    if not commitments or member_index < 1:
        return False
    if any(not group_element_ok(c_k) for c_k in commitments):
        return False
    return pow(g, share % q, p) == verification_key(commitments, member_index, p)


def lagrange_coefficient(i: int, selected_indices: list[int], q: int = Q) -> int:
    """Lagrange basis coefficient at 0 for member index i given selected_indices mod q."""
    if i not in selected_indices:
        raise ValueError("i must be in selected_indices")
    num = 1
    den = 1
    for j in selected_indices:
        if j == i:
            continue
        num = (num * (-j)) % q
        den = (den * (i - j)) % q
    return (num * pow(den, -1, q)) % q
