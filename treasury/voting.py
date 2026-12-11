"""Milestone 3 encrypted yes/no ballots."""

import secrets

from treasury.config import GROUP, G, P, Q, group_element_ok


def encrypt_vote(vote: int, public_key: int, p: int = P, q: int = Q, g: int = G) -> tuple[int, int]:
    """ElGamal-style encryption of v in {0, 1}: (g^r mod p, g^v * h^r mod p)."""
    if vote not in (0, 1):
        raise ValueError("Vote must be 0 or 1")
    if not group_element_ok(public_key):
        raise ValueError("Invalid public key")

    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (pow(g, vote, p) * pow(public_key, r, p)) % p
    del r
    return c1, c2


def ballot_transcript(
    group: str,
    member_name: str,
    vote_number: int,
    c1: int,
    c2: int,
) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def make_ballot(
    private_key,
    name: str,
    vote_number: int,
    vote: int,
    h: int,
    weak: frozenset[str] = frozenset(),
    group: str = GROUP,
) -> dict:
    """Encrypt vote and sign ballot_transcript unless 'unsigned-ballots' is in weak.
    The returned "vote" is the vote NUMBER; the 0/1 choice itself is never sent."""
    c1, c2 = encrypt_vote(vote, h, P, Q, G)
    if "unsigned-ballots" in weak:
        sig = None
    else:
        from treasury.certificates import sign

        sig = sign(private_key, ballot_transcript(group, name, vote_number, c1, c2))
    return {"vote": vote_number, "c1": c1, "c2": c2, "sig": sig}


def verify_ballot(
    public_key_pem: str,
    name: str,
    vote_number: int,
    c1: int,
    c2: int,
    sig: str | None,
    weak: frozenset[str] = frozenset(),
    group: str = GROUP,
    seen_voters: set[str] | None = None,
) -> bool:
    """Verify member signature (unless 'unsigned-ballots') and enforce one ballot per member."""
    if seen_voters is not None and name in seen_voters:
        return False
    if not (group_element_ok(c1) and group_element_ok(c2)):
        return False
    if "unsigned-ballots" not in weak:
        if not sig:
            return False
        from treasury.certificates import verify_signature

        if not verify_signature(
            public_key_pem,
            ballot_transcript(group, name, vote_number, c1, c2),
            sig,
        ):
            return False
    if seen_voters is not None:
        seen_voters.add(name)
    return True


def aggregate_ballots(ballots: list[tuple[int, int]]) -> tuple[int, int]:
    """Multiply (c1, c2) pairs modulo P to aggregate encrypted ballots."""
    agg_c1 = 1
    agg_c2 = 1
    for c1, c2 in ballots:
        if not (group_element_ok(c1) and group_element_ok(c2)):
            raise ValueError("Invalid ballot ciphertext")
        agg_c1 = (agg_c1 * c1) % P
        agg_c2 = (agg_c2 * c2) % P
    return agg_c1, agg_c2


def find_total(m: int, n: int) -> int | None:
    """Find T with g^T == m mod p for 0 <= T <= n, or None if not found."""
    cur = 1
    for t in range(0, n + 1):
        if cur == m:
            return t
        cur = (cur * G) % P
    return None
