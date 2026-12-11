"""End-to-end maths of Milestones 2 and 3: the vault really opens, and the spec details hold."""

import itertools
import secrets
import unittest

from treasury import opening, sharing, vault, voting
from treasury.config import G, P, Q
from treasury.encoding import H


def deal(t, n):
    coeffs, shares = sharing.make_shares(secrets.randbelow(Q - 1) + 1, t, n, Q)
    C = sharing.make_commitments(coeffs, P, G)
    return shares, C


def shares_for(c1, shares, C, members, cheat=()):
    out = {}
    for i in members:
        h_i = sharing.verification_key(C, i, P)
        res = opening.make_decryption_share(shares[i - 1], i, c1, h_i, cheat=i in cheat)
        if opening.verify_decryption_share(i, c1, h_i, res["d"], res["proof"]):
            out[i] = res["d"]
    return out


class VaultFlowTests(unittest.TestCase):
    def test_vault_opens_with_any_three_and_gives_same_file(self):
        shares, C = deal(3, 5)
        v = vault.make_vault(C[0], b"club treasure: 1000")
        for members in ([1, 3, 5], [2, 4, 5]):
            m = opening.combine_decryption_shares(v["c2"], shares_for(v["c1"], shares, C, members))
            self.assertEqual(vault.open_vault(v, m), b"club treasure: 1000")

    def test_two_members_cannot_open(self):
        shares, C = deal(3, 5)
        v = vault.make_vault(C[0], b"x")
        m = opening.combine_decryption_shares(v["c2"], shares_for(v["c1"], shares, C, [1, 2]))
        with self.assertRaises(Exception):
            vault.open_vault(v, m)

    def test_other_thresholds(self):
        for t, n in ((2, 4), (4, 5), (3, 7)):
            shares, C = deal(t, n)
            v = vault.make_vault(C[0], b"data")
            for members in itertools.islice(itertools.combinations(range(1, n + 1), t), 3):
                m = opening.combine_decryption_shares(v["c2"], shares_for(v["c1"], shares, C, members))
                self.assertEqual(vault.open_vault(v, m), b"data", (t, n, members))

    def test_cheater_rejected_and_vault_opens_with_another_member(self):
        shares, C = deal(3, 5)
        v = vault.make_vault(C[0], b"ok")
        accepted = shares_for(v["c1"], shares, C, [1, 4, 2, 5], cheat={4})
        self.assertNotIn(4, accepted)
        m = opening.combine_decryption_shares(v["c2"], dict(list(accepted.items())[:3]))
        self.assertEqual(vault.open_vault(v, m), b"ok")

    def test_open_vault_accepts_hex_from_vault_json(self):
        shares, C = deal(3, 5)
        v = vault.make_vault(C[0], b"hex")
        m = opening.combine_decryption_shares(v["c2"], shares_for(v["c1"], shares, C, [1, 2, 3]))
        as_json = dict(v, nonce=v["nonce"].hex(), ciphertext=v["ciphertext"].hex())
        self.assertEqual(vault.open_vault(as_json, m), b"hex")

    def test_vault_key_uses_hkdf_with_group(self):
        self.assertIn(b"ICS505|", vault.VAULT_KEY_INFO)
        from treasury.config import GROUP
        self.assertIn(GROUP.encode(), vault.VAULT_KEY_INFO)


class ProofHashTests(unittest.TestCase):
    def test_challenge_is_H_dec_i_c1_hi_di_T1_T2(self):
        """M2: e = H("dec", i, c_1, h_i, d_i, T_1, T_2). A proof built by hand this way must verify."""
        s_i = secrets.randbelow(Q)
        h_i = pow(G, s_i, P)
        c1 = pow(G, secrets.randbelow(Q - 1) + 1, P)
        d = pow(c1, s_i, P)
        w = secrets.randbelow(Q - 1) + 1
        T1, T2 = pow(G, w, P), pow(c1, w, P)
        e = H("dec", 3, c1, h_i, d, T1, T2, q=Q)
        proof = {"T1": T1, "T2": T2, "z": (w + e * s_i) % Q}
        self.assertTrue(opening.verify_decryption_share(3, c1, h_i, d, proof))


class BallotTests(unittest.TestCase):
    def test_ballot_carries_vote_number_not_the_choice(self):
        shares, C = deal(3, 5)
        for choice in (0, 1):
            b = voting.make_ballot(None, "M1", 7, choice, C[0], weak=frozenset({"unsigned-ballots"}))
            self.assertEqual(b["vote"], 7)
            self.assertEqual(set(b), {"vote", "c1", "c2", "sig"})

    def test_vote_total(self):
        shares, C = deal(3, 5)
        ballots = [voting.encrypt_vote(v, C[0]) for v in (1, 1, 0, 1, 0)]
        C1, C2 = voting.aggregate_ballots(ballots)
        m = opening.combine_decryption_shares(C2, shares_for(C1, shares, C, [2, 3, 4]))
        self.assertEqual(voting.find_total(m, 5), 3)


if __name__ == "__main__":
    unittest.main()
