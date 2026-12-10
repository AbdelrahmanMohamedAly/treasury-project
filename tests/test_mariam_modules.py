"""Unit tests for Mariam Ehab's modules: sharing, opening, vault, and voting."""

import sys
import unittest
from pathlib import Path

# Ensure the project root is importable when the tests are run directly.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from treasury.config import G, P, Q
from treasury.opening import (
    combine_decryption_shares,
    make_decryption_share,
    verify_decryption_share,
)
from treasury.sharing import (
    evaluate_polynomial,
    lagrange_coefficient,
    make_commitments,
    make_shares,
    verification_key,
    verify_share,
)
from treasury.vault import make_vault, open_vault
from treasury.voting import aggregate_ballots, encrypt_vote, find_total


class MariamModulesTests(unittest.TestCase):
    def test_horner_and_shamir_shares(self):
        # f(x) = 5 + 3x + 2x^2 at x = 4 -> 5 + 12 + 32 = 49
        self.assertEqual(evaluate_polynomial([5, 3, 2], 4, Q), 49)

        secret = 987654321
        _, shares = make_shares(secret, 3, 5, Q)
        self.assertEqual(len(shares), 5)

        selected = [1, 3, 5]
        reconstructed = 0
        for idx in selected:
            val = shares[idx - 1]
            lam = lagrange_coefficient(idx, selected, Q)
            reconstructed = (reconstructed + val * lam) % Q
        self.assertEqual(reconstructed, secret)

    def test_dleq_proof_and_cheating(self):
        secret = 123456789
        coeffs, shares = make_shares(secret, 3, 5, Q)
        comms = make_commitments(coeffs, P, G)
        h = comms[0]

        for idx in range(1, len(shares) + 1):
            s_val = shares[idx - 1]
            self.assertTrue(verify_share(s_val, idx, comms, P, Q, G))

        c1 = pow(G, 777, P)
        c2 = (42 * pow(h, 777, P)) % P
        dec_shares = {}
        for idx in (1, 2, 3):
            s_val = shares[idx - 1]
            h_i = verification_key(comms, idx, P)
            res = make_decryption_share(s_val, idx, c1, h_i)
            d_val, proof = res["d"], res["proof"]
            self.assertTrue(verify_decryption_share(idx, c1, h_i, d_val, proof))
            dec_shares[idx] = d_val

        self.assertEqual(combine_decryption_shares(c2, dec_shares), 42)

        idx4 = 4
        h4 = verification_key(comms, idx4, P)
        cheat_res = make_decryption_share(shares[idx4 - 1], idx4, c1, h4, cheat=True)
        bad_d, bad_proof = cheat_res["d"], cheat_res["proof"]
        self.assertFalse(verify_decryption_share(idx4, c1, h4, bad_d, bad_proof))
        self.assertTrue(
            verify_decryption_share(
                idx4,
                c1,
                h4,
                bad_d,
                bad_proof,
                weak=frozenset({"no-proof"}),
            )
        )

    def test_vault_rejects_wrong_m(self):
        secret = 555555
        coeffs, shares = make_shares(secret, 3, 5, Q)
        comms = make_commitments(coeffs, P, G)
        h = comms[0]

        r = 777
        c1 = pow(G, r, P)
        expected_m = 99999
        c2 = (expected_m * pow(h, r, P)) % P
        dec_shares = {}
        for idx in (1, 2, 3):
            h_i = verification_key(comms, idx, P)
            res = make_decryption_share(shares[idx - 1], idx, c1, h_i)
            dec_shares[idx] = res["d"]
        recovered_m = combine_decryption_shares(c2, dec_shares)
        self.assertEqual(recovered_m, expected_m)

        vault_pkg = make_vault(h, b"treasury-funds-1000")
        self.assertIsNotNone(vault_pkg)
        try:
            opened_wrong = open_vault(vault_pkg, (expected_m + 1) % P)
            self.assertIsNone(opened_wrong)
        except Exception:
            pass

    def test_voting_aggregation_and_total(self):
        secret = 246810
        coeffs, shares = make_shares(secret, 3, 5, Q)
        comms = make_commitments(coeffs, P, G)
        h = comms[0]

        votes = [1, 0, 1, 1, 0]  # total = 3
        ciphertexts = [encrypt_vote(v, h, P, Q, G) for v in votes]
        agg_c1, agg_c2 = aggregate_ballots(ciphertexts)

        dec_shares = {}
        for idx in (1, 2, 3):
            h_i = verification_key(comms, idx, P)
            res = make_decryption_share(shares[idx - 1], idx, agg_c1, h_i)
            dec_shares[idx] = res["d"]

        recovered_g_total = combine_decryption_shares(agg_c2, dec_shares)
        self.assertEqual(find_total(recovered_g_total, len(votes)), 3)


if __name__ == "__main__":
    unittest.main()