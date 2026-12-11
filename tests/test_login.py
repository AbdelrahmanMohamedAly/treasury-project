import unittest

from treasury import login
from treasury.config import G, P, Q


class InteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x, self.X = login.register_login_secret("M1", P, Q, G)

    def test_secret_and_public_value(self):
        self.assertTrue(0 < self.x < Q)
        self.assertEqual(self.X, pow(G, self.x, P))

    def test_honest_member_accepted(self):
        k, R = login.make_login_commitment(P, Q, G)
        e = login.make_challenge()
        z = login.make_interactive_response(self.x, e, Q, k)
        self.assertTrue(login.verify_interactive_login(R, z, e, self.X, P, Q, G))

    def test_challenge_is_128_bits(self):
        self.assertLess(max(login.make_challenge() for _ in range(50)).bit_length(), 129)
        self.assertGreater(max(login.make_challenge() for _ in range(50)).bit_length(), 100)

    def test_wrong_secret_rejected(self):
        k, R = login.make_login_commitment(P, Q, G)
        e = login.make_challenge()
        z = login.make_interactive_response(self.x + 1, e, Q, k)
        self.assertFalse(login.verify_interactive_login(R, z, e, self.X, P, Q, G))

    def test_changed_z_or_e_rejected(self):
        k, R = login.make_login_commitment(P, Q, G)
        e = login.make_challenge()
        z = login.make_interactive_response(self.x, e, Q, k)
        self.assertFalse(login.verify_interactive_login(R, (z + 1) % Q, e, self.X, P, Q, G))
        self.assertFalse(login.verify_interactive_login(R, z, e + 1, self.X, P, Q, G))

    def test_invalid_group_elements_rejected(self):
        e = login.make_challenge()
        for bad_R in (0, 1, P - 1, P):
            self.assertFalse(login.verify_interactive_login(bad_R, 5, e, self.X, P, Q, G))
        self.assertFalse(login.verify_interactive_login(G, 5, e, P - 1, P, Q, G))


class NonInteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x, self.X = login.register_login_secret("M2", P, Q, G)

    def test_honest_member_accepted(self):
        N = login.make_nonce()
        R, z = login.make_noninteractive_response("M2", self.x, self.X, N, P, Q, G)
        self.assertTrue(login.verify_noninteractive_login("M2", self.X, R, z, N, P, Q, G))

    def test_answer_for_another_nonce_rejected(self):
        """A recorded (R, z) is useless with a fresh N: that is why N is inside the hash."""
        N = login.make_nonce()
        R, z = login.make_noninteractive_response("M2", self.x, self.X, N, P, Q, G)
        self.assertFalse(login.verify_noninteractive_login("M2", self.X, R, z, N + 1, P, Q, G))

    def test_name_is_bound(self):
        N = login.make_nonce()
        R, z = login.make_noninteractive_response("M2", self.x, self.X, N, P, Q, G)
        self.assertFalse(login.verify_noninteractive_login("M3", self.X, R, z, N, P, Q, G))

    def test_wrong_secret_rejected(self):
        N = login.make_nonce()
        R, z = login.make_noninteractive_response("M2", self.x + 1, self.X, N, P, Q, G)
        self.assertFalse(login.verify_noninteractive_login("M2", self.X, R, z, N, P, Q, G))


if __name__ == "__main__":
    unittest.main()
