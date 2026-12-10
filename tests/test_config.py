import unittest

from treasury.config import G, GROUP, P, Q, group_element_ok


class ConfigTests(unittest.TestCase):
    def test_group_value_is_sorted_ids(self):
        ids = GROUP.split("-")
        self.assertEqual(ids, sorted(ids, key=int))

    def test_group_parameters(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertEqual(Q, (P - 1) // 2)
        self.assertEqual(pow(G, Q, P), 1)          # g = 4 has order q
        for base in (2, 3, 5, 7):                  # p and q pass Fermat checks
            self.assertEqual(pow(base, P - 1, P), 1)
            self.assertEqual(pow(base, Q - 1, Q), 1)

    def test_group_element_check(self):
        self.assertTrue(group_element_ok(G))
        self.assertTrue(group_element_ok(pow(G, 12345, P)))
        for bad in (0, 1, P - 1, P, P + 4):
            self.assertFalse(group_element_ok(bad))


if __name__ == "__main__":
    unittest.main()
