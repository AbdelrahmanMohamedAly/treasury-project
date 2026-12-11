import unittest

from treasury import requests as signed_requests
from treasury.config import GROUP
from stand_ins import generate_key, patch_certificates, public_key_pem


class SignedRequestTests(unittest.TestCase):
    def setUp(self):
        patcher = patch_certificates()
        patcher.start()
        self.addCleanup(patcher.stop)
        self.key = generate_key()
        self.pem = public_key_pem(self.key)
        self.req = signed_requests.sign_request(self.key, GROUP, "M1", 5, "spend",
                                                {"amount": 50, "reason": "pizza"})

    def test_format(self):
        self.assertEqual(set(self.req), {"type", "op", "seq", "body", "sig"})
        self.assertEqual(self.req["type"], "request")

    def test_valid_request_accepted(self):
        self.assertTrue(signed_requests.verify_request(self.pem, "M1", self.req, 4))

    def test_one_changed_character_rejected(self):
        changed = dict(self.req, body={"amount": 50, "reason": "pizzA"})
        self.assertEqual(signed_requests.request_problem(self.pem, "M1", changed, 0), "signature FAILED")
        changed = dict(self.req, op="spenD")
        self.assertFalse(signed_requests.verify_request(self.pem, "M1", changed, 0))

    def test_replay_and_old_seq_rejected(self):
        self.assertFalse(signed_requests.verify_request(self.pem, "M1", self.req, 5))
        self.assertIn("replay", signed_requests.request_problem(self.pem, "M1", self.req, 9))

    def test_changed_seq_rejected(self):
        self.assertFalse(signed_requests.verify_request(self.pem, "M1", dict(self.req, seq=6), 0))

    def test_other_member_or_key_rejected(self):
        self.assertFalse(signed_requests.verify_request(self.pem, "M2", self.req, 0))
        self.assertFalse(signed_requests.verify_request(public_key_pem(generate_key()), "M1", self.req, 0))

    def test_malformed_rejected(self):
        for bad in ({}, {"op": "spend"}, dict(self.req, seq="5"), dict(self.req, seq=True), "junk"):
            self.assertFalse(signed_requests.verify_request(self.pem, "M1", bad, 0))


if __name__ == "__main__":
    unittest.main()
