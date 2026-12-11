"""Real P-256 handshakes (no stand-ins): the server refuses founder-signed certificates for
names that are not members, and Mallory's A1 change keeps the old signature (so it fails)."""
import logging
import socket
import threading
import unittest
from datetime import date, timedelta

from treasury import channel, mallory
from treasury.certificates import create_certificate, public_key_pem, verify_signature
from treasury.requests import sign_request
from treasury.config import GROUP

MEMBERS = {"M1", "M2", "M3", "M4", "M5"}


class Setup:
    def __init__(self):
        self.founder = channel.generate_p256_keypair()
        self.founder_pem = public_key_pem(self.founder.public_key())
        self.server_key = channel.generate_p256_keypair()
        self.member_key = channel.generate_p256_keypair()
        expires = (date.today() + timedelta(days=30)).isoformat()
        self.server_cert = create_certificate(self.founder, "server", public_key_pem(self.server_key.public_key()), expires)
        self.cert = lambda name: create_certificate(self.founder, name, public_key_pem(self.member_key.public_key()), expires)


def handshake(setup, member_name, allowed=MEMBERS):
    a, b = socket.socketpair()
    result = {}

    def serve():
        try:
            result["conn"] = channel.server_handshake(b, setup.server_key, setup.server_cert, setup.founder_pem,
                                                      allowed_names=allowed)
        except Exception as exc:
            result["error"] = exc
    t = threading.Thread(target=serve)
    t.start()
    try:
        client = channel.client_handshake(a, member_name, setup.member_key, setup.cert(member_name), setup.founder_pem)
    except Exception as exc:
        client = exc
    t.join(5)
    for c in (result.get("conn"), client):
        if hasattr(c, "close"):
            c.close()
    return result


class NameTests(unittest.TestCase):
    def setUp(self):
        self.setup = Setup()

    def test_member_accepted(self):
        self.assertIn("conn", handshake(self.setup, "M1"))

    def test_wrong_name_refused_even_if_founder_signed(self):
        for name in ("M99", "server", "M6"):
            result = handshake(self.setup, name)
            self.assertNotIn("conn", result, name)
            self.assertIn("not one of the expected members", str(result["error"]))


class MalloryChangeTests(unittest.TestCase):
    def test_changed_amount_breaks_the_signature(self):
        key = channel.generate_p256_keypair()
        request = sign_request(key, GROUP, "M1", 4, "spend", {"amount": 50, "reason": "pizza"})
        log = logging.getLogger("test.mallory")
        log.addHandler(logging.NullHandler())
        log.propagate = False
        changed = mallory.change_request(request, 9999, log)
        self.assertEqual(changed["body"]["amount"], 9999)
        self.assertEqual(changed["sig"], request["sig"])
        signed = ["request", GROUP, "M1", 4, "spend", changed["body"]]
        self.assertFalse(verify_signature(public_key_pem(key.public_key()), signed, changed["sig"]))
        self.assertIs(mallory.change_request({"type": "login", "R": "ab"}, 9999, log)["R"], "ab")


if __name__ == "__main__":
    unittest.main()
