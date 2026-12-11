"""Server + member together over a local socket pair (PlainConnection stands in for Emad's channel)."""
import logging
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from stand_ins import PlainConnection, generate_key, patch_certificates, public_key_pem

from treasury.member import MemberClient
from treasury.server import ServerState, TreasuryServer


def quiet_logger(name):
    log = logging.getLogger(f"test.{name}")
    log.addHandler(logging.NullHandler())
    log.propagate = False
    return log


class ServerMemberTests(unittest.TestCase):
    def setUp(self):
        patcher = patch_certificates()
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = ServerState(self.root / "server" / "state.json")
        self.server_log = []
        log = quiet_logger("server")
        log.info = lambda fmt, *a: self.server_log.append(fmt % a)
        self.server = TreasuryServer(self.state, log)
        self.keys = {}

    def tearDown(self):
        self.tmp.cleanup()

    def connect(self, name: str) -> MemberClient:
        """A member connected to the server; the server side runs in a thread."""
        key = self.keys.setdefault(name, generate_key())
        cert = {"name": name, "public_key": public_key_pem(key)}
        a, b = socket.socketpair()
        threading.Thread(target=self.server.serve, args=(PlainConnection(b, name, cert),), daemon=True).start()
        conn = PlainConnection(a, "server", {})
        self.addCleanup(conn.close)
        return MemberClient(conn, name, key, self.root / name, quiet_logger(name))

    def logged(self, text: str) -> bool:
        return any(text in line for line in self.server_log)

    # ------------------------------------------------------------------ Show live: M1 and M2
    def test_register_login_both_ways_and_ledger(self):
        m1, m2 = self.connect("M1"), self.connect("M2")
        self.assertTrue(m1.register())
        self.assertTrue(m2.register())
        self.assertTrue(m1.login_interactive())
        self.assertTrue(m2.login_noninteractive())
        self.assertTrue(m1.request("spend", {"amount": 50, "reason": "pizza"})["ok"])
        self.assertTrue(m2.request("spend", {"amount": 20, "reason": "drinks"})["ok"])
        self.assertEqual([(e["name"], e["op"], e["body"]["amount"]) for e in self.state.ledger],
                         [("M1", "spend", 50), ("M2", "spend", 20)])
        self.assertTrue(self.logged("login M1: R="))
        self.assertTrue(self.logged("g^z = R*X^e: OK"))
        self.assertTrue(self.logged("signature OK, added to ledger"))
        # M2 logs in the other way too, on a new connection
        m2b = self.connect("M2")
        self.assertTrue(m2b.login_interactive())
        m1b = self.connect("M1")
        self.assertTrue(m1b.login_noninteractive())

    def test_first_registration_is_kept(self):
        m1 = self.connect("M1")
        self.assertTrue(m1.register())
        first_X = self.state.members["M1"]["X"]
        (m1.data_dir / "login.json").unlink()           # a new secret would give a new X_M
        self.assertFalse(m1.register())
        self.assertEqual(self.state.members["M1"]["X"], first_X)

    def test_wrong_secret_cannot_log_in(self):
        m1 = self.connect("M1")
        m1.register()
        (m1.data_dir / "login.json").write_text('{"x_M": "1234"}')
        self.assertFalse(m1.login_interactive())
        self.assertFalse(m1.login_noninteractive())
        self.assertTrue(self.logged("login M1 FAILED"))

    def test_requests_need_login(self):
        m1 = self.connect("M1")
        m1.register()
        reply = m1.request("spend", {"amount": 5, "reason": "x"})
        self.assertFalse(reply["ok"])
        self.assertEqual(self.state.ledger, [])

    def test_changed_or_replayed_request_rejected(self):
        m1 = self.connect("M1")
        m1.register()
        m1.login_interactive()
        self.assertTrue(m1.request("spend", {"amount": 50, "reason": "pizza"})["ok"])
        from treasury import requests as signed_requests
        from treasury.config import GROUP
        msg = signed_requests.sign_request(m1.private_key, GROUP, "M1", 99, "spend", {"amount": 50, "reason": "pizza"})
        tampered = dict(msg, body={"amount": 5000, "reason": "pizza"})
        self.assertFalse(m1._call(tampered)["ok"])
        self.assertTrue(m1._call(msg)["ok"])
        self.assertFalse(m1._call(msg)["ok"])               # exact replay
        self.assertEqual(len(self.state.ledger), 2)
        self.assertTrue(self.logged("signature FAILED, rejected"))
        self.assertTrue(self.logged("(replay), rejected"))

    def test_unregistered_member_cannot_log_in(self):
        m3 = self.connect("M3")
        self.assertFalse(m3.login_interactive())
        self.assertFalse(m3.login_noninteractive())

    def test_state_survives_restart(self):
        m1 = self.connect("M1")
        m1.register()
        m1.login_interactive()
        m1.request("spend", {"amount": 1, "reason": "x"})
        reloaded = ServerState(self.root / "server" / "state.json")
        self.assertEqual(reloaded.members["M1"]["X"], self.state.members["M1"]["X"])
        self.assertEqual(reloaded.members["M1"]["last_seq"], 1)
        self.assertEqual(len(reloaded.ledger), 1)


if __name__ == "__main__":
    unittest.main()
