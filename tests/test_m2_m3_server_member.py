"""Milestones 2 and 3 through the real server and member code, over a local socket pair.
PlainConnection and the signing stand-ins replace Emad's channel/certificates (tests/stand_ins.py).
The founder's public files are made here with Mariam's real sharing and vault functions."""
import json
import logging
import secrets
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from stand_ins import PlainConnection, generate_key, patch_certificates, public_key_pem, sign

from treasury import sharing, vault
from treasury.config import G, GROUP, P, Q
from treasury.member import MemberClient, run_command
from treasury.server import ServerState, TreasuryServer


def quiet(name):
    log = logging.getLogger(f"test.{name}")
    log.addHandler(logging.NullHandler())
    log.propagate = False
    return log


class Base(unittest.TestCase):
    T, N = 3, 5
    SERVER_WEAK = frozenset()

    def setUp(self):
        patcher = patch_certificates()
        patcher.start()
        self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.public = self.root / "public"
        self.public.mkdir()
        self.upload = self.root / "server"   # the founder "uploads" commitments and vault here
        self.upload.mkdir()
        self.founder_setup()
        self.state = ServerState(self.root / "server" / "state.json")
        self.lines = []
        log = quiet("server")
        log.info = lambda fmt, *a: self.lines.append(fmt % a)
        self.server = TreasuryServer(self.state, log, self.SERVER_WEAK, public_dir=self.public)
        self.keys = {}

    def founder_setup(self, bad_share=None):
        """What founder.py writes: founder.pub, signed commitments + vault, one share per member."""
        founder = generate_key()
        (self.public / "founder.pub").write_text(public_key_pem(founder))
        coeffs, shares = sharing.make_shares(secrets.randbelow(Q - 1) + 1, self.T, self.N, Q)
        C = sharing.make_commitments(coeffs, P, G)
        if bad_share:
            shares[bad_share - 1] = (shares[bad_share - 1] + 1) % Q
        com = {"group": GROUP, "t": self.T, "n": self.N, "C": [format(c, "x") for c in C]}
        com["sig"] = sign(founder, com)
        v = vault.make_vault(C[0], b"club treasure: 1000 EGP")
        vdoc = {"group": GROUP, "c1": format(v["c1"], "x"), "c2": format(v["c2"], "x"),
                "nonce": v["nonce"].hex(), "ciphertext": v["ciphertext"].hex()}
        vdoc["sig"] = sign(founder, vdoc)
        (self.upload / "commitments.json").write_text(json.dumps(com))
        (self.upload / "vault.json").write_text(json.dumps(vdoc))
        self.founder_key = founder
        for i in range(1, self.N + 1):
            d = self.root / f"M{i}"
            d.mkdir(exist_ok=True)
            (d / "share.json").write_text(json.dumps({"i": i, "s": format(shares[i - 1], "x")}))

    def member(self, name, weak=frozenset(), cheat=False) -> MemberClient:
        """A registered, logged-in member on its own connection."""
        key = self.keys.setdefault(name, generate_key())
        cert = {"name": name, "public_key": public_key_pem(key)}
        a, b = socket.socketpair()
        threading.Thread(target=self.server.serve, args=(PlainConnection(b, name, cert),), daemon=True).start()
        conn = PlainConnection(a, "server", {})
        self.addCleanup(conn.close)
        m = MemberClient(conn, name, key, self.root / name, quiet(name), weak=weak, cheat=cheat, public_dir=self.public)
        if name not in self.state.members:
            self.assertTrue(m.register())
        self.assertTrue(m.login_noninteractive())
        return m

    def logged(self, text):
        return any(text in line for line in self.lines)

    def opened_file(self, number):
        path = self.root / "server" / f"opened_vault_{number}.txt"
        return path.read_bytes() if path.exists() else None


class VaultTests(Base):
    def test_open_with_135_and_245_same_file(self):
        for group in ([1, 3, 5], [2, 4, 5]):
            number = self.member("M1").open_vault()
            for i in group:
                self.assertTrue(self.member(f"M{i}").send_share(number))
            self.assertEqual(self.opened_file(number), b"club treasure: 1000 EGP")
        self.assertTrue(self.logged("VAULT OPENED by M1, M3, M5"))
        self.assertTrue(self.logged("VAULT OPENED by M2, M4, M5"))
        self.assertTrue(self.logged("proof OK, accepted"))

    def test_two_members_cannot_open(self):
        number = self.member("M1").open_vault()
        self.member("M1").send_share(number)
        self.member("M2").send_share(number)
        self.assertIsNone(self.opened_file(number))
        self.assertFalse(self.logged("VAULT OPENED"))

    def test_same_member_twice_does_not_count(self):
        number = self.member("M1").open_vault()
        m1 = self.member("M1")
        self.assertTrue(m1.send_share(number))
        self.assertFalse(m1.send_share(number))
        self.member("M2").send_share(number)
        self.assertIsNone(self.opened_file(number))

    def test_A5_secure_cheater_rejected_then_opens_with_another(self):
        number = self.member("M1").open_vault()
        self.assertTrue(self.member("M1").send_share(number))
        self.assertFalse(self.member("M4", cheat=True).send_share(number))   # examiner: "make M4 cheat"
        self.assertTrue(self.logged("decryption share from M4 for opening 1"))
        self.assertTrue(self.logged("proof FAILED, rejected"))
        self.assertTrue(self.member("M2").send_share(number))
        self.assertIsNone(self.opened_file(number))
        self.assertTrue(self.member("M5").send_share(number))
        self.assertEqual(self.opened_file(number), b"club treasure: 1000 EGP")

    def test_share_check_and_complaint(self):
        self.founder_setup(bad_share=4)
        m4 = self.member("M4")
        self.assertFalse(m4.check_share())
        self.assertTrue(self.logged("COMPLAINT from M4"))
        number = self.member("M1").open_vault()
        self.assertFalse(m4.send_share(number))                                # M4 refuses to take part
        self.assertFalse(any("decryption share from M4" in line for line in self.lines))

    def test_A6_weak_no_share_check_breaks_openings_with_M4(self):
        self.founder_setup(bad_share=4)
        weak = frozenset({"no-share-check"})
        number = self.member("M1").open_vault()
        for i in (1, 3, 4):
            self.member(f"M{i}", weak=weak).send_share(number)
        self.assertIsNone(self.opened_file(number))
        self.assertFalse(self.logged("COMPLAINT"))


class SetupThroughServerTests(Base):
    def test_members_get_commitments_from_the_server(self):
        m2 = self.member("M2")
        t, n, C = m2.commitments()
        self.assertEqual((t, n, len(C)), (3, 5, 3))
        self.assertTrue(self.logged("commitments sent to M2"))
        self.assertTrue(any(e["op"] == "get-commitments" for e in self.state.ledger))

    def test_commitments_not_signed_by_founder_are_refused(self):
        doc = json.loads((self.upload / "commitments.json").read_text())
        doc["C"][0] = format(pow(G, 7, P), "x")  # someone swaps h after the founder signed
        (self.upload / "commitments.json").write_text(json.dumps(doc))
        with self.assertRaises(Exception):
            self.member("M1").commitments()

    def test_share_is_checked_right_after_login(self):
        lines = []
        m1 = self.member("M1")
        m1.log.info = lambda fmt, *a: lines.append(fmt % a)
        run_command(m1, "login-ni")
        self.assertTrue(any(line.startswith("share check: g^s_1=") and line.endswith("OK") for line in lines))

    def test_A6_secure_M4_complains_at_login(self):
        self.founder_setup(bad_share=4)
        run_command(self.member("M4"), "login")
        self.assertTrue(self.logged("COMPLAINT from M4"))

    def test_A6_weak_M4_does_not_notice_at_login(self):
        self.founder_setup(bad_share=4)
        run_command(self.member("M4", weak=frozenset({"no-share-check"})), "login")
        self.assertFalse(self.logged("COMPLAINT"))


class A5WeakTests(Base):
    SERVER_WEAK = frozenset({"no-proof"})

    def test_cheater_without_proofs_breaks_the_vault_silently(self):
        weak = frozenset({"no-proof"})
        number = self.member("M1").open_vault()
        self.member("M1", weak=weak).send_share(number)
        self.member("M3", weak=weak, cheat=True).send_share(number)
        self.member("M5", weak=weak).send_share(number)
        self.assertTrue(self.logged("accepted WITHOUT a proof"))
        self.assertTrue(self.logged("VAULT FAILED to open with M1, M3, M5"))
        self.assertIsNone(self.opened_file(number))


class OtherThresholdTests(Base):
    T, N = 2, 4

    def test_two_of_four(self):
        number = self.member("M1").open_vault()
        self.member("M2").send_share(number)
        self.member("M4").send_share(number)
        self.assertEqual(self.opened_file(number), b"club treasure: 1000 EGP")


class VoteTests(Base):
    def run_vote(self, choices, deciders=(1, 2, 3)):
        number = self.member("M1").request_vote(50, "pizza")
        for i, choice in enumerate(choices, start=1):
            self.assertTrue(self.member(f"M{i}").vote(number, choice))
        opening_number = self.member("M1").close_vote(number)
        for i in deciders:
            self.member(f"M{i}").send_share(opening_number)
        return number

    def test_five_members_vote_total_correct(self):
        number = self.run_vote([True, True, False, True, False])
        self.assertTrue(self.logged(f"VOTE {number}"))
        self.assertTrue(self.logged("3 yes of 5 ballots -> PASSED"))

    def test_two_yes_is_rejected(self):
        self.run_vote([True, False, False, True, False], deciders=(2, 4, 5))
        self.assertTrue(self.logged("2 yes of 5 ballots -> REJECTED"))

    def test_log_has_no_vote_in_clear(self):
        self.run_vote([True, True, False, True, False])
        for line in self.lines:
            if line.startswith("ballot from"):
                self.assertNotRegex(line, r"\b(yes|no|v=)\b")

    def test_one_ballot_per_member_and_signature_checked(self):
        number = self.member("M1").request_vote(10, "x")
        m2 = self.member("M2")
        self.assertTrue(m2.vote(number, True))
        self.assertFalse(m2.vote(number, True))
        self.assertTrue(self.logged("already voted, rejected"))
        m3 = self.member("M3")
        bad = {"type": "ballot", "vote": number, "c1": format(pow(G, 5, P), "x"),
               "c2": format(pow(G, 6, P), "x"), "sig": "00"}
        self.assertFalse(m3._call(bad)["ok"])
        self.assertTrue(self.logged("signature FAILED, rejected"))


if __name__ == "__main__":
    unittest.main()
