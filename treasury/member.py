"""Treasury member program (M1 .. Mn): login (M1), opening the vault (M2), voting (M3).

    python -m treasury.member --name M1 keygen       # once: own P-256 key pair
    python -m treasury.member --name M1 [--port 6000] [--weak NAME ...] [--cheat]
        --weak unsigned-handshake / no-encryption   attack A1 / capture 1 (server too)
        --weak no-proof                             attack A5: send d_i without a proof (server too)
        --weak no-share-check                       attack A6: skip the share check
        --cheat                                     attack A5: send d_i * g instead of d_i

The member connects once, does Emad's signed handshake (channel.client_handshake), then reads
commands typed in its terminal:
    register                 send X_M = g^x_M once (x_M stays in runtime/data/<name>/login.json)
    login                    interactive login (R, then e, then z)
    login-ni                 non-interactive login (N, then R and z)
    spend <amount> <reason>  signed request, added to the server's ledger
    check-share              check g^s_i = h_i again (it also runs by itself after every login)
    open                     ask to open the vault; prints the opening number
    share <opening>          send d_i = c1^s_i with its proof for that opening (vault or vote total)
    vote-request <amount> <reason>   open a vote on spending; prints the vote number
    vote <vote> yes|no       send an encrypted, signed ballot
    close-vote <vote>        multiply the ballots now; prints the opening number for the total
    help, quit
"""
import argparse
import json
import socket
from pathlib import Path

from . import certificates, channel
from . import login, opening, sharing, voting
from . import requests as signed_requests
from .config import (DATA_DIR, G, GROUP, HOST, P, PUBLIC_DIR, Q, SERVER_PORT, WEAKNESS_NAMES,
                     SOCKET_TIMEOUT_SECONDS, validate_group)
from .logging_utils import get_logger


def h8(x: int) -> str:
    return format(x, "x")[:8]


class MemberClient:
    """Everything a member does over an established connection (real or test stand-in)."""

    def __init__(self, conn, name: str, private_key, data_dir: Path, log,
                 weak=frozenset(), cheat: bool = False, public_dir: Path = PUBLIC_DIR):
        self.conn = conn
        self.name = name
        self.private_key = private_key
        self.data_dir = Path(data_dir)
        self.log = log
        self.weak = frozenset(weak)
        self.cheat = cheat
        self.public_dir = Path(public_dir)
        self._commitments = None  # (t, n, C) once received from the server and checked

    # ---------------------------------------------------------------- private files
    def _login_file(self) -> Path:
        return self.data_dir / "login.json"

    def login_secret(self) -> tuple[int, int]:
        """(x_M, X_M), created once and kept in this member's own folder."""
        path = self._login_file()
        if path.exists():
            x_M = int(json.loads(path.read_text(encoding="utf-8"))["x_M"], 16)
        else:
            x_M, _ = login.register_login_secret(self.name, P, Q, G)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"x_M": format(x_M, "x")}), encoding="utf-8")
        return x_M, pow(G, x_M, P)

    def next_seq(self) -> int:
        """Strictly increasing sequence number, kept across runs."""
        path = self.data_dir / "seq.json"
        seq = json.loads(path.read_text(encoding="utf-8"))["seq"] + 1 if path.exists() else 1
        self.data_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"seq": seq}), encoding="utf-8")
        return seq

    # ---------------------------------------------------------------- protocol steps
    def _call(self, msg: dict) -> dict:
        self.conn.send(msg)
        reply = self.conn.recv()
        if reply is None:
            raise ConnectionError("server closed the connection")
        return reply

    def register(self) -> bool:
        _, X_M = self.login_secret()
        reply = self._call({"type": "register", "X": format(X_M, "x")})
        self.log.info("register: sent X_M=%s -> %s", h8(X_M), "OK" if reply.get("ok") else reply.get("error"))
        return bool(reply.get("ok"))

    def login_interactive(self) -> bool:
        x_M, _ = self.login_secret()
        k, R = login.make_login_commitment(P, Q, G)
        challenge = self._call({"type": "login", "R": format(R, "x")})
        if challenge.get("type") != "challenge":
            self.log.info("login: refused before challenge: %s", challenge.get("error"))
            return False
        e = int(challenge["e"], 16)
        z = login.make_interactive_response(x_M, e, Q, k)
        reply = self._call({"type": "response", "z": format(z, "x")})
        self.log.info("login: R=%s e=%s z=%s -> %s", h8(R), h8(e), h8(z), "OK" if reply.get("ok") else "FAILED")
        return bool(reply.get("ok"))

    def login_noninteractive(self) -> bool:
        x_M, X_M = self.login_secret()
        nonce = self._call({"type": "login-ni"})
        if nonce.get("type") != "nonce":
            self.log.info("login-ni: refused before nonce: %s", nonce.get("error"))
            return False
        N = int(nonce["N"], 16)
        R, z = login.make_noninteractive_response(self.name, x_M, X_M, N, P, Q, G)
        reply = self._call({"type": "login-ni-response", "R": format(R, "x"), "z": format(z, "x")})
        self.log.info("login-ni: N=%s R=%s z=%s -> %s", h8(N), h8(R), h8(z), "OK" if reply.get("ok") else "FAILED")
        return bool(reply.get("ok"))

    def request(self, op: str, body: dict) -> dict:
        seq = self.next_seq()
        msg = signed_requests.sign_request(self.private_key, GROUP, self.name, seq, op, body)
        reply = self._call(msg)
        self.log.info("request seq %d %s %s -> %s", seq, op, json.dumps(body),
                      "OK" if reply.get("ok") else reply.get("error"))
        return reply


    # ---------------------------------------------------------------- Milestone 2
    def commitments(self) -> tuple[int, int, list[int]]:
        """(t, n, C): the founder's commitments, which the server gives to every member (M2 step 2).
        Accepted only with our GROUP and the founder's signature (founder.pub, received at setup)."""
        if self._commitments is None:
            reply = self.request("get-commitments", {})
            if not reply.get("ok"):
                raise ValueError(f"server did not send the commitments: {reply.get('error')}")
            doc = reply["commitments"]
            founder_pem = (self.public_dir / "founder.pub").read_text(encoding="utf-8")
            unsigned = {k: v for k, v in doc.items() if k != "sig"}
            sig_ok = doc.get("group") == GROUP and certificates.verify_signature(founder_pem, unsigned, doc.get("sig", ""))
            self.log.info("commitments from server: group %s, founder signature %s", doc.get("group"),
                          "OK" if sig_ok else "FAILED, rejected")
            if not sig_ok:
                raise ValueError("commitments are not signed by the founder for our GROUP")
            self._commitments = (doc["t"], doc["n"], [int(c, 16) for c in doc["C"]])
        return self._commitments

    def my_share(self) -> tuple[int, int]:
        """(i, s_i) from this member's own share.json, handed over by the founder."""
        share = json.loads((self.data_dir / "share.json").read_text(encoding="utf-8"))
        return share["i"], int(share["s"], 16)

    def check_share(self) -> bool:
        """g^s_i = h_i? If not, send a signed complaint and refuse to take part."""
        _, _, C = self.commitments()
        i, s_i = self.my_share()
        h_i = sharing.verification_key(C, i)
        if "no-share-check" in self.weak:
            self.log.info("share check SKIPPED (--weak no-share-check)")
            return True
        ok = sharing.verify_share(s_i, i, C, weak=self.weak)
        self.log.info("share check: g^s_%d=%s h_%d=%s: %s", i, h8(pow(G, s_i, P)), i, h8(h_i), "OK" if ok else "FAILED")
        if not ok:
            self.request("complaint", {"reason": f"share of {self.name} does not match the founder's commitments"})
            self.log.info("refusing to take part in openings until the founder fixes my share")
        return ok

    def open_vault(self) -> int | None:
        return self.request("open-vault", {}).get("opening")

    def send_share(self, number: int) -> bool:
        """Send d_i = c1^s_i (with its proof) for an opening: the vault, or a vote total."""
        if not self.check_share():
            return False
        target = self.request("get-opening", {"opening": number})
        if not target.get("ok"):
            return False
        _, _, C = self.commitments()
        i, s_i = self.my_share()
        c1 = int(target["c1"], 16)
        share = opening.make_decryption_share(s_i, i, c1, sharing.verification_key(C, i), self.weak, self.cheat)
        proof = share["proof"]
        if self.cheat:
            self.log.info("CHEATING: sending d_%d * g instead of d_%d", i, i)
        body = {"opening": number, "i": i, "d": format(share["d"], "x"),
                "proof": None if proof is None else {k: format(v, "x") for k, v in proof.items()}}
        return bool(self.request("decryption-share", body).get("ok"))

    # ---------------------------------------------------------------- Milestone 3
    def request_vote(self, amount: int, reason: str) -> int | None:
        return self.request("vote-request", {"amount": amount, "reason": reason}).get("vote")

    def vote(self, number: int, yes: bool) -> bool:
        """Encrypt v (1 yes, 0 no) under the vault key h = C_0 and send the signed ballot.
        The choice itself is never sent and never logged."""
        _, _, C = self.commitments()
        ballot = voting.make_ballot(self.private_key, self.name, number, 1 if yes else 0, C[0], self.weak)
        reply = self._call({"type": "ballot", "vote": number, "c1": format(ballot["c1"], "x"),
                            "c2": format(ballot["c2"], "x"), "sig": ballot["sig"]})
        self.log.info("ballot for vote %d sent: c1=%s c2=%s -> %s", number, h8(ballot["c1"]), h8(ballot["c2"]),
                      "accepted" if reply.get("ok") else reply.get("error"))
        if reply.get("opening"):
            self.log.info("all members voted: the total is opening %d", reply["opening"])
        return bool(reply.get("ok"))

    def close_vote(self, number: int) -> int | None:
        return self.request("close-vote", {"vote": number}).get("opening")


# -------------------------------------------------------------------- terminal commands
def check_share_after_login(client: MemberClient) -> None:
    """M2 step 3: every member checks its share as soon as it can talk to the server (A6: M4
    complains at setup). Skipped when the founder has not given this member a share."""
    if not (client.data_dir / "share.json").exists():
        return
    try:
        client.check_share()
    except (OSError, ValueError, KeyError) as exc:
        client.log.info("share check not possible yet: %s", exc)


def run_command(client: MemberClient, line: str) -> bool:
    """Run one typed command. Returns False when the member should quit."""
    words = line.split()
    if not words:
        return True
    cmd, args = words[0].lower(), words[1:]
    if cmd in ("quit", "exit"):
        return False
    if cmd == "register":
        client.register()
    elif cmd in ("login", "login-ni"):
        ok = client.login_interactive() if cmd == "login" else client.login_noninteractive()
        if ok:
            check_share_after_login(client)
    elif cmd == "spend" and args and args[0].isdigit():
        client.request("spend", {"amount": int(args[0]), "reason": " ".join(args[1:])})
    elif cmd == "check-share":
        client.check_share()
    elif cmd == "open":
        number = client.open_vault()
        print(f"opening {number}: members now type  share {number}")
    elif cmd == "share" and len(args) == 1 and args[0].isdigit():
        client.send_share(int(args[0]))
    elif cmd == "vote-request" and args and args[0].isdigit():
        number = client.request_vote(int(args[0]), " ".join(args[1:]))
        print(f"vote {number}: members now type  vote {number} yes|no")
    elif cmd == "vote" and len(args) == 2 and args[0].isdigit() and args[1].lower() in ("yes", "no"):
        client.vote(int(args[0]), args[1].lower() == "yes")
    elif cmd == "close-vote" and len(args) == 1 and args[0].isdigit():
        number = client.close_vote(int(args[0]))
        print(f"opening {number}: 3 members now type  share {number}")
    else:
        print(__doc__.split("commands typed in its terminal:")[1])
    return True


def keygen(name: str, log) -> None:
    key = channel.generate_p256_keypair()
    key_dir = DATA_DIR / name
    key_dir.mkdir(parents=True, exist_ok=True)
    certificates.save_private_key(key, key_dir / "key.pem")
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / f"{name}.pub.pem").write_text(certificates.public_key_pem(key.public_key()), encoding="utf-8")
    log.info("key pair created; public key in %s for the founder to certify", PUBLIC_DIR / f"{name}.pub.pem")


def run(name: str, host: str, port: int, weak: frozenset, cheat: bool, log) -> None:
    key = certificates.load_private_key(DATA_DIR / name / "key.pem")
    cert = json.loads((PUBLIC_DIR / f"{name}.cert.json").read_text(encoding="utf-8"))
    founder_pem = (PUBLIC_DIR / "founder.pub").read_text(encoding="utf-8")
    sock = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)
    sock.settimeout(None)
    try:
        conn = channel.client_handshake(sock, name, key, cert, founder_pem, weak)
    except Exception as exc:
        log.info("handshake with server REFUSED: %s", exc)
        sock.close()
        return
    log.info("secure channel established with %s on port %d (weak=%s)", conn.peer_name, port, sorted(weak) or "none")
    client = MemberClient(conn, name, key, DATA_DIR / name, log, weak=weak, cheat=cheat)
    try:
        while True:
            try:
                line = input(f"{name}> ")
            except EOFError:
                break
            if not run_command(client, line):
                break
    except Exception as exc:  # the server closed the channel (e.g. a changed or replayed frame)
        log.info("connection CLOSED: %s", exc)
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury member")
    parser.add_argument("command", nargs="?", choices=["run", "keygen"], default="run")
    parser.add_argument("--name", required=True, help="M1 .. Mn")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="5050 = server, 6000 = through Mallory")
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness (repeatable)")
    parser.add_argument("--cheat", action="store_true", help="attack A5: send d_i * g instead of d_i")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    if args.command == "keygen":
        keygen(args.name, log)
    else:
        run(args.name, args.host, args.port, frozenset(args.weak), args.cheat, log)


if __name__ == "__main__":
    main()
