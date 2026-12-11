"""Treasury server: login and signed requests (M1), opening the vault (M2), the vote (M3).

    python -m treasury.server keygen                 # once: own P-256 key pair
    python -m treasury.server [--port 5050] [--weak unsigned-handshake] [--weak no-encryption]

Every connection starts with Emad's signed handshake (channel.server_handshake). After it,
messages are JSON objects with a "type" field (formats in docs/TEAM_PLAN.md):
    register, login (interactive), login-ni (non-interactive), request (signed), ballot.
Signed-request ops: spend (M1); get-commitments, open-vault, get-opening, decryption-share, complaint (M2);
vote-request, close-vote (M3). Other weak modes used here: --weak no-proof (attack A5).
"""
import argparse
import json
import socket
import threading
from pathlib import Path

from . import certificates, channel
from . import login, opening, sharing, vault, voting
from . import requests as signed_requests
from .config import (DATA_DIR, G, GROUP, HOST, P, PUBLIC_DIR, Q, SERVER_PORT, WEAKNESS_NAMES,
                     group_element_ok, validate_group)
from .logging_utils import get_logger

NAME = "server"
VOTE_PASS_THRESHOLD = 3  # Milestone 3: the spending request passes if T is at least 3

# Message types handled outside the login flow: type -> function(server, session, msg) -> reply.
HANDLERS = {}
# Signed-request operations, run after the signature and seq are accepted:
# op -> function(server, session, request) -> dict merged into the reply.
REQUEST_OPS = {"spend": lambda server, session, request: {}}


def h8(x: int) -> str:
    """First 8 hex digits, for log lines."""
    return format(x, "x")[:8]


class Rejected(Exception):
    """A request op refuses the request: logged, replied with ok=false, not added to the ledger."""


def short(value) -> str:
    """JSON for a log line, with long hex numbers cut to their first 8 digits (Overview: logs)."""
    def cut(v):
        if isinstance(v, dict):
            return {k: cut(x) for k, x in v.items()}
        if isinstance(v, list):
            return [cut(x) for x in v]
        if isinstance(v, str) and len(v) > 16:
            return v[:8] + ".."
        return v
    return json.dumps(cut(value))


def result(ok: bool, error: str | None = None, **extra) -> dict:
    reply = {"type": "result", "ok": ok}
    if error:
        reply["error"] = error
    reply.update(extra)
    return reply


class ServerState:
    """Registered login keys, last seq per member, used login nonces, and the ledger.
    Saved to runtime/data/server/state.json so a restart (e.g. between the weak and the secure
    run of an attack) keeps the first X_M of each member."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.members: dict[str, dict] = {}   # name -> {"X": int, "last_seq": int}
        self.used_nonces: set[int] = set()
        self.ledger: list[dict] = []
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.members = {n: {"X": int(m["X"], 16), "last_seq": m["last_seq"]}
                            for n, m in data.get("members", {}).items()}
            self.used_nonces = {int(n, 16) for n in data.get("used_nonces", [])}
            self.ledger = data.get("ledger", [])

    def save(self) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            data = {"members": {n: {"X": format(m["X"], "x"), "last_seq": m["last_seq"]}
                                for n, m in self.members.items()},
                    "used_nonces": [format(n, "x") for n in sorted(self.used_nonces)],
                    "ledger": self.ledger}
            self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")


class Session:
    """One member connection."""

    def __init__(self, conn):
        self.conn = conn
        self.name = conn.peer_name
        self.public_key_pem = conn.peer_certificate["public_key"]
        self.logged_in = False


class TreasuryServer:
    def __init__(self, state: ServerState, log, weak=frozenset(), public_dir: Path = PUBLIC_DIR):
        self.state = state
        self.log = log
        self.weak = frozenset(weak)
        self.public_dir = Path(public_dir)
        self.openings: dict[int, dict] = {}  # number -> {"kind", "c1", "c2", "vote", "shares", "done"}
        self.votes: dict[int, dict] = {}     # number -> {"request", "by", "ballots", "status", "opening"}

    # ---------------------------------------------------------------- connection loop
    def serve(self, conn) -> None:
        """Handle one established connection until it closes."""
        session = Session(conn)
        try:
            while True:
                try:
                    msg = conn.recv()
                    if msg is None:
                        self.log.info("%s disconnected", session.name)
                        return
                    conn.send(self.dispatch(session, msg))
                except Exception as exc:  # bad frame (changed / replayed / wrong counter) or broken socket
                    self.log.info("connection with %s CLOSED: %s", session.name, exc)
                    return
        finally:
            conn.close()

    def dispatch(self, session: Session, msg) -> dict:
        kind = msg.get("type") if isinstance(msg, dict) else None
        try:
            if kind == "register":
                return self.handle_register(session, msg)
            if kind == "login":
                return self.handle_login_interactive(session, msg)
            if kind == "login-ni":
                return self.handle_login_noninteractive(session)
            if not session.logged_in:
                self.log.info("%s sent %r before logging in: rejected", session.name, kind)
                return result(False, "log in first")
            if kind == "request":
                return self.handle_request(session, msg)
            if kind in HANDLERS:
                return HANDLERS[kind](self, session, msg)
            return result(False, f"unknown message type {kind!r}")
        except Rejected as exc:
            self.log.info("%r from %s refused: %s", kind, session.name, exc)
            return result(False, str(exc))
        except FileNotFoundError as exc:
            self.log.info("%r from %s refused: founder setup files missing (%s)", kind, session.name, exc.filename)
            return result(False, "run the founder setup first")
        except (KeyError, TypeError, ValueError) as exc:
            self.log.info("malformed %r message from %s: %s", kind, session.name, exc)
            return result(False, f"malformed message: {exc}")

    # ---------------------------------------------------------------- registration
    def handle_register(self, session: Session, msg: dict) -> dict:
        X = int(msg["X"], 16)
        if not group_element_ok(X):
            self.log.info("register %s: X=%s is not a valid group element, rejected", session.name, h8(X))
            return result(False, "X is not a valid group element")
        with self.state.lock:
            if session.name in self.state.members:
                self.log.info("register %s: already registered, keeping the first X_M, rejected", session.name)
                return result(False, "already registered")
            self.state.members[session.name] = {"X": X, "last_seq": 0}
            self.state.save()
        self.log.info("register %s: X_M=%s stored", session.name, h8(X))
        return result(True)

    def _login_key(self, session: Session) -> int:
        with self.state.lock:
            member = self.state.members.get(session.name)
        if member is None:
            raise ValueError(f"{session.name} is not registered")
        return member["X"]

    # ---------------------------------------------------------------- interactive login
    def handle_login_interactive(self, session: Session, msg: dict) -> dict:
        X = self._login_key(session)
        R = int(msg["R"], 16)
        e = login.make_challenge()
        session.conn.send({"type": "challenge", "e": format(e, "x")})
        response = session.conn.recv()
        if not isinstance(response, dict) or response.get("type") != "response":
            raise ValueError("expected a response message")
        z = int(response["z"], 16)
        ok = login.verify_interactive_login(R, z, e, X, P, Q, G)
        self.log.info("login %s: R=%s e=%s z=%s g^z = R*X^e: %s",
                      session.name, h8(R), h8(e), h8(z), "OK" if ok else "FAILED")
        return self._finish_login(session, ok)

    # ---------------------------------------------------------------- non-interactive login
    def handle_login_noninteractive(self, session: Session) -> dict:
        X = self._login_key(session)
        N = login.make_nonce()
        session.conn.send({"type": "nonce", "N": format(N, "x")})
        response = session.conn.recv()
        if not isinstance(response, dict) or response.get("type") != "login-ni-response":
            raise ValueError("expected a login-ni-response message")
        R, z = int(response["R"], 16), int(response["z"], 16)
        with self.state.lock:
            if N in self.state.used_nonces:
                self.log.info("login-ni %s: N=%s already used, rejected", session.name, h8(N))
                return self._finish_login(session, False)
            ok = login.verify_noninteractive_login(session.name, X, R, z, N, P, Q, G)
            if ok:
                self.state.used_nonces.add(N)
                self.state.save()
        e = login.login_hash(session.name, X, R, N, Q)
        self.log.info("login-ni %s: N=%s R=%s e=H(login,%s,X,R,N)=%s z=%s g^z = R*X^e: %s",
                      session.name, h8(N), h8(R), session.name, h8(e), h8(z), "OK" if ok else "FAILED")
        return self._finish_login(session, ok)

    def _finish_login(self, session: Session, ok: bool) -> dict:
        session.logged_in = ok
        self.log.info("login %s %s", session.name, "OK" if ok else "FAILED")
        return result(ok, None if ok else "login failed")

    # ---------------------------------------------------------------- signed requests
    def handle_request(self, session: Session, msg: dict) -> dict:
        op, seq = msg.get("op"), msg.get("seq")
        with self.state.lock:
            last = self.state.members[session.name]["last_seq"]
            problem = signed_requests.request_problem(session.public_key_pem, session.name, msg, last)
            if problem:
                self.log.info("request %s seq %s %s: %s, rejected", session.name, seq, op, problem)
                return result(False, problem)
            if op not in REQUEST_OPS:
                self.log.info("request %s seq %s %s: signature OK but unknown op, rejected", session.name, seq, op)
                return result(False, f"unknown op {op!r}")
            self.state.members[session.name]["last_seq"] = seq  # a valid signature uses up its seq
            self.log.info("request %s seq %d %s %s: signature OK", session.name, seq, op, short(msg["body"]))
            try:
                extra = REQUEST_OPS[op](self, session, msg) or {}
            except Rejected as exc:
                self.state.save()
                self.log.info("request %s seq %d %s: refused: %s", session.name, seq, op, exc)
                return result(False, str(exc))
            self.state.ledger.append({"name": session.name, "seq": seq, "op": op, "body": msg["body"]})
            self.state.save()
            self.log.info("request %s seq %d %s: signature OK, added to ledger (entry %d)",
                          session.name, seq, op, len(self.state.ledger))
        return result(True, **extra)

    # ---------------------------------------------------------------- M2/M3 shared helpers
    def public_setup(self) -> dict:
        """t, n, commitments C and the vault that the founder uploaded to the server's folder.
        Both files must carry GROUP and the founder's signature."""
        founder_pem = (self.public_dir / "founder.pub").read_text(encoding="utf-8")
        docs = {}
        for name in ("commitments", "vault"):
            doc = json.loads((self.state.path.parent / f"{name}.json").read_text(encoding="utf-8"))
            unsigned = {k: v for k, v in doc.items() if k != "sig"}
            if doc.get("group") != GROUP or not certificates.verify_signature(founder_pem, unsigned, doc.get("sig", "")):
                raise Rejected(f"{name}.json is not signed by the founder for GROUP {GROUP}")
            docs[name] = doc
        com = docs["commitments"]
        return {"t": com["t"], "n": com["n"], "C": [int(c, 16) for c in com["C"]], "vault": docs["vault"],
                "commitments_doc": com}

    def new_opening(self, kind: str, c1: int, c2: int, vote: int | None = None) -> int:
        number = len(self.openings) + 1
        self.openings[number] = {"kind": kind, "c1": c1, "c2": c2, "vote": vote, "shares": {}, "done": False}
        return number

    def finish_opening(self, number: int, op: dict, setup: dict) -> None:
        """Called once t decryption shares are accepted: combine them, then open the vault or count the vote."""
        ids = list(op["shares"])[: setup["t"]]
        names = ", ".join(f"M{i}" for i in ids)
        lambdas = " ".join(f"lambda_{i}={h8(sharing.lagrange_coefficient(i, ids, Q))}" for i in ids)
        m = opening.combine_decryption_shares(op["c2"], {i: op["shares"][i] for i in ids})
        op["done"] = True
        self.log.info("opening %d: combining %s: %s D=prod d_i^lambda_i, m=c2*D^-1=%s", number, names, lambdas, h8(m))
        if op["kind"] == "vault":
            try:
                data = vault.open_vault(setup["vault"], m)
            except Exception:
                op["result"] = "failed"
                self.log.info("VAULT FAILED to open with %s: AES-GCM rejected the key from m", names)
                return
            out = self.state.path.parent / f"opened_vault_{number}.txt"
            out.write_bytes(data)
            op["result"] = "opened"
            self.log.info("VAULT OPENED by %s: %r (saved to %s)", names, data[:60].decode("utf-8", "replace"), out)
        else:
            vote = self.votes[op["vote"]]
            T = voting.find_total(m, setup["n"])
            if T is None:
                vote["result"] = "invalid"
                self.log.info("VOTE %d: no T in 0..%d with g^T = m, the total is invalid", op["vote"], setup["n"])
                return
            passed = T >= VOTE_PASS_THRESHOLD
            vote["result"] = {"yes": T, "ballots": len(vote["ballots"]), "passed": passed}
            self.log.info("VOTE %d (%s): g^T = m for T=%d -> %d yes of %d ballots -> %s", op["vote"],
                          json.dumps(vote["request"]), T, T, len(vote["ballots"]), "PASSED" if passed else "REJECTED")

    def close_vote(self, number: int, setup: dict) -> int:
        """Multiply all ballots into (C1, C2) and start a decryption of the total."""
        vote = self.votes[number]
        if vote["status"] == "closed":
            return vote["opening"]
        C1, C2 = voting.aggregate_ballots(list(vote["ballots"].values()))
        vote["status"] = "closed"
        vote["opening"] = self.new_opening("vote", C1, C2, vote=number)
        self.log.info("vote %d closed with %d ballots: C1=prod c1=%s C2=prod c2=%s -> opening %d needs %d decryption shares",
                      number, len(vote["ballots"]), h8(C1), h8(C2), vote["opening"], setup["t"])
        return vote["opening"]


# -------------------------------------------------------------------- Milestone 2: opening the vault
def _member_index(name: str) -> int:
    if not (name.startswith("M") and name[1:].isdigit()):
        raise Rejected(f"{name} is not a member")
    return int(name[1:])


def op_open_vault(server: TreasuryServer, session: Session, request: dict) -> dict:
    setup = server.public_setup()
    v = setup["vault"]
    number = server.new_opening("vault", int(v["c1"], 16), int(v["c2"], 16))
    server.log.info("opening %d: %s asks to open the vault, c1=%s; %d members must send decryption shares",
                    number, session.name, h8(int(v["c1"], 16)), setup["t"])
    return {"opening": number}


def op_get_commitments(server: TreasuryServer, session: Session, request: dict) -> dict:
    """M2 step 2: the server gives every member the founder's signed commitments C_0..C_{t-1}."""
    doc = server.public_setup()["commitments_doc"]
    server.log.info("commitments sent to %s: t=%d n=%d C_0=h=%s (signed by the founder)",
                    session.name, doc["t"], doc["n"], doc["C"][0][:8])
    return {"commitments": doc}


def op_get_opening(server: TreasuryServer, session: Session, request: dict) -> dict:
    number = int(request["body"]["opening"])
    op = server.openings.get(number)
    if op is None:
        raise Rejected(f"no opening {number}")
    return {"opening": number, "kind": op["kind"], "c1": format(op["c1"], "x"), "done": op["done"]}


def op_decryption_share(server: TreasuryServer, session: Session, request: dict) -> dict:
    body = request["body"]
    number = int(body["opening"])
    op = server.openings.get(number)
    if op is None:
        raise Rejected(f"no opening {number}")
    if op["done"]:
        raise Rejected(f"opening {number} is already finished")
    i = _member_index(session.name)
    if int(body["i"]) != i:
        raise Rejected(f"{session.name} sent a share for index {body['i']}")
    if i in op["shares"]:
        raise Rejected(f"{session.name} already sent a share for opening {number}")
    setup = server.public_setup()
    if not 1 <= i <= setup["n"]:
        raise Rejected(f"{session.name} is not one of the n={setup['n']} members")
    d = int(body["d"], 16)
    raw = body.get("proof")
    proof = None if raw is None else {k: int(raw[k], 16) for k in ("T1", "T2", "z")}
    h_i = sharing.verification_key(setup["C"], i)
    if not opening.verify_decryption_share(i, op["c1"], h_i, d, proof, server.weak):
        server.log.info("decryption share from %s for opening %d: d=%s h_i=%s proof FAILED, rejected",
                        session.name, number, h8(d), h8(h_i))
        raise Rejected("decryption share proof FAILED")
    if "no-proof" in server.weak:
        server.log.info("decryption share from %s for opening %d: d=%s accepted WITHOUT a proof (--weak no-proof)",
                        session.name, number, h8(d))
    else:
        server.log.info("decryption share from %s for opening %d: d=%s T1=%s T2=%s z=%s "
                        "g^z = T1*h_i^e and c1^z = T2*d^e: proof OK, accepted",
                        session.name, number, h8(d), h8(proof["T1"]), h8(proof["T2"]), h8(proof["z"]))
    op["shares"][i] = d
    if len(op["shares"]) >= setup["t"]:
        server.finish_opening(number, op, setup)
    return {"opening": number, "accepted": len(op["shares"]), "needed": setup["t"], "result": op.get("result")}


def op_complaint(server: TreasuryServer, session: Session, request: dict) -> dict:
    server.log.info("COMPLAINT from %s: %s", session.name, request["body"].get("reason", ""))
    return {}


# -------------------------------------------------------------------- Milestone 3: the vote
def op_vote_request(server: TreasuryServer, session: Session, request: dict) -> dict:
    body = request["body"]
    number = len(server.votes) + 1
    server.votes[number] = {"request": {"amount": body["amount"], "reason": body.get("reason", "")},
                            "by": session.name, "ballots": {}, "status": "open", "opening": None}
    server.log.info("vote %d opened by %s on spending request %s", number, session.name, json.dumps(body))
    return {"vote": number}


def op_close_vote(server: TreasuryServer, session: Session, request: dict) -> dict:
    number = int(request["body"]["vote"])
    if number not in server.votes:
        raise Rejected(f"no vote {number}")
    if not server.votes[number]["ballots"]:
        raise Rejected(f"vote {number} has no ballots")
    return {"opening": server.close_vote(number, server.public_setup())}


def handle_ballot(server: TreasuryServer, session: Session, msg: dict) -> dict:
    """{"type": "ballot", "vote", "c1", "c2", "sig"}: its own ballot signature, not a signed request.
    The server never learns or logs the vote itself."""
    with server.state.lock:
        number = int(msg["vote"])
        vote = server.votes.get(number)
        if vote is None or vote["status"] != "open":
            server.log.info("ballot from %s for vote %s: vote not open, rejected", session.name, number)
            return result(False, f"vote {number} is not open")
        if session.name in vote["ballots"]:
            server.log.info("ballot from %s for vote %d: already voted, rejected", session.name, number)
            return result(False, "one ballot per member")
        c1, c2 = int(msg["c1"], 16), int(msg["c2"], 16)
        ok = voting.verify_ballot(session.public_key_pem, session.name, number, c1, c2, msg.get("sig"), server.weak)
        if not ok:
            server.log.info("ballot from %s for vote %d: c1=%s c2=%s signature FAILED, rejected",
                            session.name, number, h8(c1), h8(c2))
            return result(False, "ballot signature FAILED")
        vote["ballots"][session.name] = (c1, c2)
        setup = server.public_setup()
        server.log.info("ballot from %s for vote %d: c1=%s c2=%s signature %s, accepted (%d of %d)",
                        session.name, number, h8(c1), h8(c2),
                        "NOT CHECKED (--weak unsigned-ballots)" if "unsigned-ballots" in server.weak else "OK",
                        len(vote["ballots"]), setup["n"])
        extra = {}
        if len(vote["ballots"]) >= setup["n"]:
            extra["opening"] = server.close_vote(number, setup)
        return result(True, **extra)


REQUEST_OPS.update({
    "open-vault": op_open_vault,
    "get-commitments": op_get_commitments,
    "get-opening": op_get_opening,
    "decryption-share": op_decryption_share,
    "complaint": op_complaint,
    "vote-request": op_vote_request,
    "close-vote": op_close_vote,
})
HANDLERS["ballot"] = handle_ballot


# -------------------------------------------------------------------- program entry point
def keygen(log) -> None:
    key = channel.generate_p256_keypair()
    key_dir = DATA_DIR / NAME
    key_dir.mkdir(parents=True, exist_ok=True)
    certificates.save_private_key(key, key_dir / "key.pem")
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / f"{NAME}.pub.pem").write_text(certificates.public_key_pem(key.public_key()), encoding="utf-8")
    log.info("key pair created; public key in %s for the founder to certify", PUBLIC_DIR / f"{NAME}.pub.pem")


def member_names() -> set[str]:
    """The members the server expects: M1 .. Mn, the names the founder certified (M<i>.cert.json)."""
    names = set()
    i = 1
    while (PUBLIC_DIR / f"M{i}.cert.json").exists():
        names.add(f"M{i}")
        i += 1
    return names


def run(host: str, port: int, weak: frozenset, log) -> None:
    key = certificates.load_private_key(DATA_DIR / NAME / "key.pem")
    cert = json.loads((PUBLIC_DIR / f"{NAME}.cert.json").read_text(encoding="utf-8"))
    founder_pem = (PUBLIC_DIR / "founder.pub").read_text(encoding="utf-8")
    server = TreasuryServer(ServerState(DATA_DIR / NAME / "state.json"), log, weak)

    def handle(sock, address):
        try:
            conn = channel.server_handshake(sock, key, cert, founder_pem, weak, allowed_names=member_names())
        except Exception as exc:
            log.info("handshake from %s:%d REFUSED: %s", address[0], address[1], exc)
            sock.close()
            return
        peer = conn.peer_certificate
        log.info("handshake from %s: certificate OK (group %s, expires %s), signature %s",
                 conn.peer_name, peer.get("group"), peer.get("expires"),
                 "NOT CHECKED (--weak unsigned-handshake)" if "unsigned-handshake" in weak else "OK")
        log.info("secure channel established with %s", conn.peer_name)
        server.serve(conn)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen()
        log.info("listening on %s:%d group=%s weak=%s", host, port, GROUP, sorted(weak) or "none")
        while True:
            sock, address = listener.accept()
            threading.Thread(target=handle, args=(sock, address), daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury server")
    parser.add_argument("command", nargs="?", choices=["run", "keygen"], default="run")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness (repeatable)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(NAME)
    if args.command == "keygen":
        keygen(log)
    else:
        run(args.host, args.port, frozenset(args.weak), log)


if __name__ == "__main__":
    main()
