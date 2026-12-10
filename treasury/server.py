"""Treasury server: registration, both logins, signed requests and the ledger (Milestone 1).

    python -m treasury.server keygen                 # once: own P-256 key pair
    python -m treasury.server [--port 5050] [--weak unsigned-handshake] [--weak no-encryption]

Every connection starts with Emad's signed handshake (channel.server_handshake). After it,
messages are JSON objects with a "type" field (formats in docs/TEAM_PLAN.md):
    register, login (interactive), login-ni (non-interactive), request (signed).
Other milestones add request ops to REQUEST_OPS and message types to HANDLERS.
"""
import argparse
import json
import socket
import threading
from pathlib import Path

from . import certificates, channel
from . import login
from . import requests as signed_requests
from .config import (DATA_DIR, G, GROUP, HOST, P, PUBLIC_DIR, Q, SERVER_PORT, WEAKNESS_NAMES,
                     group_element_ok, validate_group)
from .logging_utils import get_logger

NAME = "server"

# Message types handled outside the login flow: type -> function(server, session, msg) -> reply.
HANDLERS = {}
# Signed-request operations, run after the signature and seq are accepted:
# op -> function(server, session, request) -> dict merged into the reply.
REQUEST_OPS = {"spend": lambda server, session, request: {}}


def h8(x: int) -> str:
    """First 8 hex digits, for log lines."""
    return format(x, "x")[:8]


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
    def __init__(self, state: ServerState, log, weak=frozenset()):
        self.state = state
        self.log = log
        self.weak = frozenset(weak)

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
            self.state.members[session.name]["last_seq"] = seq
            self.state.ledger.append({"name": session.name, "seq": seq, "op": op, "body": msg["body"]})
            self.state.save()
            self.log.info("request %s seq %d %s %s: signature OK, added to ledger (entry %d)",
                          session.name, seq, op, json.dumps(msg["body"]), len(self.state.ledger))
            extra = REQUEST_OPS[op](self, session, msg)
        return result(True, **(extra or {}))


# -------------------------------------------------------------------- program entry point
def keygen(log) -> None:
    key = channel.generate_p256_keypair()
    key_dir = DATA_DIR / NAME
    key_dir.mkdir(parents=True, exist_ok=True)
    certificates.save_private_key(key, key_dir / "key.pem")
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / f"{NAME}.pub.pem").write_text(certificates.public_key_pem(key), encoding="utf-8")
    log.info("key pair created; public key in %s for the founder to certify", PUBLIC_DIR / f"{NAME}.pub.pem")


def run(host: str, port: int, weak: frozenset, log) -> None:
    key = certificates.load_private_key(DATA_DIR / NAME / "key.pem")
    cert = json.loads((PUBLIC_DIR / f"{NAME}.cert.json").read_text(encoding="utf-8"))
    founder_pem = (PUBLIC_DIR / "founder.pub").read_text(encoding="utf-8")
    server = TreasuryServer(ServerState(DATA_DIR / NAME / "state.json"), log, weak)

    def handle(sock, address):
        try:
            conn = channel.server_handshake(sock, key, cert, founder_pem, weak)
        except Exception as exc:
            log.info("handshake from %s:%d REFUSED: %s", address[0], address[1], exc)
            sock.close()
            return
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
