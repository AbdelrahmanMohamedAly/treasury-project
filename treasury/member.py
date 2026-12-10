"""Treasury member program (M1 .. Mn): register, log in both ways, send signed requests.

    python -m treasury.member --name M1 keygen       # once: own P-256 key pair
    python -m treasury.member --name M1 [--port 6000] [--weak unsigned-handshake]

The member connects once, does Emad's signed handshake (channel.client_handshake), then reads
commands typed in its terminal:
    register                 send X_M = g^x_M once (x_M stays in runtime/data/<name>/login.json)
    login                    interactive login (R, then e, then z)
    login-ni                 non-interactive login (N, then R and z)
    spend <amount> <reason>  signed request, added to the server's ledger
    help, quit
"""
import argparse
import json
import socket
from pathlib import Path

from . import certificates, channel
from . import login
from . import requests as signed_requests
from .config import (DATA_DIR, G, GROUP, HOST, P, PUBLIC_DIR, Q, SERVER_PORT, WEAKNESS_NAMES,
                     SOCKET_TIMEOUT_SECONDS, validate_group)
from .logging_utils import get_logger


def h8(x: int) -> str:
    return format(x, "x")[:8]


class MemberClient:
    """Everything a member does over an established connection (real or test stand-in)."""

    def __init__(self, conn, name: str, private_key, data_dir: Path, log):
        self.conn = conn
        self.name = name
        self.private_key = private_key
        self.data_dir = Path(data_dir)
        self.log = log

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


# -------------------------------------------------------------------- terminal commands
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
    elif cmd == "login":
        client.login_interactive()
    elif cmd == "login-ni":
        client.login_noninteractive()
    elif cmd == "spend" and args and args[0].isdigit():
        client.request("spend", {"amount": int(args[0]), "reason": " ".join(args[1:])})
    else:
        print(__doc__.split("commands typed in its terminal:")[1])
    return True


def keygen(name: str, log) -> None:
    key = channel.generate_p256_keypair()
    key_dir = DATA_DIR / name
    key_dir.mkdir(parents=True, exist_ok=True)
    certificates.save_private_key(key, key_dir / "key.pem")
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / f"{name}.pub.pem").write_text(certificates.public_key_pem(key), encoding="utf-8")
    log.info("key pair created; public key in %s for the founder to certify", PUBLIC_DIR / f"{name}.pub.pem")


def run(name: str, host: str, port: int, weak: frozenset, log) -> None:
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
    client = MemberClient(conn, name, key, DATA_DIR / name, log)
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
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    if args.command == "keygen":
        keygen(args.name, log)
    else:
        run(args.name, args.host, args.port, frozenset(args.weak), log)


if __name__ == "__main__":
    main()
