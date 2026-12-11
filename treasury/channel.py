
"""Milestone 1: signed P-256 handshake and encrypted connection."""

import hashlib
import json
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP, MAX_FRAME_BYTES
from .encoding import canonical_json
from .framing import recv_exact, recv_json, send_json
from .certificates import (
    sign,
    verify_signature,
    verify_certificate,
)


class ChannelError(Exception):
    """Raised when the secure channel protocol fails."""


def generate_p256_keypair():
    """Generate a P-256 private key."""
    return ec.generate_private_key(ec.SECP256R1())


def _cert_dict(certificate):
    if hasattr(certificate, "to_dict"):
        return certificate.to_dict()
    return certificate


def _public_point_hex(private_key):
    public_key = private_key.public_key()
    point = public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return point.hex()


def _load_point(point_hex):
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            bytes.fromhex(point_hex),
        )
    except Exception as exc:
        raise ChannelError("Invalid P-256 public point") from exc


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(
    shared_secret: bytes,
    member_name: str,
    X_hex: str,
    Y_hex: str,
) -> tuple[bytes, bytes]:
    """Derive member-to-server and server-to-member keys exactly as specified."""
    transcript = build_handshake_transcript(member_name, X_hex, Y_hex)
    transcript_hash = hashlib.sha256(canonical_json(transcript)).digest()

    info = (
        b"ICS505|"
        + GROUP.encode("utf-8")
        + b"|channel|"
        + transcript_hash
    )

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=info,
    ).derive(shared_secret)

    return material[:32], material[32:]


class SecureChannel:
    """AES-256-GCM with strict per-direction counters."""

    def __init__(self, send_key: bytes, receive_key: bytes):
        if len(send_key) != 32 or len(receive_key) != 32:
            raise ValueError("AES-256-GCM keys must be 32 bytes")

        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0
        self.encryptor = AESGCM(send_key)
        self.decryptor = AESGCM(receive_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes")

        if self.send_counter >= 2**96:
            raise ChannelError("Send counter exhausted")

        nonce = self.send_counter.to_bytes(12, "big")
        ciphertext = self.encryptor.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return nonce + ciphertext

    def decrypt(self, frame: bytes) -> bytes:
        if not isinstance(frame, bytes) or len(frame) < 28:
            raise ChannelError("Invalid encrypted frame")

        nonce = frame[:12]
        ciphertext = frame[12:]
        expected = self.receive_counter.to_bytes(12, "big")

        if nonce != expected:
            raise ChannelError("Replayed or out-of-order frame")

        try:
            plaintext = self.decryptor.decrypt(nonce, ciphertext, None)
        except Exception as exc:
            raise ChannelError("Authentication failed") from exc

        self.receive_counter += 1
        return plaintext


class SecureConnection:
    """JSON messages carried over an encrypted or explicitly weak connection."""

    def __init__(
        self,
        sock,
        channel,
        peer_name,
        peer_certificate,
        weak=frozenset(),
    ):
        self.sock = sock
        self.channel = channel
        self.peer_name = peer_name
        self.peer_certificate = peer_certificate
        self.weak = frozenset(weak)

    def send(self, obj):
        try:
            if "no-encryption" in self.weak:
                send_json(self.sock, obj)
                return

            plaintext = json.dumps(
                obj, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")

            frame = self.channel.encrypt(plaintext)

            if len(frame) > MAX_FRAME_BYTES:
                raise ChannelError("Encrypted frame too large")

            self.sock.sendall(struct.pack(">I", len(frame)) + frame)

        except ChannelError:
            raise
        except Exception as exc:
            raise ChannelError("Failed to send secure message") from exc

    def recv(self):
        try:
            if "no-encryption" in self.weak:
                return recv_json(self.sock)

            header = recv_exact(self.sock, 4)
            if not header:
                return None

            (length,) = struct.unpack(">I", header)

            if length < 28 or length > MAX_FRAME_BYTES:
                raise ChannelError("Invalid encrypted frame length")

            frame = recv_exact(self.sock, length)
            if not frame:
                raise ChannelError("Connection closed during frame")

            plaintext = self.channel.decrypt(frame)

            try:
                value = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ChannelError("Invalid encrypted JSON") from exc

            if not isinstance(value, dict):
                raise ChannelError("Message must be a JSON object")

            return value

        except ChannelError:
            raise
        except Exception as exc:
            raise ChannelError("Failed to receive secure message") from exc

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def client_handshake(
    sock,
    name,
    private_key,
    certificate,
    founder_public_key_pem,
    weak=frozenset(),
):
    """Perform the member side of the three-message handshake."""
    weak = frozenset(weak)
    certificate = _cert_dict(certificate)

    try:
        if not verify_certificate(certificate, founder_public_key_pem, name):
            raise ChannelError("Member certificate is invalid")

        ephemeral_private = generate_p256_keypair()
        X_hex = _public_point_hex(ephemeral_private)

        # Message 1: member certificate and ephemeral public key.
        send_json(sock, {"cert": certificate, "X": X_hex})

        # Message 2: server certificate, ephemeral key and signature.
        response = recv_json(sock)
        if not isinstance(response, dict):
            raise ChannelError("Missing server handshake response")

        server_cert = response.get("cert")
        Y_hex = response.get("Y")
        server_sig = response.get("sig")

        if not isinstance(server_cert, dict) or not isinstance(Y_hex, str):
            raise ChannelError("Malformed server handshake response")

        if not verify_certificate(
            server_cert, founder_public_key_pem, "server"
        ):
            raise ChannelError("Server certificate is invalid")

        transcript = ["hs-server", GROUP, name, X_hex, Y_hex]

        if "unsigned-handshake" not in weak:
            if not verify_signature(
                server_cert["public_key"], transcript, server_sig
            ):
                raise ChannelError("Server handshake signature is invalid")

        # Message 3: member signs the same exchange.
        member_transcript = ["hs-member", GROUP, name, X_hex, Y_hex]
        member_sig = (
            None
            if "unsigned-handshake" in weak
            else sign(private_key, member_transcript)
        )
        send_json(sock, {"sig": member_sig})

        server_point = _load_point(Y_hex)
        shared_secret = ephemeral_private.exchange(
            ec.ECDH(), server_point
        )

        member_to_server, server_to_member = derive_directional_keys(
            shared_secret, name, X_hex, Y_hex
        )

        return SecureConnection(
            sock,
            SecureChannel(member_to_server, server_to_member),
            "server",
            server_cert,
            weak,
        )

    except Exception as exc:
        sock.close()
        if isinstance(exc, ChannelError):
            raise
        raise ChannelError("Client handshake failed") from exc


def server_handshake(
    sock,
    private_key,
    certificate,
    founder_public_key_pem,
    weak=frozenset(),
    allowed_names=None,
):
    """Perform the server side of the three-message handshake.

    allowed_names: the member names the server expects (M1 .. Mn). A founder-signed
    certificate for any other name (e.g. "M99" or "server") is refused."""
    weak = frozenset(weak)
    certificate = _cert_dict(certificate)

    try:
        if not verify_certificate(
            certificate, founder_public_key_pem, "server"
        ):
            raise ChannelError("Server certificate is invalid")

        # Message 1: receive member certificate and ephemeral key.
        request = recv_json(sock)
        if not isinstance(request, dict):
            raise ChannelError("Missing member handshake request")

        member_cert = request.get("cert")
        X_hex = request.get("X")

        if not isinstance(member_cert, dict) or not isinstance(X_hex, str):
            raise ChannelError("Malformed member handshake request")

        member_name = member_cert.get("name")

        if allowed_names is not None and member_name not in allowed_names:
            raise ChannelError(
                f"certificate name {member_name!r} is not one of the expected members"
            )

        if not isinstance(member_name, str) or not verify_certificate(
            member_cert, founder_public_key_pem, member_name
        ):
            raise ChannelError("Member certificate is invalid")

        member_point = _load_point(X_hex)

        ephemeral_private = generate_p256_keypair()
        Y_hex = _public_point_hex(ephemeral_private)

        transcript = ["hs-server", GROUP, member_name, X_hex, Y_hex]
        server_sig = (
            None
            if "unsigned-handshake" in weak
            else sign(private_key, transcript)
        )

        # Message 2: server certificate, ephemeral key and signature.
        send_json(sock, {
            "cert": certificate,
            "Y": Y_hex,
            "sig": server_sig,
        })

        # Message 3: verify member's signature.
        final_message = recv_json(sock)
        if not isinstance(final_message, dict):
            raise ChannelError("Missing member handshake signature")

        member_sig = final_message.get("sig")
        member_transcript = [
            "hs-member", GROUP, member_name, X_hex, Y_hex
        ]

        if "unsigned-handshake" not in weak:
            if not verify_signature(
                member_cert["public_key"],
                member_transcript,
                member_sig,
            ):
                raise ChannelError("Member handshake signature is invalid")

        shared_secret = ephemeral_private.exchange(
            ec.ECDH(), member_point
        )

        member_to_server, server_to_member = derive_directional_keys(
            shared_secret, member_name, X_hex, Y_hex
        )

        return SecureConnection(
            sock,
            SecureChannel(server_to_member, member_to_server),
            member_name,
            member_cert,
            weak,
        )

    except Exception as exc:
        sock.close()
        if isinstance(exc, ChannelError):
            raise
        raise ChannelError("Server handshake failed") from exc
