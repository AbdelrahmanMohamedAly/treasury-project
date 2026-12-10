"""Test-only stand-ins for code other people own, so Abdelrahman's part can be tested now.

- PlainConnection: same send / recv / close / peer_name / peer_certificate as Emad's
  SecureConnection, but over the starter's plain JSON framing (no encryption).
- patch_certificates(): Emad's certificates.sign / verify_signature / key helpers, using
  `cryptography` directly, as fixed in docs/TEAM_PLAN.md.
Delete this file's use from a test once the real code is merged, if you want to test against it.
"""
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates
from treasury.encoding import canonical_json
from treasury.framing import recv_json, send_json


class PlainConnection:
    def __init__(self, sock, peer_name: str, peer_certificate: dict):
        self.sock = sock
        self.peer_name = peer_name
        self.peer_certificate = peer_certificate

    def send(self, obj: dict) -> None:
        send_json(self.sock, obj)

    def recv(self):
        return recv_json(self.sock)

    def close(self) -> None:
        self.sock.close()


def generate_key():
    return ec.generate_private_key(ec.SECP256R1())


def public_key_pem(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sign(private_key, value) -> str:
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify_signature(public_key_pem_str: str, value, sig_hex: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_key_pem_str.encode())
        key.verify(bytes.fromhex(sig_hex), canonical_json(value), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def patch_certificates():
    """Context manager / decorator that puts the stand-ins into treasury.certificates."""
    return mock.patch.multiple(certificates, create=True, sign=sign, verify_signature=verify_signature,
                               public_key_pem=public_key_pem)
