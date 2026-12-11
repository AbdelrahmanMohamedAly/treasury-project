
"""Milestone 1: certificate creation, signing and verification."""

from dataclasses import dataclass, asdict
from datetime import date
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def save_private_key(key, path):
    """Save a private key in unencrypted PKCS8 PEM format."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)


def load_private_key(path):
    """Load a private key from a PEM file."""
    return serialization.load_pem_private_key(
        Path(path).read_bytes(),
        password=None,
    )


def public_key_pem(key) -> str:
    """Export a public key as a PEM string."""
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def load_public_key(pem: str):
    """Load a public key from a PEM string."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    return serialization.load_pem_public_key(pem)


def sign(private_key, value) -> str:
    """Sign canonical JSON using ECDSA with SHA-256. Return DER as hex."""
    signature = private_key.sign(
        canonical_json(value),
        ec.ECDSA(hashes.SHA256()),
    )
    return signature.hex()


def verify_signature(public_key_pem_value, value, sig_hex: str) -> bool:
    """Verify an ECDSA-SHA256 signature. Never raises."""
    try:
        if isinstance(public_key_pem_value, str):
            public_key = load_public_key(public_key_pem_value)
        else:
            public_key = public_key_pem_value

        signature = bytes.fromhex(sig_hex)
        public_key.verify(
            signature,
            canonical_json(value),
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (ValueError, TypeError, InvalidSignature, AttributeError):
        return False


def create_certificate(founder_private_key, name: str,
                       public_key_pem: str, expires: str) -> Certificate:
    """Create a certificate signed by the founder."""
    certificate = Certificate(
        group=GROUP,
        name=name,
        public_key=public_key_pem,
        expires=expires,
    )
    certificate.sig = sign(
        founder_private_key,
        certificate.unsigned_fields(),
    )
    return certificate


def verify_certificate(certificate: dict, founder_public_key_pem,
                       expected_name: str) -> bool:
    """Check founder signature, group, identity and expiry date."""
    try:
        if not isinstance(certificate, dict):
            return False

        required = {"group", "name", "public_key", "expires", "sig"}
        if not required.issubset(certificate):
            return False

        if certificate["group"] != GROUP:
            return False

        if certificate["name"] != expected_name:
            return False

        expiry = date.fromisoformat(certificate["expires"])
        if expiry < date.today():
            return False

        unsigned = {
            key: certificate[key]
            for key in ("group", "name", "public_key", "expires")
        }

        if not verify_signature(
            founder_public_key_pem,
            unsigned,
            certificate["sig"],
        ):
            return False

        # Ensure the certified public key is a valid PEM public key.
        load_public_key(certificate["public_key"])

        return True

    except (ValueError, TypeError, KeyError, AttributeError):
        return False
