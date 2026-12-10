"""Milestone 2 encrypted vault creation and opening."""

import hashlib
import secrets

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
except ModuleNotFoundError as exc:
    raise ImportError(
        "The 'cryptography' package is required; install it with 'pip install cryptography'."
    ) from exc

from treasury.config import G, P, Q, group_element_ok


def _derive_vault_key(m: int) -> bytes:
    """Derive a 32-byte AES-256 key deterministically from reconstructed value m."""
    m_bytes = m.to_bytes((m.bit_length() + 7) // 8 or 1, "big")
    return hashlib.sha256(b"ICS505|vault-key|" + m_bytes).digest()


def make_vault(h: int, data: bytes) -> dict:
    """Encrypt vault bytes under a key derived from m and erase u, r, and m inside."""
    if not group_element_ok(h):
        raise ValueError("Invalid treasury public key h")

    r = secrets.randbelow(Q - 1) + 1
    u = secrets.randbelow(Q - 1) + 1
    c1 = pow(G, r, P)
    m = (pow(G, u, P) * pow(h, r, P)) % P
    c2 = (m * pow(G, u, P)) % P

    key = _derive_vault_key(m)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)

    vault = {"c1": c1, "c2": c2, "nonce": nonce, "ciphertext": ciphertext}
    del r, u, m, key
    return vault


def open_vault(vault: dict, m: int) -> bytes:
    """Decrypt vault bytes using m; raises if m is wrong."""
    if not group_element_ok(m):
        raise ValueError("Invalid reconstructed value m")
    key = _derive_vault_key(m)
    try:
        return AESGCM(key).decrypt(vault["nonce"], vault["ciphertext"], None)
    finally:
        del key