"""Milestone 2 encrypted vault creation and opening.

The founder picks a random u and sets m = g^u mod p. With a fresh r it computes
c1 = g^r and c2 = m * h^r mod p (ElGamal under the vault key h = C_0). The file is
encrypted with AES-256-GCM under a key derived from m with HKDF-SHA256.
Opening: 3 members' decryption shares give D = h^r, so m = c2 * D^-1 mod p.
"""

import secrets

try:
    from cryptography.hazmat.primitives import hashes  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # type: ignore[import-not-found]
except ModuleNotFoundError as exc:
    raise ImportError(
        "The 'cryptography' package is required; install it with 'pip install cryptography'."
    ) from exc

from treasury.config import G, GROUP, P, Q, group_element_ok

VAULT_KEY_INFO = ("ICS505|" + GROUP + "|vault").encode("utf-8")


def _derive_vault_key(m: int) -> bytes:
    """32-byte AES-256 key = HKDF-SHA256(m, no salt, info = "ICS505|GROUP|vault")."""
    m_bytes = m.to_bytes((P.bit_length() + 7) // 8, "big")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=VAULT_KEY_INFO).derive(m_bytes)


def _as_bytes(value) -> bytes:
    """vault.json stores nonce and ciphertext as hex; make_vault returns bytes. Accept both."""
    return bytes.fromhex(value) if isinstance(value, str) else value


def make_vault(h: int, data: bytes) -> dict:
    """Encrypt vault bytes under a key derived from m and erase u, r, and m inside."""
    if not group_element_ok(h):
        raise ValueError("Invalid treasury public key h")

    u = secrets.randbelow(Q - 1) + 1
    r = secrets.randbelow(Q - 1) + 1
    m = pow(G, u, P)
    c1 = pow(G, r, P)
    c2 = (m * pow(h, r, P)) % P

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
        return AESGCM(key).decrypt(_as_bytes(vault["nonce"]), _as_bytes(vault["ciphertext"]), None)
    finally:
        del key
