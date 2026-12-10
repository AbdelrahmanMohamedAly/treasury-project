"""Milestone 1 signed requests and sequence-number replay protection.

After login every request is {"type": "request", "op", "seq", "body", "sig"}, where sig is the
member's ECDSA signature on ["request", GROUP, name, seq, op, body]. The server accepts it only
if the signature verifies and seq is larger than the member's last accepted seq.
Signing and verifying use Emad's certificates.sign / certificates.verify_signature.
"""
from . import certificates
from .config import GROUP


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """ECDSA-sign canonical_json(request_transcript(...)) and return the request message."""
    sig = certificates.sign(private_key, request_transcript(group, name, seq, op, body))
    return {"type": "request", "op": op, "seq": seq, "body": body, "sig": sig}


def request_problem(public_key_pem: str, name: str, request: dict, last_sequence: int) -> str | None:
    """None if the request is acceptable, otherwise the reason it is rejected (for the server log).
    `name` is the member's name from the secure channel, never from the message."""
    if not isinstance(request, dict):
        return "not a JSON object"
    op, seq, body, sig = (request.get(k) for k in ("op", "seq", "body", "sig"))
    if not isinstance(op, str) or not isinstance(body, dict) or not isinstance(sig, str):
        return "missing or malformed op/body/sig"
    if not isinstance(seq, int) or isinstance(seq, bool):
        return "missing or malformed seq"
    if not certificates.verify_signature(public_key_pem, request_transcript(GROUP, name, seq, op, body), sig):
        return "signature FAILED"
    if seq <= last_sequence:
        return f"seq {seq} is not larger than last seq {last_sequence} (replay)"
    return None


def verify_request(public_key_pem: str, name: str, request: dict, last_sequence: int) -> bool:
    """Verify the signature and require seq > last_sequence."""
    return request_problem(public_key_pem, name, request, last_sequence) is None
