import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from treasury.certificates import create_certificate, public_key_pem, save_private_key, sign
from treasury.channel import generate_p256_keypair
from treasury.config import DATA_DIR, DEFAULT_N, DEFAULT_T, G, P, PUBLIC_DIR, Q, validate_group
from treasury.logging_utils import get_logger
from treasury.sharing import make_commitments, make_shares
from treasury.vault import make_vault


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=DEFAULT_T)
    parser.add_argument("--n", type=int, default=DEFAULT_N)
    parser.add_argument("--vault-text", default="Treasury Vault Secret")
    args = parser.parse_args()

    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")

    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    base = Path(DATA_DIR)
    pub_dir = Path(PUBLIC_DIR)
    founder_dir = base / "founder"

    founder_sk = generate_p256_keypair()
    save_private_key(founder_sk, founder_dir / "key.pem")
    founder_pub_pem = public_key_pem(founder_sk.public_key())
    pub_dir.mkdir(parents=True, exist_ok=True)
    (pub_dir / "founder.pub").write_text(founder_pub_pem, encoding="utf-8")

    expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    principals = ["server"] + [f"M{i}" for i in range(1, args.n + 1)]

    for name in principals:
        pub_path = pub_dir / f"{name}.pub.pem"
        if pub_path.exists():
            pk_pem = pub_path.read_text(encoding="utf-8")
        else:
            p_sk = generate_p256_keypair()
            save_private_key(p_sk, base / name / "key.pem")
            pk_pem = public_key_pem(p_sk.public_key())
            pub_path.write_text(pk_pem, encoding="utf-8")

        cert = create_certificate(founder_sk, name, pk_pem, expires)
        cert_obj = cert.to_dict() if hasattr(cert, "to_dict") else dict(cert)
        _write_json(pub_dir / f"{name}.cert.json", cert_obj)

    # Three invalid certificates for refusal tests
    m1_pub_pem = (pub_dir / "M1.pub.pem").read_text(encoding="utf-8")
    other_sk = generate_p256_keypair()

    bad_signer_cert = create_certificate(other_sk, "M1", m1_pub_pem, expires)
    _write_json(
        pub_dir / "bad_wrong_signer.cert.json",
        bad_signer_cert.to_dict() if hasattr(bad_signer_cert, "to_dict") else dict(bad_signer_cert),
    )

    bad_group_payload = {
        "name": "M1",
        "group": "00000000-11111111",
        "public_key": m1_pub_pem,
        "expires": expires,
    }
    _write_json(
        pub_dir / "bad_wrong_group.cert.json",
        {**bad_group_payload, "sig": sign(founder_sk, bad_group_payload)},
    )

    bad_name_cert = create_certificate(founder_sk, "M99", m1_pub_pem, expires)
    _write_json(
        pub_dir / "bad_wrong_name.cert.json",
        bad_name_cert.to_dict() if hasattr(bad_name_cert, "to_dict") else dict(bad_name_cert),
    )

    # Shamir secret sharing, commitments, shares, and encrypted vault
    s = int.from_bytes(founder_pub_pem.encode("utf-8"), "big") % Q
    coeffs, shares = make_shares(s, args.t, args.n, Q)
    commitments = make_commitments(coeffs, P, G)
    h = commitments[0]

    for idx in range(1, args.n + 1):
        _write_json(base / f"M{idx}" / "share.json", {"i": idx, "s": format(shares[idx - 1], "x")})

    commitments_doc = {
        "t": args.t,
        "n": args.n,
        "C": [format(c, "x") for c in commitments],
    }
    commitments_doc["sig"] = sign(founder_sk, commitments_doc)
    _write_json(pub_dir / "commitments.json", commitments_doc)

    raw_vault = make_vault(h, args.vault_text.encode("utf-8"))
    vault_doc = {
        "c1": format(raw_vault["c1"], "x"),
        "c2": format(raw_vault["c2"], "x"),
        "nonce": raw_vault["nonce"].hex(),
        "ciphertext": raw_vault["ciphertext"].hex(),
    }
    vault_doc["sig"] = sign(founder_sk, vault_doc)
    _write_json(pub_dir / "vault.json", vault_doc)

    del s, coeffs, shares, commitments, raw_vault
    log.info("founder setup complete (t=%d, n=%d)", args.t, args.n)


if __name__ == "__main__":
    main()