"""Author-only tool: initialize Ed25519 signing keypair + pack CEK + HKDF salt."""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mxpack_common import KEY_LEN, SALT_LEN, encode_pack_id, format_cpp_byte_array


def main() -> int:
    ap = argparse.ArgumentParser(description="Initialize MXPack author secrets (keep PRIVATE!)")
    ap.add_argument("--pack-id", required=True, help="Unique pack identifier (<=32 UTF-8 bytes), e.g. SLPS-25345-MX-V2")
    ap.add_argument("--out", required=True, help="Output path for master_secrets.json (DO NOT distribute!)")
    ap.add_argument("--pub-out", help="Optional path to save C++ header snippet with Ed25519 public key")
    ap.add_argument("--force", action="store_true", help="Overwrite existing secrets file")
    args = ap.parse_args()

    encode_pack_id(args.pack_id)  # validate length
    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(f"[ERROR] {out_path} already exists. Refusing to overwrite (use --force to replace).", file=sys.stderr)
        return 1

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    cek = secrets.token_bytes(KEY_LEN)
    kdf_salt = secrets.token_bytes(SALT_LEN)

    secrets_obj = {
        "format": "mxpack-master-secrets-v1",
        "pack_id": args.pack_id,
        "ed25519_priv_b64": base64.b64encode(priv_raw).decode("ascii"),
        "ed25519_pub_b64": base64.b64encode(pub_raw).decode("ascii"),
        "cek_b64": base64.b64encode(cek).decode("ascii"),
        "kdf_salt_b64": base64.b64encode(kdf_salt).decode("ascii"),
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(secrets_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cpp_snippet = (
        "// Embed ONLY this public key in custom PCSX2 / ARMSX2. NEVER embed master_secrets.json!\n"
        f"// pack_id: {args.pack_id}\n"
        + format_cpp_byte_array(pub_raw, "kMxpackEd25519PublicKey")
        + "\n"
    )
    if args.pub_out:
        pub_path = Path(args.pub_out)
        pub_path.parent.mkdir(parents=True, exist_ok=True)
        pub_path.write_text(cpp_snippet, encoding="utf-8")

    print(f"[OK] Generated master secrets: {out_path}")
    print("[WARNING] Keep master_secrets.json strictly offline & backed up! Never send it to customers.")
    print(cpp_snippet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
