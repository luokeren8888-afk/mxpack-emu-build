"""Author-only offline license generator (keygen) for MXPack v1."""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import json
import secrets
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mxpack_common import (
    MXLIC_BODY_STRUCT,
    MXLIC_MAGIC,
    MXLIC_VERSION,
    NONCE_LEN,
    derive_device_hash,
    derive_watermark_seed,
    derive_wrap_key,
    encode_license_text,
    encode_pack_id,
    encrypt_blob,
    parse_machine_code,
)


def issue_license(
    secrets_path: Path,
    machine_code: str,
    buyer_id: str,
    days: int = 0,
    out_file: Path | None = None,
    ledger_csv: Path | None = None,
    note: str = "",
) -> tuple[bytes, str, dict]:
    secrets_obj = json.loads(secrets_path.read_text(encoding="utf-8"))
    pack_id = secrets_obj["pack_id"]
    pack_id_bytes = encode_pack_id(pack_id)
    priv_raw = base64.b64decode(secrets_obj["ed25519_priv_b64"])
    cek = base64.b64decode(secrets_obj["cek_b64"])
    kdf_salt = base64.b64decode(secrets_obj["kdf_salt_b64"])

    device_fp = parse_machine_code(machine_code)
    device_hash = derive_device_hash(device_fp)

    buyer_bytes = buyer_id.encode("utf-8")
    if not buyer_bytes or len(buyer_bytes) > 1024:
        raise ValueError("buyer_id must be 1..1024 UTF-8 bytes")

    issued_at = int(time.time())
    expire_at = 0 if days <= 0 else issued_at + days * 86400
    wm_seed = derive_watermark_seed(pack_id, buyer_id, kdf_salt)

    wrap_nonce = secrets.token_bytes(NONCE_LEN)
    wrap_key = derive_wrap_key(device_fp, kdf_salt, pack_id, buyer_id)
    wrap_aad = (
        MXLIC_MAGIC
        + pack_id_bytes
        + device_hash
        + issued_at.to_bytes(8, "little")
        + expire_at.to_bytes(8, "little")
        + wm_seed.to_bytes(8, "little")
        + buyer_bytes
    )
    wrapped_cek, wrap_tag = encrypt_blob(wrap_key, wrap_nonce, cek, wrap_aad)

    header = MXLIC_BODY_STRUCT.pack(
        MXLIC_MAGIC,
        MXLIC_VERSION,
        0,  # flags
        pack_id_bytes,
        device_hash,
        issued_at,
        expire_at,
        wm_seed,
        len(buyer_bytes),
        wrap_nonce,
        wrapped_cek,
        wrap_tag,
    )
    payload = header + buyer_bytes
    priv = Ed25519PrivateKey.from_private_bytes(priv_raw)
    sig = priv.sign(payload)
    lic_bytes = payload + sig
    lic_text = encode_license_text(lic_bytes)

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_bytes(lic_bytes)

    meta = {
        "issued_at_iso": dt.datetime.fromtimestamp(issued_at, tz=dt.timezone.utc).isoformat(),
        "expire_at_iso": (
            "PERMANENT"
            if expire_at == 0
            else dt.datetime.fromtimestamp(expire_at, tz=dt.timezone.utc).isoformat()
        ),
        "pack_id": pack_id,
        "buyer_id": buyer_id,
        "machine_code": machine_code.strip().upper(),
        "watermark_seed_hex": f"{wm_seed:016x}",
        "license_bytes": len(lic_bytes),
        "note": note,
    }

    if ledger_csv is not None:
        ledger_csv.parent.mkdir(parents=True, exist_ok=True)
        write_header = not ledger_csv.exists()
        with ledger_csv.open("a", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "issued_at_iso",
                    "expire_at_iso",
                    "pack_id",
                    "buyer_id",
                    "machine_code",
                    "watermark_seed_hex",
                    "note",
                ],
            )
            if write_header:
                writer.writeheader()
            writer.writerow({k: meta[k] for k in writer.fieldnames})

    return lic_bytes, lic_text, meta


def main() -> int:
    ap = argparse.ArgumentParser(description="Issue an offline device-bound MXPack v1 license")
    ap.add_argument("--secrets", required=True, help="Path to master_secrets.json")
    ap.add_argument("--machine-code", required=True, help="Customer machine code (MX1-...)")
    ap.add_argument("--buyer-id", required=True, help="Unique buyer/order ID (e.g. XY-20261222-001)")
    ap.add_argument("--days", type=int, default=0, help="Validity in days (0 = permanent)")
    ap.add_argument("--out", help="Output path for binary license.lic")
    ap.add_argument("--ledger", help="Optional CSV ledger path to record issued licenses")
    ap.add_argument("--note", default="", help="Optional author note (e.g. Xianyu nickname)")
    args = ap.parse_args()

    try:
        lic_bytes, lic_text, meta = issue_license(
            secrets_path=Path(args.secrets),
            machine_code=args.machine_code,
            buyer_id=args.buyer_id,
            days=args.days,
            out_file=Path(args.out) if args.out else None,
            ledger_csv=Path(args.ledger) if args.ledger else None,
            note=args.note,
        )
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    print("[OK] License issued successfully:")
    print(f"  Pack ID:        {meta['pack_id']}")
    print(f"  Buyer ID:       {meta['buyer_id']}")
    print(f"  Expires:        {meta['expire_at_iso']}")
    print(f"  Watermark Seed: {meta['watermark_seed_hex']}")
    if args.out:
        print(f"  File:           {args.out} ({len(lic_bytes)} bytes)")
    print("\nCopy-paste activation code (send to customer):")
    print(lic_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
