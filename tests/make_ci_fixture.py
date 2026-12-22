"""Creates a tiny deterministic test fixture for C++ <-> Python CI cross-verification."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

MXPACK_PY_DIR = Path(__file__).resolve().parent.parent / "py"
if not MXPACK_PY_DIR.exists():
    MXPACK_PY_DIR = Path(r"E:\Gemini\mxpack")
sys.path.insert(0, str(MXPACK_PY_DIR))

from mxpack_common import derive_device_fp, format_machine_code
from mxpack_keygen import issue_license
from mxpack_pack import pack_textures
import subprocess


def main() -> int:
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)

    # Create tiny fake texture directory
    src = out_dir / "src" / "replacements" / "UI"
    src.mkdir(parents=True, exist_ok=True)
    entry_name = "2298d2e9d1141f95-6bdebb2e2deffec-00006214.dds"
    orig_file = src / entry_name
    orig_file.write_bytes(b"DDS " + bytes(range(256)) * 64)

    secrets = out_dir / "master_secrets.json"
    subprocess.check_call(
        [
            sys.executable,
            str(MXPACK_PY_DIR / "mxpack_init_keys.py"),
            "--pack-id",
            "SLPS-25345-MX-CI",
            "--out",
            str(secrets),
            "--force",
        ]
    )

    pack = out_dir / "fixture.mxpack"
    pack_textures(out_dir / "src", pack, secrets, include_root=False)

    sec_obj = json.loads(secrets.read_text(encoding="utf-8"))
    pub_hex = base64.b64decode(sec_obj["ed25519_pub_b64"]).hex()

    hw_ok = "AND|AID:9f8e7d6c5b4a3210|BRD:kalama|HW:qcom|MFR:Xiaomi|MDL:2211133C|SOC:SM8550-AB"
    hw_bad = "WIN|MG:00000000-0000-0000-0000-000000000000|UUID:OTHER|VOL:12345678"
    mc_ok = format_machine_code(derive_device_fp(hw_ok))

    lic_bin = out_dir / "license.lic"
    lic_txt = out_dir / "license.txt"
    _b, text, _m = issue_license(secrets, mc_ok, "CI-TEST-BUYER-01", days=0, out_file=lic_bin)
    lic_txt.write_text(text + "\n", encoding="utf-8")

    # Print args for mxpack_selftest (one per line for easy bash/pwsh consumption)
    meta = {
        "pack": str(pack),
        "pub_hex": pub_hex,
        "hw_ok": hw_ok,
        "hw_bad": hw_bad,
        "lic_bin": str(lic_bin),
        "lic_txt": str(lic_txt),
        "entry": f"replacements/UI/{entry_name}",
        "orig_file": str(orig_file),
    }
    (out_dir / "fixture.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[OK] Fixture written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
