"""Author-only tool: pack a PS2 HD texture directory into an encrypted .mxpack v1 archive.

Reads source files strictly read-only and streams each file through AES-256-GCM
with a unique random 12-byte nonce and per-entry AAD. The index table itself is
also encrypted at EOF so outsiders cannot even enumerate texture filenames.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import struct
import sys
import time
from pathlib import Path
from typing import List, Tuple

from mxpack_common import (
    CODEC_RAW,
    EXT_DDS,
    EXT_PNG,
    MXPACK_HEADER_STRUCT,
    MXPACK_MAGIC,
    MXPACK_VERSION,
    NONCE_LEN,
    TAG_LEN,
    build_entry_aad,
    derive_index_key,
    encode_pack_id,
    encrypt_blob,
)

# Binary index entry layout:
#   offset: u64
#   cipher_len: u64
#   plain_len: u64
#   nonce: 12s
#   tag: 16s
#   ext_type: u8
#   codec: u8
#   path_len: u16
#   path: utf-8 posix relative path
INDEX_ENTRY_STRUCT = struct.Struct("<QQQ12s16sBBH")


# Matches ARMSX2 / PCSX2 ParseReplacementName() filename patterns
_PCSX2_NAME_RE = re.compile(
    r"^[0-9a-f]+(?:-[0-9a-f]+)?(?:-r(?:[0-9]+x[0-9]+|[0-9a-f]+))?-[0-9a-f]{8}(?:-mip[0-9]+)?\.(?:dds|png)$",
    re.IGNORECASE,
)


def collect_textures(
    src_dir: Path,
    include_root: bool,
    only_dirs: List[str] | None,
    limit: int | None,
    clean_pcsx2: bool = False,
) -> Tuple[List[Tuple[str, Path, int]], dict]:
    items: List[Tuple[str, Path, int]] = []
    only_prefixes = [d.strip("/\\").replace("\\", "/") for d in (only_dirs or []) if d.strip()]
    report = {"skipped_root": 0, "skipped_invalid": [], "deduped": []}
    seen_by_name: dict[str, Tuple[float, str, Path, int]] = {}

    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        files.sort()
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext == ".dds":
                ext_type = EXT_DDS
            elif ext == ".png":
                ext_type = EXT_PNG
            else:
                continue
            full_path = Path(root) / name
            rel = full_path.relative_to(src_dir).as_posix()
            if "/" not in rel and (not include_root or clean_pcsx2):
                report["skipped_root"] += 1
                continue
            if only_prefixes:
                if not any(rel.startswith(p + "/") or rel == p for p in only_prefixes):
                    continue
            if clean_pcsx2:
                if not _PCSX2_NAME_RE.match(name):
                    report["skipped_invalid"].append(rel)
                    continue
                key = name.lower()
                mtime = full_path.stat().st_mtime
                if key in seen_by_name:
                    old_mt, old_rel, _old_path, _old_ext = seen_by_name[key]
                    if mtime > old_mt:
                        report["deduped"].append((old_rel, rel))
                        seen_by_name[key] = (mtime, rel, full_path, ext_type)
                    else:
                        report["deduped"].append((rel, old_rel))
                else:
                    seen_by_name[key] = (mtime, rel, full_path, ext_type)
            else:
                items.append((rel, full_path, ext_type))
                if limit is not None and len(items) >= limit:
                    return items, report

    if clean_pcsx2:
        items = sorted(
            ((rel, fp, et) for _mt, rel, fp, et in seen_by_name.values()),
            key=lambda x: x[0],
        )
        if limit is not None:
            items = items[:limit]
    return items, report


def pack_textures(
    src_dir: Path,
    out_file: Path,
    secrets_path: Path,
    include_root: bool = True,
    only_dirs: List[str] | None = None,
    limit: int | None = None,
    clean_pcsx2: bool = False,
) -> dict:
    secrets_obj = json.loads(secrets_path.read_text(encoding="utf-8"))
    pack_id = secrets_obj["pack_id"]
    pack_id_bytes = encode_pack_id(pack_id)
    cek = base64.b64decode(secrets_obj["cek_b64"])
    kdf_salt = base64.b64decode(secrets_obj["kdf_salt_b64"])

    items, report = collect_textures(
        src_dir,
        include_root=include_root,
        only_dirs=only_dirs,
        limit=limit,
        clean_pcsx2=clean_pcsx2,
    )
    if clean_pcsx2:
        print(
            f"[CLEAN] skipped_root={report['skipped_root']} | "
            f"skipped_invalid={len(report['skipped_invalid'])} | "
            f"deduped_older={len(report['deduped'])} | "
            f"final_entries={len(items)}"
        )
        for bad in report["skipped_invalid"]:
            print(f"  [SKIP-INVALID] {bad}")
        for dropped, kept in report["deduped"]:
            print(f"  [DEDUP] dropped={dropped}  kept={kept}")
    if not items:
        raise RuntimeError(f"No .dds/.png files found in {src_dir}")

    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_file.with_suffix(out_file.suffix + ".tmp")

    index_buf = bytearray()
    index_buf.extend(struct.pack("<Q", len(items)))

    t0 = time.perf_counter()
    total_plain = 0
    total_cipher = 0

    with tmp_out.open("wb") as fout:
        # Reserve header space
        fout.write(b"\x00" * MXPACK_HEADER_STRUCT.size)
        cur_offset = MXPACK_HEADER_STRUCT.size

        for idx, (rel_path, full_path, ext_type) in enumerate(items):
            plaintext = full_path.read_bytes()
            plain_len = len(plaintext)
            rel_bytes = rel_path.encode("utf-8")
            nonce = secrets.token_bytes(NONCE_LEN)
            aad = build_entry_aad(pack_id_bytes, idx, rel_bytes)
            ct, tag = encrypt_blob(cek, nonce, plaintext, aad)

            fout.write(ct)
            fout.write(tag)
            written_len = len(ct) + len(tag)

            index_buf.extend(
                INDEX_ENTRY_STRUCT.pack(
                    cur_offset,
                    len(ct),
                    plain_len,
                    nonce,
                    tag,
                    ext_type,
                    CODEC_RAW,
                    len(rel_bytes),
                )
            )
            index_buf.extend(rel_bytes)

            cur_offset += written_len
            total_plain += plain_len
            total_cipher += written_len

            if (idx + 1) % 500 == 0 or (idx + 1) == len(items):
                elapsed = max(time.perf_counter() - t0, 1e-6)
                mbps = (total_plain / (1024 * 1024)) / elapsed
                print(
                    f"  [{idx + 1}/{len(items)}] {total_plain / (1024 * 1024):.1f} MB "
                    f"({mbps:.1f} MB/s)"
                )

        # Encrypt index table with separate HKDF-derived key
        index_key = derive_index_key(cek, kdf_salt, pack_id)
        index_nonce = secrets.token_bytes(NONCE_LEN)
        index_aad = pack_id_bytes + struct.pack("<Q", len(items))
        index_ct, index_tag = encrypt_blob(index_key, index_nonce, bytes(index_buf), index_aad)

        index_offset = cur_offset
        fout.write(index_ct)
        fout.write(index_tag)
        index_total_len = len(index_ct) + len(index_tag)

        # Write real header at offset 0
        header = MXPACK_HEADER_STRUCT.pack(
            MXPACK_MAGIC,
            MXPACK_VERSION,
            0,  # flags
            pack_id_bytes,
            len(items),
            index_offset,
            len(index_ct),
            index_nonce,
            index_tag,
            kdf_salt,
        )
        fout.seek(0)
        fout.write(header)

    if out_file.exists():
        out_file.unlink()
    tmp_out.rename(out_file)

    elapsed = max(time.perf_counter() - t0, 1e-6)
    final_size = out_file.stat().st_size
    return {
        "pack_id": pack_id,
        "entries": len(items),
        "plain_bytes": total_plain,
        "cipher_bytes": total_cipher,
        "index_bytes": index_total_len,
        "archive_bytes": final_size,
        "elapsed_sec": elapsed,
        "throughput_mbps": (total_plain / (1024 * 1024)) / elapsed,
        "clean_report": report,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Pack PS2 HD textures into encrypted .mxpack v1")
    ap.add_argument("--src", required=True, help="Source texture directory (read-only), e.g. ...\\textures\\SLPS-25345")
    ap.add_argument("--secrets", required=True, help="Path to master_secrets.json")
    ap.add_argument("--out", required=True, help="Output .mxpack file path")
    ap.add_argument("--no-root", action="store_true", help="Exclude root-level files (only pack subfolders)")
    ap.add_argument("--clean-pcsx2", action="store_true", help="Exclude root files, skip unparseable names, and dedupe keeping newest mtime")
    ap.add_argument("--only-dir", action="append", help="Only include relative folder prefix (repeatable)")
    ap.add_argument("--limit", type=int, help="Optional max file count (for smoke testing)")
    args = ap.parse_args()

    stats = pack_textures(
        src_dir=Path(args.src),
        out_file=Path(args.out),
        secrets_path=Path(args.secrets),
        include_root=not args.no_root,
        only_dirs=args.only_dir,
        limit=args.limit,
        clean_pcsx2=args.clean_pcsx2,
    )
    print(
        f"[OK] Packed {stats['entries']} entries into {args.out}\n"
        f"     Plain:   {stats['plain_bytes'] / (1024 * 1024):.2f} MB\n"
        f"     Archive: {stats['archive_bytes'] / (1024 * 1024):.2f} MB "
        f"(overhead: {(stats['archive_bytes'] - stats['plain_bytes']) / 1024:.1f} KB)\n"
        f"     Time:    {stats['elapsed_sec']:.2f} s ({stats['throughput_mbps']:.1f} MB/s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
