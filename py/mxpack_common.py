"""Shared constants, binary format definitions, and cryptographic helpers for MXPack v1."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import zlib
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# File format constants
MXPACK_MAGIC = b"MXPK\x01\x00\x00\x00"  # 8 bytes
MXPACK_VERSION = 1
MXPACK_HEADER_STRUCT = struct.Struct("<8sII32sQQQ12s16s32s")
# 8 + 4 + 4 + 32 + 8 + 8 + 8 + 12 + 16 + 32 = 132 bytes
assert MXPACK_HEADER_STRUCT.size == 132

PACK_ID_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
SALT_LEN = 32
KEY_LEN = 32
DEVICE_FP_LEN = 16  # 128-bit truncated SHA-256 device fingerprint (matches MX1 code)
DEVICE_HASH_LEN = 32  # SHA-256(device_fp) stored inside license (never raw fp)

EXT_DDS = 1
EXT_PNG = 2

CODEC_RAW = 0
CODEC_ZSTD = 1  # Reserved for future lossless compression

# License binary format:
#   magic[8] = b"MXLC\x01\x00\x00\x00"
#   version: u32
#   flags: u32
#   pack_id: 32s
#   device_hash: 32s        (SHA-256("MXPK-DH-V1|" + device_fp_16))
#   issued_at: u64          (unix epoch seconds)
#   expire_at: u64          (0 = permanent)
#   watermark_seed: u64     (derived from buyer_id for optional LSB trace)
#   buyer_id_len: u16
#   wrap_nonce: 12s
#   wrapped_cek: 32s
#   wrap_tag: 16s
#   buyer_id: utf-8 bytes
#   ed25519_sig: 64s        (signs everything before ed25519_sig)
MXLIC_MAGIC = b"MXLC\x01\x00\x00\x00"
MXLIC_VERSION = 1
MXLIC_BODY_STRUCT = struct.Struct("<8sII32s32sQQQH12s32s16s")
SIG_LEN = 64

# Base32 alphabet for human-friendly machine codes (no 0/O/1/I ambiguity)
_B32_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_B32_MAP = {ch: i for i, ch in enumerate(_B32_ALPHABET)}


def encode_pack_id(pack_id: str) -> bytes:
    raw = pack_id.encode("utf-8")
    if len(raw) > PACK_ID_LEN:
        raise ValueError(f"pack_id too long ({len(raw)} > {PACK_ID_LEN} bytes)")
    return raw.ljust(PACK_ID_LEN, b"\x00")


def decode_pack_id(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("utf-8")


def hkdf_derive(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_index_key(cek: bytes, kdf_salt: bytes, pack_id: str) -> bytes:
    return hkdf_derive(cek, kdf_salt, f"mxpack-v1-index|{pack_id}".encode("utf-8"))


def derive_device_fp(raw_hardware_string: str) -> bytes:
    """Derive 16-byte device fingerprint from normalized hardware identifier string."""
    digest = hashlib.sha256(f"MXPK-FP-V1|{raw_hardware_string}".encode("utf-8")).digest()
    return digest[:DEVICE_FP_LEN]


def derive_device_hash(device_fp: bytes) -> bytes:
    """One-way commitment stored in license.lic (prevents leaking raw machine code)."""
    if len(device_fp) != DEVICE_FP_LEN:
        raise ValueError("device_fp must be 16 bytes")
    return hashlib.sha256(b"MXPK-DH-V1|" + device_fp).digest()


def derive_wrap_key(device_fp: bytes, kdf_salt: bytes, pack_id: str, buyer_id: str) -> bytes:
    if len(device_fp) != DEVICE_FP_LEN:
        raise ValueError("device_fp must be 16 bytes")
    info = f"mxpack-v1-wrap|{pack_id}|{buyer_id}".encode("utf-8")
    return hkdf_derive(device_fp, kdf_salt, info)


def derive_watermark_seed(pack_id: str, buyer_id: str, salt: bytes) -> int:
    digest = hmac.new(salt, f"MXPK-WM-V1|{pack_id}|{buyer_id}".encode("utf-8"), hashlib.sha256).digest()
    return struct.unpack_from("<Q", digest, 0)[0]


def _b32_encode_custom(data: bytes) -> str:
    bits = 0
    value = 0
    out = []
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            out.append(_B32_ALPHABET[(value >> (bits - 5)) & 0x1F])
            bits -= 5
    if bits > 0:
        out.append(_B32_ALPHABET[(value << (5 - bits)) & 0x1F])
    return "".join(out)


def _b32_decode_custom(text: str) -> bytes:
    bits = 0
    value = 0
    out = bytearray()
    for ch in text:
        if ch not in _B32_MAP:
            raise ValueError(f"Invalid character in machine code: {ch!r}")
        value = (value << 5) | _B32_MAP[ch]
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 0xFF)
            bits -= 8
    return bytes(out)


def format_machine_code(device_fp: bytes) -> str:
    """Format 16-byte device_fp + 2-byte CRC16-style checksum as MX1-XXXX-..."""
    if len(device_fp) != DEVICE_FP_LEN:
        raise ValueError("device_fp must be 16 bytes")
    crc = zlib.crc32(b"MX1|" + device_fp) & 0xFFFF
    payload = device_fp + struct.pack("<H", crc)  # 18 bytes -> 29 base32 chars
    encoded = _b32_encode_custom(payload)
    groups = [encoded[i : i + 5] for i in range(0, len(encoded), 5)]
    return "MX1-" + "-".join(groups)


def parse_machine_code(code: str) -> bytes:
    """Parse MX1-... string and verify checksum, returning 16-byte device_fp."""
    cleaned = code.strip().upper().replace(" ", "").replace("-", "")
    if not cleaned.startswith("MX1"):
        raise ValueError("Machine code must start with 'MX1-'")
    body = cleaned[3:]
    if len(body) != 29:
        raise ValueError(f"Invalid machine code length (expected 29 chars after MX1-, got {len(body)})")
    raw = _b32_decode_custom(body)
    if len(raw) < DEVICE_FP_LEN + 2:
        raise ValueError("Decoded machine code too short")
    device_fp = raw[:DEVICE_FP_LEN]
    expected_crc = struct.unpack_from("<H", raw, DEVICE_FP_LEN)[0]
    actual_crc = zlib.crc32(b"MX1|" + device_fp) & 0xFFFF
    if not hmac.compare_digest(struct.pack("<H", expected_crc), struct.pack("<H", actual_crc)):
        raise ValueError("Machine code checksum mismatch (possible typo)")
    return device_fp


def build_entry_aad(pack_id_bytes: bytes, entry_index: int, rel_path_bytes: bytes) -> bytes:
    path_hash = hashlib.sha256(rel_path_bytes).digest()
    return pack_id_bytes + struct.pack("<Q", entry_index) + path_hash


def encrypt_blob(cek: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    ct_and_tag = AESGCM(cek).encrypt(nonce, plaintext, aad)
    return ct_and_tag[:-TAG_LEN], ct_and_tag[-TAG_LEN:]


def decrypt_blob(cek: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    return AESGCM(cek).decrypt(nonce, ciphertext + tag, aad)


def encode_license_text(lic_bytes: bytes) -> str:
    """Compact single-line copy/paste activation string for WeChat/QQ/Xianyu."""
    b64 = base64.urlsafe_b64encode(lic_bytes).decode("ascii").rstrip("=")
    return f"MXLIC1.{b64}"


def decode_license_text(text: str) -> bytes:
    cleaned = "".join(text.strip().split())
    if not cleaned.startswith("MXLIC1."):
        raise ValueError("Activation code must start with 'MXLIC1.'")
    b64 = cleaned[7:]
    pad = "=" * ((4 - len(b64) % 4) % 4)
    return base64.urlsafe_b64decode(b64 + pad)


@dataclass
class LicenseRecord:
    version: int
    flags: int
    pack_id: str
    device_hash: bytes
    issued_at: int
    expire_at: int
    watermark_seed: int
    buyer_id: str
    wrap_nonce: bytes
    wrapped_cek: bytes
    wrap_tag: bytes
    payload_bytes: bytes
    signature: bytes


def parse_license(lic_bytes: bytes) -> LicenseRecord:
    if len(lic_bytes) < MXLIC_BODY_STRUCT.size + SIG_LEN:
        raise ValueError("License data too short")
    (
        magic,
        version,
        flags,
        pack_id_raw,
        device_hash,
        issued_at,
        expire_at,
        watermark_seed,
        buyer_id_len,
        wrap_nonce,
        wrapped_cek,
        wrap_tag,
    ) = MXLIC_BODY_STRUCT.unpack_from(lic_bytes, 0)
    if magic != MXLIC_MAGIC or version != MXLIC_VERSION:
        raise ValueError("Invalid license magic or version")
    expected_len = MXLIC_BODY_STRUCT.size + buyer_id_len + SIG_LEN
    if len(lic_bytes) != expected_len:
        raise ValueError(f"License length mismatch ({len(lic_bytes)} != {expected_len})")
    buyer_start = MXLIC_BODY_STRUCT.size
    buyer_end = buyer_start + buyer_id_len
    buyer_id = lic_bytes[buyer_start:buyer_end].decode("utf-8")
    payload_bytes = lic_bytes[:buyer_end]
    signature = lic_bytes[buyer_end:]
    return LicenseRecord(
        version=version,
        flags=flags,
        pack_id=decode_pack_id(pack_id_raw),
        device_hash=device_hash,
        issued_at=issued_at,
        expire_at=expire_at,
        watermark_seed=watermark_seed,
        buyer_id=buyer_id,
        wrap_nonce=wrap_nonce,
        wrapped_cek=wrapped_cek,
        wrap_tag=wrap_tag,
        payload_bytes=payload_bytes,
        signature=signature,
    )


def format_cpp_byte_array(data: bytes, name: str) -> str:
    hex_items = ", ".join(f"0x{b:02X}" for b in data)
    return f"static constexpr uint8_t {name}[{len(data)}] = {{ {hex_items} }};"
