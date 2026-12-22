#include "mxpack_reader.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#if defined(_WIN32)
#include <windows.h>
#endif

#include "ed25519.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

namespace mxpack {
namespace {

uint16_t ReadU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t ReadU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t ReadU64LE(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    }
    return v;
}

void AppendU64LE(std::vector<uint8_t>& dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        dst.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
    }
}

bool Sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    return mbedtls_sha256(data, len, out, 0) == 0;
}

bool HkdfSha256(
    const uint8_t* ikm, size_t ikm_len,
    const uint8_t* salt, size_t salt_len,
    const uint8_t* info, size_t info_len,
    uint8_t* out, size_t out_len) {
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    return mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info, info_len, out, out_len) == 0;
}

bool Aes256GcmDecrypt(
    const uint8_t key[kKeyLen],
    const uint8_t nonce[kNonceLen],
    const uint8_t* ct, size_t ct_len,
    const uint8_t tag[kTagLen],
    const uint8_t* aad, size_t aad_len,
    uint8_t* out_pt) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(
            &ctx, ct_len, nonce, kNonceLen, aad, aad_len, tag, kTagLen, ct, out_pt);
    }
    mbedtls_gcm_free(&ctx);
    return rc == 0;
}

bool ConstTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

std::string DecodePackId(const uint8_t raw[kPackIdLen]) {
    size_t len = kPackIdLen;
    while (len > 0 && raw[len - 1] == 0) --len;
    return std::string(reinterpret_cast<const char*>(raw), len);
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

uint32_t Crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

#if defined(_WIN32)
std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
    return out;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}
#endif

FILE* OpenBinaryFileUtf8(const std::string& path) {
#if defined(_WIN32)
    return _wfopen(Utf8ToWide(path).c_str(), L"rb");
#else
    return std::fopen(path.c_str(), "rb");
#endif
}

std::filesystem::path PathFromUtf8(const std::string& path) {
#if defined(_WIN32)
    return std::filesystem::path(Utf8ToWide(path));
#else
    return std::filesystem::path(path);
#endif
}

std::string PathToUtf8(const std::filesystem::path& p) {
#if defined(_WIN32)
    return WideToUtf8(p.wstring());
#else
    return p.string();
#endif
}

bool Fseek64(FILE* fp, uint64_t offset) {
#if defined(_WIN32)
    return _fseeki64(fp, static_cast<__int64>(offset), SEEK_SET) == 0;
#else
    return fseeko(fp, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

int B64UrlVal(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

}  // namespace

bool DeriveDeviceFingerprintFromRaw(const std::string& raw_hw, uint8_t out_fp[kDeviceFpLen]) {
    std::string input = "MXPK-FP-V1|" + raw_hw;
    uint8_t digest[32]{};
    if (!Sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest)) return false;
    std::memcpy(out_fp, digest, kDeviceFpLen);
    return true;
}

std::string FormatMachineCode(const uint8_t fp[kDeviceFpLen]) {
    static constexpr char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    uint8_t crc_in[4 + kDeviceFpLen]{'M', 'X', '1', '|'};
    std::memcpy(crc_in + 4, fp, kDeviceFpLen);
    const uint16_t crc = static_cast<uint16_t>(Crc32(crc_in, sizeof(crc_in)) & 0xFFFFu);

    uint8_t payload[kDeviceFpLen + 2]{};
    std::memcpy(payload, fp, kDeviceFpLen);
    payload[kDeviceFpLen] = static_cast<uint8_t>(crc & 0xFFu);
    payload[kDeviceFpLen + 1] = static_cast<uint8_t>((crc >> 8) & 0xFFu);

    std::string encoded;
    encoded.reserve(29);
    int bits = 0;
    uint32_t value = 0;
    for (uint8_t byte : payload) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            encoded.push_back(kAlphabet[(value >> (bits - 5)) & 0x1Fu]);
            bits -= 5;
        }
    }
    if (bits > 0) {
        encoded.push_back(kAlphabet[(value << (5 - bits)) & 0x1Fu]);
    }

    std::string out = "MX1";
    for (size_t i = 0; i < encoded.size(); i += 5) {
        out.push_back('-');
        out.append(encoded, i, std::min<size_t>(5, encoded.size() - i));
    }
    return out;
}

bool GetCurrentMachineCode(std::string& out_code, std::string* out_err) {
    uint8_t fp[kDeviceFpLen]{};
    if (!GetCurrentDeviceFingerprint(fp, out_err)) return false;
    out_code = FormatMachineCode(fp);
    return true;
}

bool DecodeLicenseText(const std::string& text, std::vector<uint8_t>& out_bytes, std::string* out_err) {
    std::string cleaned;
    cleaned.reserve(text.size());
    for (char c : text) {
        if (!std::isspace(static_cast<unsigned char>(c))) cleaned.push_back(c);
    }
    const std::string prefix = "MXLIC1.";
    if (cleaned.size() <= prefix.size() || cleaned.compare(0, prefix.size(), prefix) != 0) {
        if (out_err) *out_err = "Activation code must start with MXLIC1.";
        return false;
    }
    std::string b64 = cleaned.substr(prefix.size());
    while (!b64.empty() && b64.back() == '=') b64.pop_back();

    out_bytes.clear();
    out_bytes.reserve((b64.size() * 3) / 4 + 2);
    uint32_t acc = 0;
    int bits = 0;
    for (char c : b64) {
        const int v = B64UrlVal(c);
        if (v < 0) {
            out_bytes.clear();
            if (out_err) *out_err = "Invalid base64url character in activation code";
            return false;
        }
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out_bytes.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
        }
    }
    return true;
}

bool LoadLicenseBytesFromFile(const std::string& path, std::vector<uint8_t>& out_bytes, std::string* out_err) {
    FILE* fp = OpenBinaryFileUtf8(path);
    if (!fp) {
        if (out_err) *out_err = "Cannot open license file: " + path;
        return false;
    }
    std::vector<uint8_t> raw;
    uint8_t buf[4096];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), fp)) > 0) {
        raw.insert(raw.end(), buf, buf + n);
        if (raw.size() > 65536) {
            std::fclose(fp);
            if (out_err) *out_err = "License file unexpectedly large";
            return false;
        }
    }
    std::fclose(fp);
    if (raw.empty()) {
        if (out_err) *out_err = "License file is empty";
        return false;
    }
    if (raw.size() >= 8 && std::memcmp(raw.data(), kLicMagic, 8) == 0) {
        out_bytes = std::move(raw);
        return true;
    }
    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
    return DecodeLicenseText(text, out_bytes, out_err);
}

MxpackReader::~MxpackReader() {
    Close();
}

void MxpackReader::Close() {
    std::lock_guard<std::mutex> lock(m_io_mutex);
    if (m_file) {
        std::fclose(m_file);
        m_file = nullptr;
    }
    mbedtls_platform_zeroize(m_cek, sizeof(m_cek));
    std::memset(m_pack_id_raw, 0, sizeof(m_pack_id_raw));
    m_pack_id.clear();
    m_buyer_id.clear();
    m_watermark_seed = 0;
    m_entries.clear();
    m_by_rel_path.clear();
    m_by_filename.clear();
}

OpenStatus MxpackReader::Open(
    const std::string& pack_path,
    const uint8_t* license_bytes,
    size_t license_len,
    const uint8_t ed25519_pub[kEd25519PubLen],
    const uint8_t device_fp[kDeviceFpLen],
    uint64_t now_unix_sec) {
    Close();
    OpenStatus st;

    static constexpr size_t kLicBodySize = 166;
    if (!license_bytes || license_len < kLicBodySize + kEd25519SigLen) {
        st.error = "License too short";
        return st;
    }
    if (std::memcmp(license_bytes, kLicMagic, 8) != 0 || ReadU32LE(license_bytes + 8) != kFormatVersion) {
        st.error = "Invalid license magic/version";
        return st;
    }

    const uint8_t* lic_pack_id_raw = license_bytes + 16;
    const uint8_t* lic_device_hash = license_bytes + 48;
    const uint64_t issued_at = ReadU64LE(license_bytes + 80);
    const uint64_t expire_at = ReadU64LE(license_bytes + 88);
    const uint64_t wm_seed = ReadU64LE(license_bytes + 96);
    const uint16_t buyer_len = ReadU16LE(license_bytes + 104);
    const uint8_t* wrap_nonce = license_bytes + 106;
    const uint8_t* wrapped_cek = license_bytes + 118;
    const uint8_t* wrap_tag = license_bytes + 150;

    if (license_len != kLicBodySize + buyer_len + kEd25519SigLen) {
        st.error = "License length mismatch";
        return st;
    }
    const size_t payload_len = kLicBodySize + buyer_len;
    const uint8_t* sig = license_bytes + payload_len;

    // 1. Verify Ed25519 signature (orlp/ed25519 returns 1 on success)
    if (ed25519_verify(sig, license_bytes, payload_len, ed25519_pub) != 1) {
        st.error = "Invalid license signature";
        return st;
    }
    // 2. Expiration check
    if (expire_at != 0 && now_unix_sec > expire_at) {
        st.error = "License expired";
        return st;
    }
    // 3. Device hash check
    std::vector<uint8_t> dh_input;
    const char* dh_prefix = "MXPK-DH-V1|";
    dh_input.insert(dh_input.end(), dh_prefix, dh_prefix + 11);
    dh_input.insert(dh_input.end(), device_fp, device_fp + kDeviceFpLen);
    uint8_t actual_dh[kDeviceHashLen]{};
    if (!Sha256(dh_input.data(), dh_input.size(), actual_dh) ||
        !ConstTimeEqual(actual_dh, lic_device_hash, kDeviceHashLen)) {
        st.error = "License device mismatch";
        return st;
    }

    const std::string lic_pack_id = DecodePackId(lic_pack_id_raw);
    const std::string buyer_id(reinterpret_cast<const char*>(license_bytes + kLicBodySize), buyer_len);

    // 4. Open .mxpack and parse 132-byte header
    FILE* fp = OpenBinaryFileUtf8(pack_path);
    if (!fp) {
        st.error = "Failed to open .mxpack file";
        return st;
    }
    uint8_t hdr[132]{};
    if (std::fread(hdr, 1, sizeof(hdr), fp) != sizeof(hdr) ||
        std::memcmp(hdr, kPackMagic, 8) != 0 ||
        ReadU32LE(hdr + 8) != kFormatVersion) {
        std::fclose(fp);
        st.error = "Invalid .mxpack header";
        return st;
    }

    const uint8_t* pack_id_raw = hdr + 16;
    const uint64_t entry_count = ReadU64LE(hdr + 48);
    const uint64_t index_offset = ReadU64LE(hdr + 56);
    const uint64_t index_cipher_len = ReadU64LE(hdr + 64);
    const uint8_t* index_nonce = hdr + 72;
    const uint8_t* index_tag = hdr + 84;
    const uint8_t* kdf_salt = hdr + 100;

    const std::string pack_id = DecodePackId(pack_id_raw);
    if (pack_id != lic_pack_id) {
        std::fclose(fp);
        st.error = "License pack_id mismatch";
        return st;
    }

    // 5. Unwrap CEK
    std::string wrap_info = "mxpack-v1-wrap|" + pack_id + "|" + buyer_id;
    uint8_t wrap_key[kKeyLen]{};
    if (!HkdfSha256(
            device_fp, kDeviceFpLen,
            kdf_salt, kSaltLen,
            reinterpret_cast<const uint8_t*>(wrap_info.data()), wrap_info.size(),
            wrap_key, kKeyLen)) {
        std::fclose(fp);
        st.error = "HKDF wrap_key failed";
        return st;
    }

    std::vector<uint8_t> wrap_aad;
    wrap_aad.insert(wrap_aad.end(), kLicMagic, kLicMagic + 8);
    wrap_aad.insert(wrap_aad.end(), pack_id_raw, pack_id_raw + kPackIdLen);
    wrap_aad.insert(wrap_aad.end(), lic_device_hash, lic_device_hash + kDeviceHashLen);
    AppendU64LE(wrap_aad, issued_at);
    AppendU64LE(wrap_aad, expire_at);
    AppendU64LE(wrap_aad, wm_seed);
    wrap_aad.insert(wrap_aad.end(), buyer_id.begin(), buyer_id.end());

    uint8_t cek[kKeyLen]{};
    bool unwrap_ok = Aes256GcmDecrypt(
        wrap_key, wrap_nonce, wrapped_cek, kKeyLen, wrap_tag, wrap_aad.data(), wrap_aad.size(), cek);
    mbedtls_platform_zeroize(wrap_key, sizeof(wrap_key));
    if (!unwrap_ok) {
        std::fclose(fp);
        st.error = "Failed to unwrap CEK";
        return st;
    }

    // 6. Decrypt index table
    if (!Fseek64(fp, index_offset)) {
        mbedtls_platform_zeroize(cek, sizeof(cek));
        std::fclose(fp);
        st.error = "Seek to index failed";
        return st;
    }
    std::vector<uint8_t> index_ct(static_cast<size_t>(index_cipher_len));
    uint8_t stored_tag[kTagLen]{};
    if (std::fread(index_ct.data(), 1, index_ct.size(), fp) != index_ct.size() ||
        std::fread(stored_tag, 1, kTagLen, fp) != kTagLen ||
        !ConstTimeEqual(stored_tag, index_tag, kTagLen)) {
        mbedtls_platform_zeroize(cek, sizeof(cek));
        std::fclose(fp);
        st.error = "Corrupt index block";
        return st;
    }

    std::string idx_info = "mxpack-v1-index|" + pack_id;
    uint8_t idx_key[kKeyLen]{};
    HkdfSha256(
        cek, kKeyLen,
        kdf_salt, kSaltLen,
        reinterpret_cast<const uint8_t*>(idx_info.data()), idx_info.size(),
        idx_key, kKeyLen);

    std::vector<uint8_t> idx_aad;
    idx_aad.insert(idx_aad.end(), pack_id_raw, pack_id_raw + kPackIdLen);
    AppendU64LE(idx_aad, entry_count);

    std::vector<uint8_t> idx_pt(index_ct.size());
    bool idx_ok = Aes256GcmDecrypt(
        idx_key, index_nonce, index_ct.data(), index_ct.size(), index_tag,
        idx_aad.data(), idx_aad.size(), idx_pt.data());
    mbedtls_platform_zeroize(idx_key, sizeof(idx_key));
    if (!idx_ok || idx_pt.size() < 8 || ReadU64LE(idx_pt.data()) != entry_count) {
        mbedtls_platform_zeroize(cek, sizeof(cek));
        std::fclose(fp);
        st.error = "Index decrypt/verify failed";
        return st;
    }

    // 7. Parse index entries (56-byte header + rel_path)
    static constexpr size_t kEntryHdr = 56;
    size_t pos = 8;
    m_entries.reserve(static_cast<size_t>(entry_count));
    for (uint64_t i = 0; i < entry_count; ++i) {
        if (pos + kEntryHdr > idx_pt.size()) {
            mbedtls_platform_zeroize(cek, sizeof(cek));
            std::fclose(fp);
            st.error = "Truncated index entry";
            return st;
        }
        IndexEntry e;
        e.index = i;
        e.offset = ReadU64LE(idx_pt.data() + pos);
        e.cipher_len = ReadU64LE(idx_pt.data() + pos + 8);
        e.plain_len = ReadU64LE(idx_pt.data() + pos + 16);
        std::memcpy(e.nonce, idx_pt.data() + pos + 24, kNonceLen);
        std::memcpy(e.tag, idx_pt.data() + pos + 36, kTagLen);
        e.ext_type = static_cast<ExtType>(idx_pt[pos + 52]);
        e.codec = idx_pt[pos + 53];
        const uint16_t path_len = ReadU16LE(idx_pt.data() + pos + 54);
        pos += kEntryHdr;
        if (pos + path_len > idx_pt.size()) {
            mbedtls_platform_zeroize(cek, sizeof(cek));
            std::fclose(fp);
            st.error = "Truncated index path";
            return st;
        }
        e.rel_path.assign(reinterpret_cast<const char*>(idx_pt.data() + pos), path_len);
        pos += path_len;
        const size_t slash = e.rel_path.find_last_of('/');
        e.filename = (slash == std::string::npos) ? e.rel_path : e.rel_path.substr(slash + 1);

        const size_t vec_idx = m_entries.size();
        m_by_rel_path[e.rel_path] = vec_idx;
        m_by_filename.emplace(ToLowerAscii(e.filename), vec_idx);
        m_entries.push_back(std::move(e));
    }

    std::lock_guard<std::mutex> lock(m_io_mutex);
    m_file = fp;
    std::memcpy(m_cek, cek, kKeyLen);
    mbedtls_platform_zeroize(cek, sizeof(cek));
    std::memcpy(m_pack_id_raw, pack_id_raw, kPackIdLen);
    m_pack_id = pack_id;
    m_buyer_id = buyer_id;
    m_watermark_seed = wm_seed;

    st.ok = true;
    st.pack_id = m_pack_id;
    st.buyer_id = m_buyer_id;
    st.watermark_seed = m_watermark_seed;
    return st;
}

OpenStatus MxpackReader::OpenFromDirectory(
    const std::string& pack_dir,
    const std::string& pack_filename,
    const uint8_t ed25519_pub[kEd25519PubLen],
    std::string* out_machine_code) {
    OpenStatus st;
    const std::filesystem::path dir = PathFromUtf8(pack_dir);
    const auto pack_path = dir / PathFromUtf8(pack_filename);
    const auto lic_bin = dir / "license.lic";
    const auto lic_txt = dir / "license.txt";
    const auto mc_txt = dir / "machine_code.txt";

    uint8_t fp[kDeviceFpLen]{};
    std::string fp_err;
    if (!GetCurrentDeviceFingerprint(fp, &fp_err)) {
        st.error = "Device fingerprint failed: " + fp_err;
        return st;
    }
    const std::string mc = FormatMachineCode(fp);
    if (out_machine_code) *out_machine_code = mc;

    auto write_mc_file = [&]() {
        try {
            std::ofstream ofs(mc_txt, std::ios::binary | std::ios::trunc);
            if (ofs) {
                ofs << mc << "\n";
            }
        } catch (...) {
        }
    };

    std::vector<uint8_t> lic_bytes;
    std::string load_err;
    if (std::filesystem::exists(lic_bin)) {
        if (!LoadLicenseBytesFromFile(PathToUtf8(lic_bin), lic_bytes, &load_err)) {
            write_mc_file();
            st.error = load_err;
            return st;
        }
    } else if (std::filesystem::exists(lic_txt)) {
        if (!LoadLicenseBytesFromFile(PathToUtf8(lic_txt), lic_bytes, &load_err)) {
            write_mc_file();
            st.error = load_err;
            return st;
        }
    } else {
        write_mc_file();
        st.error = "Missing license.lic / license.txt. Machine code saved to machine_code.txt: " + mc;
        return st;
    }

    const uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    st = Open(
        PathToUtf8(pack_path),
        lic_bytes.data(),
        lic_bytes.size(),
        ed25519_pub,
        fp,
        now);
    if (!st.ok) {
        write_mc_file();
    }
    return st;
}

const IndexEntry* MxpackReader::FindByRelPath(const std::string& rel_path) const {
    auto it = m_by_rel_path.find(rel_path);
    return (it == m_by_rel_path.end()) ? nullptr : &m_entries[it->second];
}

const IndexEntry* MxpackReader::FindByFilename(const std::string& filename) const {
    auto it = m_by_filename.find(ToLowerAscii(filename));
    return (it == m_by_filename.end()) ? nullptr : &m_entries[it->second];
}

bool MxpackReader::ReadEntry(const IndexEntry& entry, std::vector<uint8_t>& out_bytes, std::string* out_err) const {
    if (!m_file) {
        if (out_err) *out_err = "Reader not open";
        return false;
    }
    std::vector<uint8_t> ct(static_cast<size_t>(entry.cipher_len));
    uint8_t stored_tag[kTagLen]{};
    {
        std::lock_guard<std::mutex> lock(m_io_mutex);
        if (!Fseek64(m_file, entry.offset) ||
            std::fread(ct.data(), 1, ct.size(), m_file) != ct.size() ||
            std::fread(stored_tag, 1, kTagLen, m_file) != kTagLen) {
            if (out_err) *out_err = "I/O read failed";
            return false;
        }
    }
    if (!ConstTimeEqual(stored_tag, entry.tag, kTagLen)) {
        if (out_err) *out_err = "Tag mismatch";
        return false;
    }

    uint8_t path_hash[32]{};
    Sha256(reinterpret_cast<const uint8_t*>(entry.rel_path.data()), entry.rel_path.size(), path_hash);

    std::vector<uint8_t> aad;
    aad.insert(aad.end(), m_pack_id_raw, m_pack_id_raw + kPackIdLen);
    AppendU64LE(aad, entry.index);
    aad.insert(aad.end(), path_hash, path_hash + 32);

    out_bytes.resize(ct.size());
    if (!Aes256GcmDecrypt(m_cek, entry.nonce, ct.data(), ct.size(), entry.tag, aad.data(), aad.size(), out_bytes.data()) ||
        out_bytes.size() != entry.plain_len) {
        out_bytes.clear();
        if (out_err) *out_err = "AES-GCM authentication failed";
        return false;
    }
    return true;
}

bool MxpackReader::ReadByFilename(const std::string& filename, std::vector<uint8_t>& out_bytes, std::string* out_err) const {
    const IndexEntry* entry = FindByFilename(filename);
    if (!entry) {
        if (out_err) *out_err = "Entry not found";
        return false;
    }
    return ReadEntry(*entry, out_bytes, out_err);
}

bool MxpackReader::ReadByRelPath(const std::string& rel_path, std::vector<uint8_t>& out_bytes, std::string* out_err) const {
    const IndexEntry* entry = FindByRelPath(rel_path);
    if (!entry) {
        if (out_err) *out_err = "Entry not found";
        return false;
    }
    return ReadEntry(*entry, out_bytes, out_err);
}

}  // namespace mxpack
