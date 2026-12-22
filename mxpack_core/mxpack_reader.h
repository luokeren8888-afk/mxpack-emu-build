#pragma once

// MXPack v1 cross-platform C++17 reader for custom PCSX2 (Windows x64) & ARMSX2 (Android arm64).
// Backend: MbedTLS 3.6.3 (AES-256-GCM / SHA-256 / HKDF-SHA256) + orlp/ed25519 (verify-only).
// Byte-compatible with E:\Gemini\mxpack\ (mxpack_common.py / mxpack_pack.py / mxpack_keygen.py).

#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace mxpack {

static constexpr uint8_t kPackMagic[8] = {'M', 'X', 'P', 'K', 0x01, 0x00, 0x00, 0x00};
static constexpr uint8_t kLicMagic[8] = {'M', 'X', 'L', 'C', 0x01, 0x00, 0x00, 0x00};
static constexpr uint32_t kFormatVersion = 1;
static constexpr size_t kPackIdLen = 32;
static constexpr size_t kNonceLen = 12;
static constexpr size_t kTagLen = 16;
static constexpr size_t kSaltLen = 32;
static constexpr size_t kKeyLen = 32;
static constexpr size_t kDeviceFpLen = 16;
static constexpr size_t kDeviceHashLen = 32;
static constexpr size_t kEd25519PubLen = 32;
static constexpr size_t kEd25519SigLen = 64;

enum class ExtType : uint8_t {
    DDS = 1,
    PNG = 2,
};

struct IndexEntry {
    uint64_t index = 0;
    uint64_t offset = 0;
    uint64_t cipher_len = 0;
    uint64_t plain_len = 0;
    uint8_t nonce[kNonceLen]{};
    uint8_t tag[kTagLen]{};
    ExtType ext_type = ExtType::DDS;
    uint8_t codec = 0;
    std::string rel_path;  // POSIX path relative to SLPS-25345/
    std::string filename;  // bare filename (hash key)
};

struct OpenStatus {
    bool ok = false;
    std::string error;
    std::string pack_id;
    std::string buyer_id;
    uint64_t watermark_seed = 0;
};

// Fingerprint helpers (byte-compatible with Python mxpack_common.py)
bool DeriveDeviceFingerprintFromRaw(const std::string& raw_hw, uint8_t out_fp[kDeviceFpLen]);
std::string FormatMachineCode(const uint8_t fp[kDeviceFpLen]);
bool GetCurrentDeviceFingerprint(uint8_t out_fp[kDeviceFpLen], std::string* out_err = nullptr);
bool GetCurrentMachineCode(std::string& out_code, std::string* out_err = nullptr);

#if defined(__ANDROID__)
// Called once from native-lib.cpp (or lazily via JNI ActivityThread fallback).
void SetAndroidJavaVM(void* java_vm);
void SetAndroidIdOverride(const std::string& android_id);
#endif

// Decodes either raw binary license.lic bytes or single-line UTF-8 "MXLIC1...." text.
bool LoadLicenseBytesFromFile(const std::string& path, std::vector<uint8_t>& out_bytes, std::string* out_err = nullptr);
bool DecodeLicenseText(const std::string& text, std::vector<uint8_t>& out_bytes, std::string* out_err = nullptr);

class MxpackReader {
public:
    MxpackReader() = default;
    ~MxpackReader();

    MxpackReader(const MxpackReader&) = delete;
    MxpackReader& operator=(const MxpackReader&) = delete;

    OpenStatus Open(
        const std::string& pack_path,
        const uint8_t* license_bytes,
        size_t license_len,
        const uint8_t ed25519_pub[kEd25519PubLen],
        const uint8_t device_fp[kDeviceFpLen],
        uint64_t now_unix_sec);

    // Convenience helper: checks license.lic then license.txt next to pack_path.
    // On failure, writes machine_code.txt next to pack_path so customer can copy MX1-... easily.
    OpenStatus OpenFromDirectory(
        const std::string& pack_dir,
        const std::string& pack_filename,
        const uint8_t ed25519_pub[kEd25519PubLen],
        std::string* out_machine_code = nullptr);

    void Close();
    bool IsOpen() const { return m_file != nullptr; }

    const std::vector<IndexEntry>& GetEntries() const { return m_entries; }
    const IndexEntry* FindByRelPath(const std::string& rel_path) const;
    const IndexEntry* FindByFilename(const std::string& filename) const;

    bool ReadEntry(const IndexEntry& entry, std::vector<uint8_t>& out_bytes, std::string* out_err = nullptr) const;
    bool ReadByFilename(const std::string& filename, std::vector<uint8_t>& out_bytes, std::string* out_err = nullptr) const;
    bool ReadByRelPath(const std::string& rel_path, std::vector<uint8_t>& out_bytes, std::string* out_err = nullptr) const;

    uint64_t GetWatermarkSeed() const { return m_watermark_seed; }
    const std::string& GetBuyerId() const { return m_buyer_id; }
    const std::string& GetPackId() const { return m_pack_id; }
    size_t GetEntryCount() const { return m_entries.size(); }

private:
    mutable std::mutex m_io_mutex;
    FILE* m_file = nullptr;
    uint8_t m_cek[kKeyLen]{};
    uint8_t m_pack_id_raw[kPackIdLen]{};
    std::string m_pack_id;
    std::string m_buyer_id;
    uint64_t m_watermark_seed = 0;

    std::vector<IndexEntry> m_entries;
    std::unordered_map<std::string, size_t> m_by_rel_path;
    std::unordered_map<std::string, size_t> m_by_filename;
};

}  // namespace mxpack
