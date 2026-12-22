#include "mxpack_reader.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__ANDROID__)
#include <jni.h>
#include <sys/system_properties.h>
#endif

namespace mxpack {

namespace {

std::string ToUpperAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

#if defined(_WIN32)
std::string ReadMachineGuid() {
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf);
    LSTATUS st = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography",
        L"MachineGuid",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
        nullptr,
        buf,
        &sz);
    if (st != ERROR_SUCCESS) return "NONE";
    char utf8[256]{};
    int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (n <= 1) return "NONE";
    return ToUpperAscii(std::string(utf8, static_cast<size_t>(n - 1)));
}

std::string ReadSmbiosUuid() {
    constexpr DWORD kRsmb = 0x52534D42u;  // 'RSMB'
    DWORD sz = GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
    if (sz < 8) return "NONE";
    std::vector<uint8_t> buf(sz);
    if (GetSystemFirmwareTable(kRsmb, 0, buf.data(), sz) != sz) return "NONE";
    uint32_t table_len = 0;
    std::memcpy(&table_len, buf.data() + 4, 4);
    size_t pos = 8;
    const size_t end = std::min<size_t>(buf.size(), 8 + static_cast<size_t>(table_len));
    while (pos + 4 <= end) {
        const uint8_t type = buf[pos];
        const uint8_t hlen = buf[pos + 1];
        if (hlen < 4 || pos + hlen > end) break;
        if (type == 1 && hlen >= 24) {
            // Microsoft mixed-endian GUID layout (matches Win32_ComputerSystemProduct.UUID)
            const uint8_t* u = buf.data() + pos + 8;
            char out[64]{};
            std::snprintf(
                out, sizeof(out),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[3], u[2], u[1], u[0],
                u[5], u[4],
                u[7], u[6],
                u[8], u[9],
                u[10], u[11], u[12], u[13], u[14], u[15]);
            return std::string(out);
        }
        pos += hlen;
        while (pos + 1 < end && !(buf[pos] == 0 && buf[pos + 1] == 0)) ++pos;
        pos += 2;
    }
    return "NONE";
}

std::string ReadSystemVolumeSerial() {
    const char* env_drive = std::getenv("SystemDrive");
    std::wstring root = L"C:\\";
    if (env_drive && env_drive[0] != '\0') {
        root.assign(1, static_cast<wchar_t>(env_drive[0]));
        root += L":\\";
    }
    DWORD serial = 0;
    if (!GetVolumeInformationW(root.c_str(), nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
        return "NONE";
    }
    char out[16]{};
    std::snprintf(out, sizeof(out), "%08X", serial);
    return std::string(out);
}
#endif

#if defined(__ANDROID__)
std::mutex g_android_mutex;
JavaVM* g_java_vm = nullptr;
std::string g_android_id_override;

std::string GetSysProp(const char* name) {
    char val[PROP_VALUE_MAX]{};
    int len = __system_property_get(name, val);
    if (len <= 0) return "";
    return std::string(val, static_cast<size_t>(len));
}

std::string QueryAndroidIdViaJni() {
    JavaVM* vm = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_android_mutex);
        if (!g_android_id_override.empty()) return g_android_id_override;
        vm = g_java_vm;
    }
    if (!vm) return "";

    JNIEnv* env = nullptr;
    bool attached = false;
    int status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return "";
        attached = true;
    } else if (status != JNI_OK) {
        return "";
    }

    std::string result;
    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (at_cls) {
        jmethodID cur_app = env->GetStaticMethodID(at_cls, "currentApplication", "()Landroid/app/Application;");
        jobject app = cur_app ? env->CallStaticObjectMethod(at_cls, cur_app) : nullptr;
        if (app && !env->ExceptionCheck()) {
            jclass ctx_cls = env->GetObjectClass(app);
            jmethodID get_cr = ctx_cls ? env->GetMethodID(ctx_cls, "getContentResolver", "()Landroid/content/ContentResolver;") : nullptr;
            jobject cr = get_cr ? env->CallObjectMethod(app, get_cr) : nullptr;
            jclass sec_cls = env->FindClass("android/provider/Settings$Secure");
            jmethodID get_str = sec_cls ? env->GetStaticMethodID(
                sec_cls, "getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;") : nullptr;
            if (cr && get_str && !env->ExceptionCheck()) {
                jstring key = env->NewStringUTF("android_id");
                jstring aid = static_cast<jstring>(env->CallStaticObjectMethod(sec_cls, get_str, cr, key));
                if (aid && !env->ExceptionCheck()) {
                    const char* chars = env->GetStringUTFChars(aid, nullptr);
                    if (chars) {
                        result = chars;
                        env->ReleaseStringUTFChars(aid, chars);
                    }
                    env->DeleteLocalRef(aid);
                }
                env->DeleteLocalRef(key);
            }
            if (sec_cls) env->DeleteLocalRef(sec_cls);
            if (cr) env->DeleteLocalRef(cr);
            if (ctx_cls) env->DeleteLocalRef(ctx_cls);
            env->DeleteLocalRef(app);
        }
        env->DeleteLocalRef(at_cls);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) vm->DetachCurrentThread();

    for (char& c : result) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return result;
}
#endif

}  // namespace

#if defined(__ANDROID__)
void SetAndroidJavaVM(void* java_vm) {
    std::lock_guard<std::mutex> lock(g_android_mutex);
    g_java_vm = static_cast<JavaVM*>(java_vm);
}

void SetAndroidIdOverride(const std::string& android_id) {
    std::lock_guard<std::mutex> lock(g_android_mutex);
    g_android_id_override = android_id;
}
#endif

bool GetCurrentDeviceFingerprint(uint8_t out_fp[kDeviceFpLen], std::string* out_err) {
#if defined(_WIN32)
    const std::string raw =
        "WIN|MG:" + ReadMachineGuid() +
        "|UUID:" + ReadSmbiosUuid() +
        "|VOL:" + ReadSystemVolumeSerial();
    return DeriveDeviceFingerprintFromRaw(raw, out_fp);
#elif defined(__ANDROID__)
    const std::string aid = QueryAndroidIdViaJni();
    if (aid.empty()) {
        if (out_err) *out_err = "ANDROID_ID unavailable (JNI VM not initialized?)";
        return false;
    }
    const std::string raw =
        "AND|AID:" + aid +
        "|BRD:" + GetSysProp("ro.product.board") +
        "|HW:" + GetSysProp("ro.hardware") +
        "|MFR:" + GetSysProp("ro.product.manufacturer") +
        "|MDL:" + GetSysProp("ro.product.model") +
        "|SOC:" + GetSysProp("ro.soc.model");
    return DeriveDeviceFingerprintFromRaw(raw, out_fp);
#else
    if (out_err) *out_err = "Unsupported platform for automatic hardware fingerprint";
    return false;
#endif
}

}  // namespace mxpack
