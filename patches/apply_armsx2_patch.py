"""Applies the MXPack v1 offline DRM integration patch to an ARMSX2/ARMSX2 checkout.

Idempotent and anchor-checked: fails loudly if upstream lines shifted incompatibly.
Usage: python apply_armsx2_patch.py <armsx2_repo_root> <mxpack_core_dir>
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"[{label}] Expected anchor count 1, got {count}!")
    return text.replace(old, new, 1)


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: apply_armsx2_patch.py <armsx2_repo_root> <mxpack_core_dir>", file=sys.stderr)
        return 2

    repo = Path(sys.argv[1]).resolve()
    core_src = Path(sys.argv[2]).resolve()

    # 1. Copy mxpack_core into repo root
    core_dst = repo / "mxpack_core"
    if core_dst.exists():
        shutil.rmtree(core_dst)
    shutil.copytree(core_src, core_dst)
    print(f"[OK] Copied mxpack_core -> {core_dst}")

    # 2. Hook pcsx2/CMakeLists.txt
    cmake_path = repo / "pcsx2" / "CMakeLists.txt"
    cm = cmake_path.read_text(encoding="utf-8")
    if "mxpack_core" not in cm:
        anchor = "target_link_libraries(PCSX2 PRIVATE PCSX2_LTO)"
        addition = (
            "target_link_libraries(PCSX2 PRIVATE PCSX2_LTO)\n"
            "\n"
            "# MXPack v1 offline encrypted texture pack reader\n"
            "if(EXISTS \"${CMAKE_CURRENT_SOURCE_DIR}/../mxpack_core/CMakeLists.txt\")\n"
            "\tadd_subdirectory(\"${CMAKE_CURRENT_SOURCE_DIR}/../mxpack_core\" \"${CMAKE_BINARY_DIR}/mxpack_core\")\n"
            "\ttarget_link_libraries(PCSX2_FLAGS INTERFACE mxpack_core)\n"
            "endif()"
        )
        cm = replace_once(cm, anchor, addition, "ARMSX2 pcsx2/CMakeLists.txt")
        cmake_path.write_text(cm, encoding="utf-8")
        print("[OK] Patched pcsx2/CMakeLists.txt")
    else:
        print("[SKIP] pcsx2/CMakeLists.txt already patched")

    # 2b. Hook pcsx2/GS/Renderers/HW/GSTextureReplacements.h (export IsLegacyMxpackActive)
    reph_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureReplacements.h"
    reph = reph_path.read_text(encoding="utf-8")
    if "IsLegacyMxpackActive" not in reph:
        reph = replace_once(
            reph,
            "\tbool HasAnyReplacementTextures();",
            "\tbool HasAnyReplacementTextures();\n\tbool IsLegacyMxpackActive();\n\tbool HasLegacyMxpackSize(u32 tw, u32 th);\n\tbool HasLegacyMxpackClut(u64 clut_hash);",
            "ARMSX2 GSTextureReplacements.h IsLegacyMxpackActive",
        )
        reph_path.write_text(reph, encoding="utf-8")
        print("[OK] Patched GSTextureReplacements.h")
    else:
        print("[SKIP] GSTextureReplacements.h already patched")

    # 2c. Hook pcsx2/GS/Renderers/HW/GSTextureCache.cpp (legacy v1.7.4005 full-texture hashing)
    tc_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureCache.cpp"
    tc = tc_path.read_text(encoding="utf-8")
    if "IsLegacyMxpackActive" not in tc:
        tc_dbg_anchor = "//Fixme: Several issues in here. Not handling depth stencil, pitch conversion doesnt work."
        tc_dbg_new = (
            "static thread_local GSTextureCache::SourceRegion s_mxpack_matched_region{};\n"
            "//Fixme: Several issues in here. Not handling depth stencil, pitch conversion doesnt work."
        )
        tc = replace_once(tc, tc_dbg_anchor, tc_dbg_new, "ARMSX2 GSTextureCache s_mxpack_matched_region")
        tc_anchor = "\t\tif (!region.HasEither() && m_temporary_source == nullptr && CLAMP.WMS == CLAMP_CLAMP && CLAMP.WMT == CLAMP_CLAMP)"
        tc_new = (
            "\t\t// MXPack legacy v1.7.4005 compatibility: keep full 1<<TW x 1<<TH hash without post-2023 SourceRegion cropping.\n"
            "\t\tif (!GSTextureReplacements::IsLegacyMxpackActive() && !region.HasEither() && m_temporary_source == nullptr && CLAMP.WMS == CLAMP_CLAMP && CLAMP.WMT == CLAMP_CLAMP)"
        )
        tc = replace_once(tc, tc_anchor, tc_new, "ARMSX2 GSTextureCache SourceRegion guard")
        tc_fb_anchor = (
            "\t\t// adjust texture size to fit\n"
            "\t\ttw = region.HasX() ? region.GetWidth() : tw;"
        )
        tc_fb_new = (
            "\t\tif (GSTextureReplacements::IsLegacyMxpackActive() && GSConfig.LoadTextureReplacements)\n"
            "\t\t\tregion = SourceRegion{};\n"
            "\t\ts_mxpack_matched_region = SourceRegion{};\n"
            "\t\t// adjust texture size to fit\n"
            "\t\ttw = region.HasX() ? region.GetWidth() : tw;"
        )
        tc = replace_once(tc, tc_fb_anchor, tc_fb_new, "ARMSX2 GSTextureCache reset region for legacy MXPack")
        tc_apply_anchor = (
            "\t\tif ((src->m_from_hash_cache = LookupHashCache(TEX0, TEXA, paltex, clut, lod, region)) != nullptr)\n"
            "\t\t{\n"
            "\t\t\tsrc->m_texture = src->m_from_hash_cache->texture;"
        )
        tc_apply_new = (
            "\t\tif ((src->m_from_hash_cache = LookupHashCache(TEX0, TEXA, paltex, clut, lod, region)) != nullptr)\n"
            "\t\t{\n"
            "\t\t\tif (s_mxpack_matched_region.HasEither())\n"
            "\t\t\t{\n"
            "\t\t\t\tsrc->m_region = s_mxpack_matched_region;\n"
            "\t\t\t\tconst int mw = s_mxpack_matched_region.HasX() ? s_mxpack_matched_region.GetWidth() : tw;\n"
            "\t\t\t\tconst int mh = s_mxpack_matched_region.HasY() ? s_mxpack_matched_region.GetHeight() : th;\n"
            "\t\t\t\tsrc->m_unscaled_size = GSVector2i(mw, mh);\n"
            "\t\t\t\ts_mxpack_matched_region = SourceRegion{};\n"
            "\t\t\t}\n"
            "\t\t\tsrc->m_texture = src->m_from_hash_cache->texture;"
        )
        tc = replace_once(tc, tc_apply_anchor, tc_apply_new, "ARMSX2 GSTextureCache apply matched region")
        tc_full_anchor = (
            "\t\telse if (\n"
            "\t\t\treplacement_texture_pending ||\n"
            "\n"
            "\t\t\t// With preloading + paltex; when there's multiple textures with the same vram data, but different\n"
            "\t\t\t// palettes, if we don't replace all of them, the first one to get loaded in will prevent any of the\n"
            "\t\t\t// others from getting tested for replacement. So, disable paltex for the textures when any of the\n"
            "\t\t\t// palette variants have replacements.\n"
            "\t\t\t(paltex && GSTextureReplacements::HasReplacementTextureWithOtherPalette(key)))\n"
            "\t\t{\n"
            "\t\t\t// We didn't have a texture immediately, but there is a replacement available (and being loaded).\n"
            "\t\t\t// so clear paltex, since when it gets injected back, it's not going to be indexed.\n"
            "\t\t\tpaltex = false;\n"
            "\n"
            "\t\t\t// If the hash cache is disabled, this will be false, and we need to force it to be cached,\n"
            "\t\t\t// so that when the replacement comes back, there's something for it to swap with.\n"
            "\t\t\tcan_cache = true;\n"
            "\t\t}"
        )
        tc_probe_new = (
            "\t\telse\n"
            "\t\t{\n"
            "\t\t\tif (GSTextureReplacements::IsLegacyMxpackActive() && !replacement_texture_pending &&\n"
            "\t\t\t\t(TEX0.TW >= 9 || TEX0.TH >= 9 || lod != nullptr) &&\n"
            "\t\t\t\t(!clut || key.CLUTHash == 0 || GSTextureReplacements::HasLegacyMxpackClut(key.CLUTHash)))\n"
            "\t\t\t{\n"
            "\t\t\t\tauto try_legacy = [&](u32 tw2, u32 th2) -> HashCacheEntry* {\n"
            "\t\t\t\t\tif (!GSTextureReplacements::HasLegacyMxpackSize(tw2, th2))\n"
            "\t\t\t\t\t\treturn nullptr;\n"
            "\t\t\t\t\tGIFRegTEX0 t2 = TEX0;\n"
            "\t\t\t\t\tt2.TW = tw2;\n"
            "\t\t\t\t\tt2.TH = th2;\n"
            "\t\t\t\t\tconst HashCacheKey k2 = HashCacheKey::Create(t2, TEXA, clut, nullptr, SourceRegion{}, false);\n"
            "\t\t\t\t\tSourceRegion rg{};\n"
            "\t\t\t\t\tif (tw2 != TEX0.TW) rg.SetX(0, 1u << tw2);\n"
            "\t\t\t\t\tif (th2 != TEX0.TH) rg.SetY(0, 1u << th2);\n"
            "\t\t\t\t\tauto it2 = m_hash_cache.find(k2);\n"
            "\t\t\t\t\tif (it2 != m_hash_cache.end() && it2->second.is_replacement)\n"
            "\t\t\t\t\t{\n"
            "\t\t\t\t\t\tpaltex = false;\n"
            "\t\t\t\t\t\tit2->second.refcount++;\n"
            "\t\t\t\t\t\ts_mxpack_matched_region = rg;\n"
            "\t\t\t\t\t\treturn &it2->second;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tbool p2 = false;\n"
            "\t\t\t\t\tstd::pair<u8, u8> a2;\n"
            "\t\t\t\t\tif (GSTexture* r2 = GSTextureReplacements::LookupReplacementTexture(k2, false, &p2, &a2))\n"
            "\t\t\t\t\t{\n"
            "\t\t\t\t\t\tpaltex = false;\n"
            "\t\t\t\t\t\ts_mxpack_matched_region = rg;\n"
            "\t\t\t\t\t\tconst HashCacheEntry entry2{r2, 1u, 0u, a2, true, true};\n"
            "\t\t\t\t\t\tm_hash_cache_replacement_memory_usage += entry2.texture->GetMemUsage();\n"
            "\t\t\t\t\t\treturn &m_hash_cache.emplace(k2, entry2).first->second;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tif (p2)\n"
            "\t\t\t\t\t\treplacement_texture_pending = true;\n"
            "\t\t\t\t\treturn nullptr;\n"
            "\t\t\t\t};\n"
            "\t\t\t\tif (lod)\n"
            "\t\t\t\t{\n"
            "\t\t\t\t\tif (HashCacheEntry* e = try_legacy(TEX0.TW, TEX0.TH))\n"
            "\t\t\t\t\t\treturn e;\n"
            "\t\t\t\t}\n"
            "\t\t\t\tif (TEX0.TW >= 9 || TEX0.TH >= 9)\n"
            "\t\t\t\t{\n"
            "\t\t\t\t\tstatic constexpr u32 kSizes[][2] = {{8,8},{9,9},{10,8},{8,10},{10,6},{6,10},{7,7},{8,7},{7,8},{8,6},{6,6},{5,5},{10,1}};\n"
            "\t\t\t\t\tfor (const auto& sz : kSizes)\n"
            "\t\t\t\t\t{\n"
            "\t\t\t\t\t\tif (sz[0] > TEX0.TW || sz[1] > TEX0.TH || (sz[0] == TEX0.TW && sz[1] == TEX0.TH))\n"
            "\t\t\t\t\t\t\tcontinue;\n"
            "\t\t\t\t\t\tif (HashCacheEntry* e = try_legacy(sz[0], sz[1]))\n"
            "\t\t\t\t\t\t\treturn e;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tif (replacement_texture_pending || (paltex && GSTextureReplacements::HasReplacementTextureWithOtherPalette(key)))\n"
            "\t\t\t{\n"
            "\t\t\t\tpaltex = false;\n"
            "\t\t\t\tcan_cache = true;\n"
            "\t\t\t}\n"
            "\t\t}"
        )
        tc = replace_once(tc, tc_full_anchor, tc_probe_new, "ARMSX2 GSTextureCache legacy MXPack TW/TH fallback")
        tc_path.write_text(tc, encoding="utf-8")
        print("[OK] Patched GSTextureCache.cpp (legacy v1.7.4005 full-texture hashing)")
    else:
        print("[SKIP] GSTextureCache.cpp already patched")

    # 3. Hook platforms/android/app/src/main/cpp/native-lib.cpp to pass JavaVM* to mxpack_core
    nl_path = repo / "platforms" / "android" / "app" / "src" / "main" / "cpp" / "native-lib.cpp"
    nl = nl_path.read_text(encoding="utf-8")
    if "SetAndroidJavaVM" not in nl:
        inc_anchor = '#include "native-lib.h"'
        nl = replace_once(
            nl,
            inc_anchor,
            '#include "native-lib.h"\n#include "mxpack_reader.h"',
            "native-lib.cpp include",
        )
        jvm_anchor = "    env->GetJavaVM(&s_jvm);"
        nl = replace_once(
            nl,
            jvm_anchor,
            "    env->GetJavaVM(&s_jvm);\n    mxpack::SetAndroidJavaVM(s_jvm);",
            "native-lib.cpp GetJavaVM",
        )
        nl_path.write_text(nl, encoding="utf-8")
        print("[OK] Patched native-lib.cpp (SetAndroidJavaVM)")
    else:
        print("[SKIP] native-lib.cpp already patched")

    # 4. Hook pcsx2/GS/Renderers/HW/GSTextureReplacementLoaders.cpp (fmemopen in-RAM decryption for DDS/PNG)
    loaders_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureReplacementLoaders.cpp"
    ld = loaders_path.read_text(encoding="utf-8")
    if "MXPACK_LOADER_HOOK_V1" not in ld:
        helper_anchor = '#include "GS/Renderers/HW/GSTextureReplacements.h"'
        helper_new = (
            '#include "GS/Renderers/HW/GSTextureReplacements.h"\n'
            '// MXPACK_LOADER_HOOK_V1\n'
            'namespace GSTextureReplacements {\n'
            'bool MxpackDecryptByPath(const std::string& virtual_path, std::vector<u8>& out_bytes);\n'
            '}\n'
            'static FileSystem::ManagedCFilePtr OpenReplacementCFile(const std::string& filename, std::vector<u8>& backing_buf)\n'
            '{\n'
            '\tif (filename.rfind("mxpack://", 0) == 0)\n'
            '\t{\n'
            '#if defined(__ANDROID__) || defined(__linux__) || defined(__APPLE__)\n'
            '\t\tif (!GSTextureReplacements::MxpackDecryptByPath(filename, backing_buf) || backing_buf.empty())\n'
            '\t\t\treturn nullptr;\n'
            '\t\tFILE* memfp = fmemopen(backing_buf.data(), backing_buf.size(), "rb");\n'
            '\t\treturn FileSystem::ManagedCFilePtr(memfp);\n'
            '#else\n'
            '\t\t(void)backing_buf;\n'
            '\t\treturn nullptr;\n'
            '#endif\n'
            '\t}\n'
            '\treturn FileSystem::OpenManagedCFile(filename.c_str(), "rb");\n'
            '}'
        )
        ld = replace_once(ld, helper_anchor, helper_new, "Loaders helper")

        png_anchor = '\tauto fp = FileSystem::OpenManagedCFile(filename.c_str(), "rb");'
        png_count = ld.count(png_anchor)
        if png_count < 2:
            raise RuntimeError(f"[Loaders OpenManagedCFile] Expected at least 2 occurrences (PNG+DDS), got {png_count}")
        # Replace both PNGLoader and DDSLoader calls safely (preserving backing_buf lifetime in function scope)
        ld = ld.replace(
            png_anchor,
            "\tstd::vector<u8> mxpack_buf;\n\tauto fp = OpenReplacementCFile(filename, mxpack_buf);",
        )
        loaders_path.write_text(ld, encoding="utf-8")
        print(f"[OK] Patched GSTextureReplacementLoaders.cpp ({png_count} loader open sites)")
    else:
        print("[SKIP] GSTextureReplacementLoaders.cpp already patched")

    # 5. Hook pcsx2/GS/Renderers/HW/GSTextureReplacements.cpp
    rep_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureReplacements.cpp"
    rep = rep_path.read_text(encoding="utf-8")
    if "MXPACK_INTEGRATION_V1" not in rep:
        inc_anchor = '#include "GS/Renderers/HW/GSTextureReplacements.h"'
        inc_new = (
            '#include "GS/Renderers/HW/GSTextureReplacements.h"\n'
            '// MXPACK_INTEGRATION_V1\n'
            '#include "mxpack_reader.h"\n'
            '#include "mxpack_pubkey.h"\n'
            'static mxpack::MxpackReader s_mxpack_reader;\n'
            'static bool s_mxpack_active = false;\n'
            'static constexpr const char* kMxpackPrefix = "mxpack://";\n'
            'static bool s_mxpack_has_size[11][11] = {};\n'
            'static std::unordered_set<u64> s_mxpack_known_cluts;\n'
            'namespace GSTextureReplacements {\n'
            'bool IsLegacyMxpackActive() { return s_mxpack_active; }\n'
            'bool HasLegacyMxpackSize(u32 tw, u32 th) { return s_mxpack_active && tw <= 10 && th <= 10 && s_mxpack_has_size[tw][th]; }\n'
            'bool HasLegacyMxpackClut(u64 clut_hash) { return s_mxpack_active && s_mxpack_known_cluts.find(clut_hash) != s_mxpack_known_cluts.end(); }\n'
            'bool MxpackDecryptByPath(const std::string& virtual_path, std::vector<u8>& out_bytes)\n'
            '{\n'
            '\tif (!s_mxpack_active || virtual_path.rfind(kMxpackPrefix, 0) != 0)\n'
            '\t\treturn false;\n'
            '\tconst std::string fname = virtual_path.substr(std::strlen(kMxpackPrefix));\n'
            '\tstd::string err;\n'
            '\tif (!s_mxpack_reader.ReadByFilename(fname, out_bytes, &err))\n'
            '\t{\n'
            '\t\tConsole.Warning("MXPack decrypt failed for %s: %s", fname.c_str(), err.c_str());\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\treturn true;\n'
            '}\n'
            '}'
        )
        rep = replace_once(rep, inc_anchor, inc_new, "ARMSX2 GSTextureReplacements includes")

        clear_anchor = (
            "\t// clear out the caches\n"
            "\t{\n"
            "\t\ts_replacement_texture_filenames.clear();"
        )
        clear_new = (
            "\t// clear out the caches\n"
            "\t{\n"
            "\t\ts_replacement_texture_filenames.clear();\n"
            "\t\ts_mxpack_reader.Close();\n"
            "\t\ts_mxpack_active = false;\n"
            "\t\tfor (auto& row : s_mxpack_has_size) for (bool& v : row) v = false;\n"
            "\t\ts_mxpack_known_cluts.clear();"
        )
        rep = replace_once(rep, clear_anchor, clear_new, "ARMSX2 ReloadReplacementMap clear")

        scan_anchor = (
            "\tconst std::string texture_dir = GetGameTextureDirectory();\n"
            "\tconst std::string replacement_dir(Path::Combine(texture_dir, TEXTURE_REPLACEMENT_SUBDIRECTORY_NAME));"
        )
        scan_new = (
            "\tconst std::string texture_dir = GetGameTextureDirectory();\n"
            "\tconst std::string replacement_dir(Path::Combine(texture_dir, TEXTURE_REPLACEMENT_SUBDIRECTORY_NAME));\n"
            "\tconst std::string mxpack_name = s_current_serial + \".mxpack\";\n"
            "\tconst std::string mxpack_path = Path::Combine(texture_dir, mxpack_name);\n"
            "\tif (FileSystem::FileExists(mxpack_path.c_str()))\n"
            "\t{\n"
            "\t\tstd::string machine_code;\n"
            "\t\tconst mxpack::OpenStatus st = s_mxpack_reader.OpenFromDirectory(\n"
            "\t\t\ttexture_dir, mxpack_name, kMxpackEd25519PublicKey, &machine_code);\n"
            "\t\tif (!st.ok)\n"
            "\t\t{\n"
            "\t\t\tConsole.Error(\"MXPack open failed: %s (machine_code=%s)\", st.error.c_str(), machine_code.c_str());\n"
            "\t\t\tHost::AddKeyedOSDMessage(\"MxpackLicenseError\",\n"
            "\t\t\t\tfmt::format(\"MXPack 授权未激活或设备不匹配\\n机器码已保存至 machine_code.txt:\\n{}\\n原因: {}\", machine_code, st.error),\n"
            "\t\t\t\tHost::OSD_CRITICAL_ERROR_DURATION);\n"
            "\t\t\treturn;\n"
            "\t\t}\n"
            "\t\ts_mxpack_active = true;\n"
            "\t\tfor (const mxpack::IndexEntry& e : s_mxpack_reader.GetEntries())\n"
            "\t\t{\n"
            "\t\t\tif (!GetLoader(e.filename))\n"
            "\t\t\t\tcontinue;\n"
            "\t\t\tstd::optional<TextureName> name = ParseReplacementName(e.filename);\n"
            "\t\t\tif (!name.has_value())\n"
            "\t\t\t\tcontinue;\n"
            "\t\t\tif (name->TEX0_TW <= 10 && name->TEX0_TH <= 10)\n"
            "\t\t\t\ts_mxpack_has_size[name->TEX0_TW][name->TEX0_TH] = true;\n"
            "\t\t\tif (name->CLUTHash != 0)\n"
            "\t\t\t\ts_mxpack_known_cluts.insert(name->CLUTHash);\n"
            "\t\t\ts_replacement_texture_filenames.emplace(name.value(), std::string(kMxpackPrefix) + e.filename);\n"
            "\t\t\tname->CLUTHash = 0;\n"
            "\t\t\ts_replacement_textures_without_clut_hash.insert(name.value());\n"
            "\t\t}\n"
            "\t\tConsole.WriteLnFmt(\"MXPack: {} encrypted textures indexed for '{}' (buyer={})\",\n"
            "\t\t\ts_replacement_texture_filenames.size(), s_current_serial, st.buyer_id);\n"
            "\t\t// Never precache an 11.8 GB encrypted pack into mobile RAM.\n"
            "\t\treturn;\n"
            "\t}"
        )
        rep = replace_once(rep, scan_anchor, scan_new, "ARMSX2 ReloadReplacementMap mxpack open")

        # Disable DumpTexture()
        dump_anchor = (
            "void GSTextureReplacements::DumpTexture(const GSTextureCache::HashCacheKey& hash, const GIFRegTEX0& TEX0,\n"
            "\tconst GIFRegTEXA& TEXA, GSTextureCache::SourceRegion region, GSLocalMemory& mem, u32 level)\n"
            "{\n"
        )
        dump_new = dump_anchor + "\t// Disabled in protected MXPack build.\n\treturn;\n"
        rep = replace_once(rep, dump_anchor, dump_new, "ARMSX2 DumpTexture disable")

        rep_path.write_text(rep, encoding="utf-8")
        print("[OK] Patched pcsx2/GS/Renderers/HW/GSTextureReplacements.cpp")
    else:
        print("[SKIP] GSTextureReplacements.cpp already patched")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
