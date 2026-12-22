"""Applies the MXPack v1 offline DRM integration patch to a PCSX2/pcsx2 checkout.

Idempotent and anchor-checked: fails loudly if upstream lines shifted incompatibly.
Usage: python apply_pcsx2_patch.py <pcsx2_repo_root> <mxpack_core_dir>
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
        print("Usage: apply_pcsx2_patch.py <pcsx2_repo_root> <mxpack_core_dir>", file=sys.stderr)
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
        anchor = "target_link_libraries(PCSX2 PRIVATE PCSX2_FLAGS)"
        addition = (
            "target_link_libraries(PCSX2 PRIVATE PCSX2_FLAGS)\n"
            "\n"
            "# MXPack v1 offline encrypted texture pack reader (unconditional — independent of LTO_PCSX2_CORE)\n"
            "if(EXISTS \"${CMAKE_CURRENT_SOURCE_DIR}/../mxpack_core/CMakeLists.txt\")\n"
            "\tadd_subdirectory(\"${CMAKE_CURRENT_SOURCE_DIR}/../mxpack_core\" \"${CMAKE_BINARY_DIR}/mxpack_core\")\n"
            "\ttarget_link_libraries(PCSX2_FLAGS INTERFACE mxpack_core)\n"
            "endif()"
        )
        cm = replace_once(cm, anchor, addition, "pcsx2/CMakeLists.txt")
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
            "\tbool HasAnyReplacementTextures();\n\tbool IsLegacyMxpackActive();\n\tbool ProbeLegacyMxpackKey(const GSTextureCache::HashCacheKey& key, std::string* out_path);\n\tbool FindLegacyMxpackClutSample(u64 clut_hash, u32* out_bits, std::string* out_path, u32* out_count);",
            "GSTextureReplacements.h IsLegacyMxpackActive",
        )
        reph_path.write_text(reph, encoding="utf-8")
        print("[OK] Patched GSTextureReplacements.h")
    else:
        print("[SKIP] GSTextureReplacements.h already patched")

    # 2c. Hook pcsx2/GS/Renderers/HW/GSTextureCache.cpp (disable post-2023 SourceRegion shrink for legacy v1.7.4005 MXPack)
    tc_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureCache.cpp"
    tc = tc_path.read_text(encoding="utf-8")
    if "IsLegacyMxpackActive" not in tc:
        tc_dbg_anchor = "//Fixme: Several issues in here. Not handling depth stencil, pitch conversion doesnt work."
        tc_dbg_new = (
            "struct MxpackDbgCtx {\n"
            "\tGSTextureCache::SourceRegion orig_region;\n"
            "\tu32 wms, wmt, minu, maxu, minv, maxv;\n"
            "\tint sr_x, sr_y, sr_z, sr_w;\n"
            "\tbool valid;\n"
            "};\n"
            "static thread_local MxpackDbgCtx s_mxpack_dbg{};\n"
            "//Fixme: Several issues in here. Not handling depth stencil, pitch conversion doesnt work."
        )
        tc = replace_once(tc, tc_dbg_anchor, tc_dbg_new, "GSTextureCache MxpackDbgCtx")
        tc_anchor = "\t\tif (!region.HasEither() && m_temporary_source == nullptr && CLAMP.WMS == CLAMP_CLAMP && CLAMP.WMT == CLAMP_CLAMP)"
        tc_new = (
            "\t\t// MXPack legacy v1.7.4005 compatibility: keep full 1<<TW x 1<<TH hash without post-2023 SourceRegion cropping.\n"
            "\t\tif (!GSTextureReplacements::IsLegacyMxpackActive() && !region.HasEither() && m_temporary_source == nullptr && CLAMP.WMS == CLAMP_CLAMP && CLAMP.WMT == CLAMP_CLAMP)"
        )
        tc = replace_once(tc, tc_anchor, tc_new, "GSTextureCache SourceRegion guard")
        tc_fb_anchor = (
            "\t\t// adjust texture size to fit\n"
            "\t\ttw = region.HasX() ? region.GetWidth() : tw;"
        )
        tc_fb_new = (
            "\t\ts_mxpack_dbg.orig_region = region;\n"
            "\t\ts_mxpack_dbg.wms = CLAMP.WMS;\n"
            "\t\ts_mxpack_dbg.wmt = CLAMP.WMT;\n"
            "\t\ts_mxpack_dbg.minu = CLAMP.MINU;\n"
            "\t\ts_mxpack_dbg.maxu = CLAMP.MAXU;\n"
            "\t\ts_mxpack_dbg.minv = CLAMP.MINV;\n"
            "\t\ts_mxpack_dbg.maxv = CLAMP.MAXV;\n"
            "\t\ts_mxpack_dbg.sr_x = src_range ? src_range->x : -1;\n"
            "\t\ts_mxpack_dbg.sr_y = src_range ? src_range->y : -1;\n"
            "\t\ts_mxpack_dbg.sr_z = src_range ? src_range->z : -1;\n"
            "\t\ts_mxpack_dbg.sr_w = src_range ? src_range->w : -1;\n"
            "\t\ts_mxpack_dbg.valid = true;\n"
            "\t\tif (GSTextureReplacements::IsLegacyMxpackActive() && GSConfig.LoadTextureReplacements)\n"
            "\t\t\tregion = SourceRegion{};\n"
            "\t\t// adjust texture size to fit\n"
            "\t\ttw = region.HasX() ? region.GetWidth() : tw;"
        )
        tc = replace_once(tc, tc_fb_anchor, tc_fb_new, "GSTextureCache reset region for legacy MXPack")
        # Replace the original else-if block with our diagnostic probe + original logic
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
            "\t\t\tif (GSTextureReplacements::IsLegacyMxpackActive() && !replacement_texture_pending)\n"
            "\t\t\t{\n"
            "\t\t\t\tconst MxpackDbgCtx dbg = s_mxpack_dbg;\n"
            "\t\t\t\ts_mxpack_dbg.valid = false;\n"
            "\t\t\t\tstatic std::vector<u64> s_seen_sigs;\n"
            "\t\t\t\tstatic u32 s_font_misses = 0;\n"
            "\t\t\t\tstatic u32 s_diag_logs = 0;\n"
            "\t\t\t\tconst bool is_font = (TEX0.PSM == 0x14u && TEX0.TW == 5 && TEX0.TH == 5);\n"
            "\t\t\t\tconst u64 sig = key.TEX0Hash ^ (key.CLUTHash * 0x9e3779b97f4a7c15ULL) ^ (key.TEX0.U64 >> 13);\n"
            "\t\t\t\tbool seen = false;\n"
            "\t\t\t\tfor (u64 v : s_seen_sigs) { if (v == sig) { seen = true; break; } }\n"
            "\t\t\t\tif (!seen && s_diag_logs < 120 && (!is_font || s_font_misses < 3))\n"
            "\t\t\t\t{\n"
            "\t\t\t\t\ts_seen_sigs.push_back(sig);\n"
            "\t\t\t\t\t++s_diag_logs;\n"
            "\t\t\t\t\tif (is_font) ++s_font_misses;\n"
            "\t\t\t\t\tstd::string hit_path, hit_tag;\n"
            "\t\t\t\t\tauto try_probe = [&](const std::string& tag, const GIFRegTEX0& t, const GSVector2i* ld, SourceRegion rg) {\n"
            "\t\t\t\t\t\tif (!hit_path.empty()) return;\n"
            "\t\t\t\t\t\tconst HashCacheKey k2 = HashCacheKey::Create(t, TEXA, clut, ld, rg);\n"
            "\t\t\t\t\t\tif (GSTextureReplacements::ProbeLegacyMxpackKey(k2, &hit_path))\n"
            "\t\t\t\t\t\t\thit_tag = tag;\n"
            "\t\t\t\t\t};\n"
            "\t\t\t\t\tif (lod) try_probe(\"nolod\", TEX0, nullptr, SourceRegion{});\n"
            "\t\t\t\t\tif (dbg.valid && dbg.orig_region.HasEither()) {\n"
            "\t\t\t\t\t\ttry_probe(\"orig_reg\", TEX0, lod, dbg.orig_region);\n"
            "\t\t\t\t\t\tif (lod) try_probe(\"orig_reg_nolod\", TEX0, nullptr, dbg.orig_region);\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tif (TEX0.TW >= 9 || TEX0.TH >= 9 || (dbg.valid && dbg.orig_region.HasEither())) {\n"
            "\t\t\t\t\t\tstatic constexpr u32 kSizes[][2] = {{8,8},{9,9},{10,8},{8,10},{10,6},{7,7},{8,7},{7,8},{8,6},{6,6},{5,5},{10,1}};\n"
            "\t\t\t\t\t\tfor (const auto& sz : kSizes) {\n"
            "\t\t\t\t\t\t\tif (sz[0] == TEX0.TW && sz[1] == TEX0.TH) continue;\n"
            "\t\t\t\t\t\t\tGIFRegTEX0 t2 = TEX0; t2.TW = sz[0]; t2.TH = sz[1];\n"
            "\t\t\t\t\t\t\ttry_probe(fmt::format(\"tw{}_th{}_nolod\", sz[0], sz[1]), t2, nullptr, SourceRegion{});\n"
            "\t\t\t\t\t\t\tif (lod)\n"
            "\t\t\t\t\t\t\t\ttry_probe(fmt::format(\"tw{}_th{}_lod\", sz[0], sz[1]), t2, lod, SourceRegion{});\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tu32 pack_bits = 0, pack_cnt = 0;\n"
            "\t\t\t\t\tstd::string pack_sample;\n"
            "\t\t\t\t\tconst bool has_clut = GSTextureReplacements::FindLegacyMxpackClutSample(key.CLUTHash, &pack_bits, &pack_sample, &pack_cnt);\n"
            "\t\t\t\t\tConsole.WriteLnFmt(\n"
            "\t\t\t\t\t\t\"MXPack DIAG: {:x}-{:x}-{:08x} TBP=0x{:x} TBW={} PSM=0x{:x} TW={} TH={} CBP=0x{:x} CLAMP=({},{}:{},{}|{},{}) origR=({},{}-{},{}) sr=({},{}-{},{}) lod=({},{}) clut={}({}) sample={} probe={}->{}\",\n"
            "\t\t\t\t\t\tkey.TEX0Hash, key.CLUTHash, static_cast<u32>((TEX0.U64 >> 20) & 0x3FFFULL),\n"
            "\t\t\t\t\t\tstatic_cast<u32>(TEX0.TBP0), static_cast<u32>(TEX0.TBW), static_cast<u32>(TEX0.PSM),\n"
            "\t\t\t\t\t\tstatic_cast<u32>(TEX0.TW), static_cast<u32>(TEX0.TH), static_cast<u32>(TEX0.CBP),\n"
            "\t\t\t\t\t\tdbg.wms, dbg.wmt, dbg.minu, dbg.maxu, dbg.minv, dbg.maxv,\n"
            "\t\t\t\t\t\tdbg.orig_region.GetMinX(), dbg.orig_region.GetMinY(), dbg.orig_region.GetMaxX(), dbg.orig_region.GetMaxY(),\n"
            "\t\t\t\t\t\tdbg.sr_x, dbg.sr_y, dbg.sr_z, dbg.sr_w,\n"
            "\t\t\t\t\t\tlod ? lod->x : -1, lod ? lod->y : -1,\n"
            "\t\t\t\t\t\thas_clut ? \"Y\" : \"N\", pack_cnt, has_clut ? pack_sample : \"-\",\n"
            "\t\t\t\t\t\thit_tag.empty() ? \"NONE\" : hit_tag, hit_path.empty() ? \"-\" : hit_path);\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tif (replacement_texture_pending || (paltex && GSTextureReplacements::HasReplacementTextureWithOtherPalette(key)))\n"
            "\t\t\t{\n"
            "\t\t\t\tpaltex = false;\n"
            "\t\t\t\tcan_cache = true;\n"
            "\t\t\t}\n"
            "\t\t}"
        )
        tc = replace_once(tc, tc_full_anchor, tc_probe_new, "GSTextureCache diagnostic probe")
        tc_path.write_text(tc, encoding="utf-8")
        print("[OK] Patched GSTextureCache.cpp (legacy v1.7.4005 full-texture hashing)")
    else:
        print("[SKIP] GSTextureCache.cpp already patched")

    # 3. Hook pcsx2/GS/Renderers/HW/GSTextureReplacements.cpp
    rep_path = repo / "pcsx2" / "GS" / "Renderers" / "HW" / "GSTextureReplacements.cpp"
    rep = rep_path.read_text(encoding="utf-8")
    if "MXPACK_INTEGRATION_V1" not in rep:
        # 3a. Includes + static reader instance
        inc_anchor = '#include "GS/Renderers/HW/GSTextureReplacements.h"'
        inc_new = (
            '#include "GS/Renderers/HW/GSTextureReplacements.h"\n'
            '// MXPACK_INTEGRATION_V1\n'
            '#include "mxpack_reader.h"\n'
            '#include "mxpack_pubkey.h"\n'
            'static mxpack::MxpackReader s_mxpack_reader;\n'
            'static bool s_mxpack_active = false;\n'
            'static constexpr const char* kMxpackPrefix = "mxpack://";\n'
            'bool GSTextureReplacements::IsLegacyMxpackActive() { return s_mxpack_active; }'
        )
        rep = replace_once(rep, inc_anchor, inc_new, "GSTextureReplacements includes")

        # 3b. Reset reader on ReloadReplacementMap start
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
            "\t\ts_mxpack_active = false;"
        )
        rep = replace_once(rep, clear_anchor, clear_new, "ReloadReplacementMap clear")

        # 3c. Open <textures>/<serial>/<serial>.mxpack BEFORE scanning disk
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
            "\t\t\tif (std::optional<TextureName> name = ParseReplacementName(e.filename.c_str()))\n"
            "\t\t\t\tAddReplacementTexture(*name, e.filename.c_str(), std::string(kMxpackPrefix) + e.filename);\n"
            "\t\t}\n"
            "\t\tConsole.WriteLnFmt(\"MXPack: {} encrypted textures indexed for '{}' (buyer={})\",\n"
            "\t\t\ts_replacement_texture_filenames.size(), s_current_serial, st.buyer_id);\n"
            "\t\tif (!s_replacement_texture_filenames.empty() && GSConfig.GPUPaletteConversion && GSConfig.TexturePreloading != TexturePreloadingLevel::Full)\n"
            "\t\t\tConsole.Warning(\"Replacement textures were found, and GPU palette conversion is enabled without full preloading.\");\n"
            "\t\treturn;\n"
            "\t}"
        )
        rep = replace_once(rep, scan_anchor, scan_new, "ReloadReplacementMap mxpack open")

        # 3d. Log first 20 hits & misses during MXPack lookup for easy verification
        lk_anchor = (
            "\tauto fnit = s_replacement_texture_filenames.find(name);\n"
            "\tif (fnit == s_replacement_texture_filenames.end())\n"
            "\t\treturn nullptr;"
        )
        lk_new = (
            "\tauto fnit = s_replacement_texture_filenames.find(name);\n"
            "\tif (fnit == s_replacement_texture_filenames.end())\n"
            "\t{\n"
            "\t\tif (s_mxpack_active)\n"
            "\t\t{\n"
            "\t\t\tstatic u32 s_miss_logs = 0;\n"
            "\t\t\tif (s_miss_logs < 25)\n"
            "\t\t\t{\n"
            "\t\t\t\t++s_miss_logs;\n"
            "\t\t\t\tConsole.WriteLnFmt(\"MXPack MISS: {:x}-{:x}-{:08x} (region={}x{}, mip={})\",\n"
            "\t\t\t\t\tname.TEX0Hash, name.CLUTHash, name.bits, name.region_width, name.region_height, mipmap ? 1 : 0);\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t\treturn nullptr;\n"
            "\t}\n"
            "\t{\n"
            "\t\tif (s_mxpack_active)\n"
            "\t\t{\n"
            "\t\t\tstatic u32 s_hit_logs = 0;\n"
            "\t\t\tif (s_hit_logs < 25)\n"
            "\t\t\t{\n"
            "\t\t\t\t++s_hit_logs;\n"
            "\t\t\t\tConsole.WriteLnFmt(\"MXPack HIT: {:x}-{:x}-{:08x} -> {}\",\n"
            "\t\t\t\t\tname.TEX0Hash, name.CLUTHash, name.bits, fnit->second.path);\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}"
        )
        rep = replace_once(rep, lk_anchor, lk_new, "LookupReplacementTexture diagnostics")

        # 3e. Decrypt in RAM inside LoadReplacementTexture() via existing MemoryFile
        load_anchor = "\tif (file.IsArchive())"
        load_new = (
            "\tif (s_mxpack_active && file.path.rfind(kMxpackPrefix, 0) == 0)\n"
            "\t{\n"
            "\t\tconst std::string fname = file.path.substr(std::strlen(kMxpackPrefix));\n"
            "\t\tReplacementTextureLoader loader = GetLoader(fname);\n"
            "\t\tif (!loader)\n"
            "\t\t\treturn std::nullopt;\n"
            "\t\tstd::vector<u8> plain;\n"
            "\t\tstd::string dec_err;\n"
            "\t\tif (!s_mxpack_reader.ReadByFilename(fname, plain, &dec_err))\n"
            "\t\t{\n"
            "\t\t\tConsole.Warning(\"MXPack decrypt failed for %s: %s\", fname.c_str(), dec_err.c_str());\n"
            "\t\t\treturn std::nullopt;\n"
            "\t\t}\n"
            "\t\tMemoryFile memfile(plain.data(), plain.size());\n"
            "\t\tif (!loader(memfile, fname.c_str(), &rtex, only_base_image))\n"
            "\t\t{\n"
            "\t\t\tConsole.Warning(\"Failed to decode decrypted replacement texture %s\", fname.c_str());\n"
            "\t\t\treturn std::nullopt;\n"
            "\t\t}\n"
            "\t}\n"
            "\telse if (file.IsArchive())"
        )
        rep = replace_once(rep, load_anchor, load_new, "LoadReplacementTexture mxpack branch")

        # 3e. Completely disable DumpTexture()
        dump_anchor = (
            "void GSTextureReplacements::DumpTexture(const GSTextureCache::HashCacheKey& hash, const GIFRegTEX0& TEX0,\n"
            "\tconst GIFRegTEXA& TEXA, GSTextureCache::SourceRegion region, GSLocalMemory& mem, u32 level)\n"
            "{\n"
        )
        dump_new = (
            "bool GSTextureReplacements::ProbeLegacyMxpackKey(const GSTextureCache::HashCacheKey& key, std::string* out_path)\n"
            "{\n"
            "\tif (!s_mxpack_active)\n"
            "\t\treturn false;\n"
            "\tconst TextureName name = CreateTextureName(key, 0);\n"
            "\tauto it = s_replacement_texture_filenames.find(name);\n"
            "\tif (it == s_replacement_texture_filenames.end())\n"
            "\t\treturn false;\n"
            "\tif (out_path)\n"
            "\t\t*out_path = it->second.path;\n"
            "\treturn true;\n"
            "}\n"
            "bool GSTextureReplacements::FindLegacyMxpackClutSample(u64 clut_hash, u32* out_bits, std::string* out_path, u32* out_count)\n"
            "{\n"
            "\tif (!s_mxpack_active || clut_hash == 0)\n"
            "\t\treturn false;\n"
            "\tu32 cnt = 0;\n"
            "\tfor (const auto& kv : s_replacement_texture_filenames)\n"
            "\t{\n"
            "\t\tif (kv.first.CLUTHash == clut_hash)\n"
            "\t\t{\n"
            "\t\t\tif (cnt == 0)\n"
            "\t\t\t{\n"
            "\t\t\t\tif (out_bits) *out_bits = kv.first.bits;\n"
            "\t\t\t\tif (out_path) *out_path = kv.second.path;\n"
            "\t\t\t}\n"
            "\t\t\t++cnt;\n"
            "\t\t}\n"
            "\t}\n"
            "\tif (out_count) *out_count = cnt;\n"
            "\treturn cnt > 0;\n"
            "}\n\n"
            + dump_anchor
            + "\t// Disabled in protected MXPack build.\n\treturn;\n"
        )
        rep = replace_once(rep, dump_anchor, dump_new, "DumpTexture disable")

        rep_path.write_text(rep, encoding="utf-8")
        print("[OK] Patched pcsx2/GS/Renderers/HW/GSTextureReplacements.cpp")
    else:
        print("[SKIP] GSTextureReplacements.cpp already patched")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
