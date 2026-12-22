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
            'static constexpr const char* kMxpackPrefix = "mxpack://";'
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

        # 3d. Decrypt in RAM inside LoadReplacementTexture() via existing MemoryFile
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
        dump_new = dump_anchor + "\t// Disabled in protected MXPack build.\n\treturn;\n"
        rep = replace_once(rep, dump_anchor, dump_new, "DumpTexture disable")

        rep_path.write_text(rep, encoding="utf-8")
        print("[OK] Patched pcsx2/GS/Renderers/HW/GSTextureReplacements.cpp")
    else:
        print("[SKIP] GSTextureReplacements.cpp already patched")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
