# MXPack v1 — GitHub Actions 云端编译包（PC x64 + 安卓 8 Gen 2）

本目录是一套**零本机 C++/NDK 安装**的云端构建方案：只需把本目录推送到你的 GitHub 仓库（建议 **私有仓库** 进行开发测试；正式对外分发模拟器二进制时请留意 GPLv3 开源合规义务），即可在 GitHub Actions 上直接编译出：
1. **交叉验证测试**（`mxpack_selftest.yml`，约 2 分钟）：验证 C++17 `mxpack_core`（`MbedTLS 3.6.3` + `orlp/ed25519`）能逐字节解密 Python 打包的 `.mxpack` 与 `MXLIC1....` 激活码，并拦截跨设备/篡改。
2. **PC Windows x64 定制版 PCSX2**（`pcsx2_win_x64_mxpack.yml`）：支持读取 `SLPS-25345.mxpack`，已禁用 `Dump Textures`，首次构建会自动编译并缓存 Qt/deps（后续构建很快）。
3. **Android arm64 定制版 ARMSX2 APK**（`armsx2_android_mxpack.yml`）：专为骁龙 8 Gen 2 优化，使用 `fmemopen` 纯内存解密、`ANDROID_ID` JNI 绑定、关闭预加载、禁用 `Dump Textures`。

> **绝对不要把 `F:\mxpack_private\master_secrets.json` 上传到 GitHub！** 本目录只包含公开的 32 字节 Ed25519 公钥 [mxpack_pubkey.h](file:///E:/Gemini/mxpack_cloud/mxpack_core/mxpack_pubkey.h)。

---

## 一、上传到 GitHub 并一键构建

1. 在 GitHub 新建一个仓库（例如 `mxpack-emu-build`）。
2. 把 `E:\Gemini\mxpack_cloud\workflows\` 里的 3 个 `.yml` 文件放到仓库的 `.github/workflows/` 目录下（保持 `mxpack_core/`、`patches/`、`py/`、`tests/` 都在仓库根目录）。
   ```powershell
   # 示例（假设已提前建好空仓库，把 <你的仓库URL> 替换掉）
   $git = "D:\soft2\soft\ce\git\cmd\git.exe"
   Copy-Item "E:\Gemini\mxpack_cloud\workflows" "E:\Gemini\mxpack_cloud\.github\workflows" -Recurse -Force
   Set-Location "E:\Gemini\mxpack_cloud"
   & $git init -b main
   & $git add .
   & $git commit -m "Add MXPack v1 core, patches, and GitHub Actions workflows"
   & $git remote add origin <你的仓库URL>
   & $git push -u origin main
   ```
3. 打开 GitHub 仓库 → **Actions** 页面，按顺序点击 **Run workflow**：
   1. 先跑 **`MXPack Core Cross-Language Selftest`**（2 分钟确认全绿）。
   2. 再跑 **`Build Custom PCSX2 Windows x64 Qt (MXPack v1)`** 和 **`Build Custom ARMSX2 Android APK (MXPack v1)`**。
   3. 构建完成后在页面底部 **Artifacts** 下载打包好的 Windows x64 压缩包和 Android APK。

> *注意*：GitHub Actions 每次拉取的是 `PCSX2/pcsx2` 和 `ARMSX2/ARMSX2` 的最新 `master` 分支；如果未来上游改动了 `GSTextureReplacements.cpp` 的函数签名，`apply_*_patch.py` 的锚点检查会立刻报错提醒，不会静默打错补丁。另外，ARMSX2 官方仓库自身的 Android job 在 2026-12-22 仍标为 `continue-on-error: true`（单核合并后的收尾期），如遇 Android Gradle 小报错把日志发我即可秒修。

---

## 二、客户拿到成品后的使用方法（PC & 安卓一致）

1. 将正式加密包 [SLPS-25345.mxpack](file:///F:/mxpack_release/SLPS-25345.mxpack) 放到定制模拟器的纹理目录：
   - **PC**：`<PCSX2目录>\textures\SLPS-25345\SLPS-25345.mxpack`
   - **安卓（ARMSX2）**：对应游戏纹理目录 `textures/SLPS-25345/SLPS-25345.mxpack`（记得启用 **Turnip 驱动** 以开启 8 Gen 2 硬件 DXT5 采样）
2. 开启「加载替换纹理（Load Texture Replacements）」，首次启动 *机战 MX*（`SLPS-25345`）：
   - 画面会提示**授权未激活**，并自动在 `SLPS-25345\` 目录下生成 **`machine_code.txt`**（内容类似 `MX1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXX`）。
3. 客户把 `machine_code.txt` 里的机器码发给你，你在本机用发卡器签发（纯离线）：
   ```powershell
   & C:\Python314\python.exe E:\Gemini\mxpack\mxpack_keygen.py `
       --secrets "F:\mxpack_private\master_secrets.json" `
       --machine-code "MX1-..." `
       --buyer-id "XY-20261222-001" `
       --days 0 `
       --out "F:\mxpack_private\licenses\XY-20261222-001.lic" `
       --ledger "F:\mxpack_private\issued_licenses.csv"
   ```
4. 把 **`license.lic`**（或单行文本粘贴进 **`license.txt`**）发给客户放进 `SLPS-25345\` 同级目录，重启游戏即可正常加载全部 `15,730` 张超清纹理！

---

## 三、合规与安全提醒
- **私钥保护**：`F:\mxpack_private\master_secrets.json` 绝对不要放进本仓库或发给客户。
- **GPLv3 合规**：PCSX2 与 ARMSX2 均为 GPLv3 开源项目，对外分发修改后的模拟器二进制按协议本身负有提供对应修改源码的义务，请提前评估合规方式。
