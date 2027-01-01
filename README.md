# PLU-AL10 (Mate 70 RS) KernelSU / FinaSU 临时 Root 方案

> **作者**：Aocaca（酷安）
> **免费声明**：本项目由 Aocaca 永久免费开源，**严禁任何形式的倒卖、付费打包与二次售卖**，请勿通过任何付费渠道购买本工具。
> **免责声明**：本项目仅用于自有设备的 Android/Linux 内核底层机制学习与安全研究。内核级操作存在触发 Kernel Panic、系统异常或数据丢失的风险，使用前请务必做好数据备份，一切后果由使用者自行承担。
> **版本红线**：本仓库内的内核偏移、符号与预编译产物**仅适配 HUAWEI PLU-AL10（Mate 70 RS，Kirin 9020）HarmonyOS `4.3.0.208` / Linux `5.10.43`**，切勿在其他机型或系统小版本上强行运行。

- **设备**：HUAWEI PLU-AL10（Mate 70 RS，Kirin 9020），HarmonyOS `4.3.0.208`，Linux `5.10.43`，BL 锁定。
- **性质**：**临时 Root**（基于 `CVE-2026-43499`）。每次硬重启后 `kernelsu.ko` 不在，需要重新运行流程并加载模块；`/data` 下的 Manager 补丁、`su` 与模块目录会保留。

---

## 完成内容

1. **编译并加载 PLU 专用 `kernelsu.ko`**（KernelSU uapi 6/7 兼容内核模块移植）：
   - 基于 PLU `vmlinux.elf` 生成 `Module.symvers`（13604 条导出符号 + CRC）；
   - 使用 clang 15.0.7 与 208 内核配置准备 kbuild；
   - 通过 `KCFLAGS="-DCONFIG_MPAM=1"` 对齐 PLU `task_struct` 的 8 字节布局差异（`tasks@0x868`、`pid@0x978`、`real_cred@0xb50`、`cred@0xb58`、`comm@0xb68`、`pi_lock@0xc48`、`pi_blocked_on@0xc88` 等编译期静态断言全部通过）；
   - `kernelsu.ko` vermagic 匹配，97 个未定义符号全部命中，CFI typeid 与目标内核一致；完整支持 UAPI 7 `ioctl 24/25`（UID 策略快照与事件 FD）、`GET_FULL_VERSION` 与多管理器共存。
2. **模块加载路径**：`g182a` 基于 `CVE-2026-43499` 获取内核写权限与 root daemon，再通过 `__mod` 命令临时将 `sig_enforce`（`0xffffffc01388cf68 + slide`）置 0 → `finit_module` → 恢复。最小探针 `plu_probe.ko` 与 `kernelsu.ko` 均加载通过。
3. **双管理器激活：KernelSU Manager v3.3.2（`me.weishu.kernelsu`）+ FinaSU v2.3.1+（`me.yuki.fina` / `me.yuki.fina.pr`）**：
   - 管理器通过 `nativeLibraryDir/libksud.so debug su` 启动 root shell；应用进程 seccomp 禁止 reboot magic 握手，早期 glibc 启动器会被 SIGSYS 终止；
   - 将管理器的 `libksud.so` 替换为**通用纯裸 syscall raw launcher**（无 libc，自动从 `/proc/self/exe` 识别宿主包名并通过 `prctl(0xDEADBEEF, 100, &fd)` 获取 `[ksu_driver]` fd，清除 CLOEXEC 后 `execve` 同目录 `ksud.real`）；
   - 官方 KernelSU Manager 与 FinaSU 可同时共存激活，超级用户、模块页面与 Hook 状态（`Tracepoint Syscall Redirect`）均已真机验证通过；
   - **适配 FinaSU**：安装上游 [LyraVoid/FinaSU](https://github.com/LyraVoid/FinaSU) Release APK 后，可直接运行 `plu.bat` 菜单 `[9] 配置管理器`（或 `./host/plu.sh manager`，`patch_libksud.sh` 会自动检测并一并适配 FinaSU，保留其原版 `libksud.so` 为同目录 `ksud.real`）；若仅单独适配 FinaSU，在已完成推送后执行：
     ```sh
     adb shell /data/adb/su -c "sh /data/local/tmp/PLU_test/patch_finasu.sh"
     ```
4. **用户态 `su` 与权限环境修复**：
   - 原 glibc static `su` 在应用域会被 seccomp 终止，改用 **musl static** 编译的 `su_plu`；
   - 补丁：`su 0 source <script>` 等位置参数命令改走 `sh -c`（兼容第三方 root 管理器调用习惯）；
   - `/data/adb/su` 使用 `su_plu`，`/data/adb` 设为 `0711` + `system_data_file`；KSU allowlist 包含 `2000`（shell）及已授权应用 UID；将 `untrusted_app` 系列加入模块托管的 `permissive_domains` 后普通应用可正常提权；
   - `adb shell su -c id` 与第三方 root 管理器均已验证 `uid=0`。
5. **已知问题**：**不建议使用 Manager 内的“软重启”**（对应 KernelSU emulated soft-reboot，即 `stop/start` 全服务），在 HarmonyOS 上会出现各种奇怪的问题，需要重启请直接硬重启。硬重启后 `/data/adb` 权限会恢复为 `0700`，需重新执行 `restore_su_env.sh`。

---

## 目录结构

- `exploit/`：`ghost7.c`（v182-kmod）、`ksn/`、`symranges.h`、`g182a`
- `ksu/kmod/`：PLU KernelSU 内核模块源码（`ksu_plu.c`、`ksu_uapi_v6.c`、`ksu_prctl_hook.c`、`ksu_policy_store.c` 等）
- `ksu/probe/`：`plu_probe.c`
- `ksu/userspace/`：
  - `ksu_raw.c` + `start.S` + `libksud_launcher_raw`（Manager raw 启动器）
  - `su_plu.c` + `su_cli_parse.h` + `su_plu`（musl static `su`）
- `ksu/build/`：`kernelsu.ko`、`plu_probe.ko`、`KernelSU.apk`、`ksud.real`、`Module.symvers`、`kbuild208.config`
- `host/`：`plu.bat`（Windows 一键工具）、`plu.sh`（Linux/macOS 一键工具）
- `scripts/`：设备侧脚本
  - `setup_ksu.sh`：建立 `/data/adb/ksu` 布局，部署 `ksud`/`ksud.real`/`su` 与 `/data/adb/ksud` 软链
  - `patch_libksud.sh`：向官方 Manager lib 目录部署 `ksud.real` 并替换为通用 raw launcher，若检测到 FinaSU 已安装则一并完成适配（**管理器更新后需重跑**）
  - `patch_finasu.sh`：单独为 FinaSU（`me.yuki.fina` / `me.yuki.fina.pr`）部署通用 raw launcher 并保留其原版 `libksud.so` 为同目录 `ksud.real`
  - `fix_ksu_perm.sh` / `fix_app_perm.sh`：配置模块托管策略副本的 `permissive_domains`
  - `restore_su_env.sh`：硬重启后修复 `/data/adb` 权限与 SELinux 标签、部署 `/data/adb/su`、放行 shell allowlist 与 permissive 域
  - `znlsp_up.sh` / `zn_up.sh` / `lsp_up.sh`：Zygisk Next 与 LSPosed 拉起脚本
  - `verify_lsp.sh` / `verify_root.sh` / `diag_modules.sh` / `diag_lsp_bridge.sh`：状态验证与排错脚本
  - `recover_after_reboot.sh`：设备侧硬重启后一键恢复脚本

---

## 快速开始：PC 端一键工具

### Windows（`host/plu.bat`）

执行前会自动读取 `ro.product.model`、`ro.build.display.id`、`ro.build.version.incremental` 与 `uname -r`，仅在 **PLU-AL10 / HarmonyOS `4.3.0.208` / 内核 `5.10.43`** 完全匹配时继续；不匹配直接中止且不对手机做任何改动。

双击 `host\plu.bat` 进入交互菜单，或在命令行直接传子命令：

```bat
cd PLU_Mate70RS\host
plu.bat all
plu.bat push
set SERIAL=<YOUR_SERIAL> && plu.bat status
```

- 支持子命令：`push` / `exploit` / `load` / `su` / `zygisk` / `lsposed` / `manager` / `status` / `all`。
- 支持环境变量：`ADB`（默认 `adb`）、`SERIAL`（多设备时指定序列号）、`PKG`（设备侧目录，默认 `/data/local/tmp/PLU_test`）。
- 完整流程按 7 步顺序执行并在每步后检测设备在线状态（掉线自动中止并保留排错信息），各菜单项均内置前置依赖检查与重复执行防呆（`[1]` 执行前会校验设备开机时长，低于 150 秒直接拒绝；已处于 Root 且 `su` 就绪时选 `[1]` 会直接拦截跳过），第 6/7 步会按手机实际已安装的模块自适应处理：
  - **首次使用（未刷模块）**：直接选 `[1] 完整流程` 即可完成临时 Root（第 6 步会自动跳过模块启动并提示成功），随后选 `[9] 配置管理器` 安装 KernelSU Manager 并替换 `libksud.so`（若已安装 FinaSU 也会一并适配）。在管理器内刷入 **Zygisk Next** / **LSPosed** 或其他需软重启生效的模块后，无需重启设备重跑 `[1]`，直接依次运行 **`[6] 启动Zygisk`** 和 **`[7] 启动LSPosed`**（或执行 `adb shell /data/adb/su -c /data/local/tmp/PLU_test/znlsp_up.sh`）即可生效；**以后硬重启后**再跑 `[1]` 就会自动一次性拉起全部已装模块。
  - **已实测通过的模块版本**：**Zygisk Next `1.5.3-880`**（`/data/adb/modules/zygisksu`）+ **LSPosed `2.2.3 (7982)`**（`/data/adb/modules/zygisk_lsposed`）。同系列其他版本若目录结构与 `zygiskd`/`lspd` 入口一致一般也可兼容，但未经逐一验证；若使用 ReZygisk / NeoZygisk 等不同模块 ID 的实现，一键脚本会自动跳过模块步骤。
  - **仅安装 Zygisk Next**：自动仅拉起并核验 Zygisk Next，跳过 LSPosed。
  - **已装齐 Zygisk Next + LSPosed**：按固定时序完整拉起并完成全部 6 项核验。

### Linux / macOS（`host/plu.sh`）

所有设备侧脚本均为 `/system/bin/sh`，无论通过电脑还是手机侧 ADB 工具调用逻辑完全一致：

```sh
ADB=adb SERIAL=<YOUR_SERIAL> ./host/plu.sh all
```

- 支持子命令：`push`、`exploit`、`load`、`su`、`zygisk`、`lsposed`、`znlsp`、`manager`、`status`、`all`。
- 支持环境变量：`SRC`（仓库根目录，默认脚本上一级）、`PKG_DIR`（设备侧目录，默认 `/data/local/tmp/PLU_test`）。
- 仅需本地安装 `adb`（Android platform-tools），仓内已包含编译好的 arm64 产物，无需重新交叉编译。

---

## 硬重启后的最小手动恢复流程

确认 `/data/local/tmp` 下已存在 `g182a`、`kernelsu.ko`、`su_plu`、`restore_su_env.sh`、`fix_ksu_perm.sh`、`fix_app_perm.sh`：

```sh
# 1) 重新提权并启动 root daemon
adb shell /data/local/tmp/g182a 11 156 0 0 0 2 128 32 14 1

# 2) 加载 kernelsu.ko（daemon 会临时清 sig_enforce 并自动恢复）
adb shell /data/local/tmp/g182a c __mod /data/local/tmp/kernelsu.ko

# 3) 修复 /data/adb 权限、部署 su_plu、恢复 shell allowlist 与 permissive 域
adb shell /data/local/tmp/su_plu -c /data/local/tmp/restore_su_env.sh

# 4) 验证
adb shell su -c id
```

或使用设备侧一键恢复脚本（**入口为普通 adb shell，不要加 `su`**；默认读取 `/data/local/tmp/PLU_test`，也可通过第 1 参数指定目录）：

```sh
adb shell sh /data/local/tmp/PLU_test/recover_after_reboot.sh
```

注意事项：
- 第 3 步执行前 `/data/adb` 权限为 `0700`，普通 shell 无法访问 `/data/adb/su` 属正常现象；需先通过 `/data/local/tmp/su_plu` 走 prctl 提权执行修复脚本。
- Manager 更新后需重新运行 `patch_libksud.sh`（自动定位 Manager 的 `lib/arm64/libksud.so`）。
- 请勿查杀 `g182a` root daemon（它持有载体页与通信 socket）；不要点击 Manager 的“软重启”。
- 心跳默认参数中 `{50, 0}` 为 50 秒等待，用于确保 `rt_mutex` 链稳定收尾，保留默认配置即可（如需调试可通过 `PLU_HB_MS` 覆盖）。

---

## 模块安装与 Zygisk Next / LSPosed

### 普通模块与软重启生效模块
- Manager 内可直接安装模块 ZIP；支持热安装的模块（`MODULE_HOT_INSTALL_REQUEST=true`）可立即生效。
- 仅需触发阶段脚本的常规模块**无需重启设备**，可手动执行：
  ```sh
  adb shell su -c /data/adb/ksu/bin/ksud post-fs-data
  adb shell su -c /data/adb/ksu/bin/ksud services
  adb shell su -c /data/adb/ksu/bin/ksud boot-completed
  ```
- **需要软重启生效的模块**（如 Zygisk 模块、需重新加载 `zygote` 的模块）：**不要使用 Manager 内的“软重启”**，也无需硬重启重跑 `[1]`；在已 Root 状态下直接在 `plu.bat`（或 `plu.sh`）中依次运行 **`[6] 启动Zygisk`** 和 **`[7] 启动LSPosed`**（如未装 LSPosed 则仅运行 `[6]`）即可加载生效。

### Zygisk Next + LSPosed 链路（已验证）
已验证 Zygisk Next 1.5.3-880 + LSPosed 2.2.3 (7982) 链路完整可用、模块正常挂载并 hook。

- **关键启动顺序（不可颠倒）**：
  1. 启动 `zygiskd daemon`；
  2. **先启动 `lspd --force`，等待 `/proc/net/unix` 出现 `lspbridge` socket**；
  3. 执行 `setprop ctl.restart zygote`（HarmonyOS `4.3.0.208` 实测仅走第二屏回桌面，可正常恢复）；
  4. 等待新的 `zygote64` 与 `system_server` 就绪，并确认 verbose 日志出现 `sent service to bridge`。
  > 若先重启 `zygote` 再起 `lspd`，`system_server` 内的 companion 会立刻尝试连接 `lspbridge-<uuid>` 并因 `Connection refused(111)` 失败，导致 `lspd` 持续报 `no response from bridge`。
- **推荐命令**：
  - 完整拉起（推荐，`plu.bat` 第 6 步默认调用）：
    ```sh
    adb shell /data/adb/su -c /data/local/tmp/PLU_test/znlsp_up.sh
    ```
  - 分段排查（对应 `plu.bat` 菜单 `[6]` / `[7]`）：
    - `scripts/zn_up.sh`：仅启动 Zygisk Next 并重启 zygote，成功判据为 `zn-daemon` 与 `zn-nsdaemon-zygote` 存活且无 `.abort_msg`（`zn-zygisk-companion64` 为按需拉起的伴随进程，不作硬性失败判据），日志写入 `/data/local/tmp/zn_up.log`。
    - `scripts/lsp_up.sh`：先起 `lspd` 等 `lspbridge` socket → 重启 zygote → 等日志出现 `sent service to bridge`，日志写入 `/data/local/tmp/lsp_up.log`。
    - `scripts/diag_lsp_bridge.sh`：桥接异常时的一键取证脚本，输出 `/data/local/tmp/lsp_diag.log`。
- **激活审核（`scripts/verify_lsp.sh`）**：
  ```sh
  adb shell /data/adb/su -c "sh /data/local/tmp/verify_lsp.sh <模块名>"
  ```
  检查三项：`zn-daemon`/`lspd`/`system_server` 均存活；最新 `verbose_*.log` 在最后一次 `starting server` 或 `system restarted` 之后存在 `sent service to bridge` 且无后续 `no response from bridge`；传入模块名时额外检索 `modules_*.log`。上述脚本均输出 `RESULT=OK` / `RESULT=FAIL` 供宿主机脚本判定结果。
- 内核模块已实现 UAPI 7 `KSU_IOCTL_GET_UID_POLICY_SNAPSHOT` (24)、`KSU_IOCTL_GET_UID_POLICY_EVENT_FD` (25) 及 `_IOR` 版 `KSU_IOCTL_GET_MANAGER_APPID` (`0x80004b0a`)，兼容 Zygisk Next `1.5.4+` 并消除旧版 `CMD_GET_MANAGER_APPID failed with 25` 日志。

---

## 安全前提与已知限制

1. **Manager 身份绑定**：当前内核模块在首次握手时通过进程 `argv[0]`（`mm->arg_start`）识别固定白名单包名（`me.weishu.kernelsu`、`me.yuki.fina`、`me.yuki.fina.pr`，最多 4 槽共存），未做 APK 签名校验且不开放任意第三方动态注册。**加载 `kernelsu.ko` 后请尽快打开官方 KernelSU Manager 或 FinaSU 完成 UID 绑定**。
2. **SELinux 策略托管边界**：目标内核启用了 `CONFIG_HKIP_SELINUX_PROT=y`，本模块**不修改原厂 PRMEM 只读策略池**，而是通过内核模块托管的策略副本替换 `selinux_state.policy` 指针来放宽指定域；执行 `fix_app_perm.sh` 后 `untrusted_app` 系列域将处于 permissive 状态以兼容第三方 Root 应用，请自行评估设备安全边界。
3. **Seccomp 清理权衡**：为兼容 KCFI 且不调用未导出的 `seccomp_filter_release`，在应用进程提权清除 seccomp 时会直接清空 `current->seccomp.filter`，高频提权存在少量内核内存不回收（硬重启即释放，适合临时 Root 场景）。
4. **启动器调试日志**：`libksud_launcher_raw` 会按当前宿主包名向 `/data/user/0/<pkg>/ksu_launcher.log`（回退 `/data/local/tmp/ksu_launcher.log`）追加记录少量启动信息。

---

## 关键构建命令

```sh
# exploit
aarch64-linux-gnu-gcc -O2 -static -pthread -Iksn -DG7VER='"v182-kmod"' -o g182a ghost7.c ksn/kslib.c

# kmod（需 kbuild208，PLU 208 内核源码，clang-15）
make -C <kernel-src> O=<kbuild-out> ARCH=arm64 LLVM=1 LLVM_IAS=1 \
  CROSS_COMPILE=aarch64-linux-gnu- CLANG_PREBUILT_BIN=<llvm15-dir>/ \
  M=<plu_ksu> KCFLAGS="-DCONFIG_MPAM=1" modules

# raw libksud launcher
aarch64-linux-gnu-gcc -O2 -nostdlib -static -fno-stack-protector -fno-builtin \
  -fno-asynchronous-unwind-tables -Wl,-e,_start -o libksud_launcher_raw start.S ksu_raw.c

# su_plu (musl)
musl-gcc -O2 -static -Wall -Wextra -I<plu_ksu_dir> -I<su_client_dir> -o su_plu su_plu.c
```

---

## 关键产物 SHA-256

- `exploit/g182a`: `f1435230afa3c2e7f4cfc641100d8d57c3b60cb25690e82298832ffafbfd45b7`
- `kernelsu.ko`: `786add20e043c8e86c7f647b9f9af346c6dd4791351bb8d0309e2cd83560ce39`
- `plu_probe.ko`: `8873e54d5008bdac39f66d96f40902e28da4f1e22e82d828253f89d189578d33`
- `libksud_launcher_raw`: `483cfc32a9aeb1f296a71467b87b22ae73a05024f40198f5bb8786d1d5a16678`
- `su_plu`: `407a6e9e98f1206b2c51919f61370be5c92a46858cf36c0317c74996a8f02919`
- `KernelSU.apk` (v3.3.2, uapi 7): `6ec8cf9be90b88328e9298702b43be42c1d12f8843c34dddf8de6bee38115790`
- `ksud.real` (aarch64-linux-android): `6f8bea8ebd31517fa78b0f49855d2eec1505d4bc9891fc1e565d760a3d12833c`

完整文件校验清单见 `SHA256SUMS.txt`。

---

## 致谢

- **[tiann/KernelSU](https://github.com/tiann/KernelSU)**：提供 KernelSU 架构规范、UAPI 定义以及官方 Manager / `ksud` 上游实现。
- **[LyraVoid/FinaSU](https://github.com/LyraVoid/FinaSU)**：提供 FinaSU 管理器与 UAPI 7 扩展接口参考。
- **[lukasmaar/kernelsnitch](https://github.com/lukasmaar/kernelsnitch)**：`exploit/ksn/kernelsnitch/` 上游开源实现。

---

## 开源协议

- `ksu/kmod/`、`ksu/probe/`、`ksu/userspace/` 采用 **GPL-2.0** 许可（见根目录 [LICENSE](LICENSE)）。
- `exploit/`、`host/`、`scripts/` 采用 **GPL-3.0** 许可（见 [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)），第三方依赖及原始版权声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 `LICENSES/`。
