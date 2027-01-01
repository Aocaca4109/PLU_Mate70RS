@echo off
chcp 936 >nul
setlocal EnableExtensions DisableDelayedExpansion
title PLU-AL10 临时root - Aocaca

if not defined ADB set "ADB=adb"
set "ADB_BIN=%ADB:"=%"
if /i not "%ADB_BIN%"=="adb" set "ADB="%ADB_BIN%""
if not defined PKG set "PKG=/data/local/tmp/PLU_test"
for %%I in ("%~dp0..") do set "SRC=%%~fI"
if defined SERIAL set "ADB=%ADB% -s %SERIAL%"
if "%~1"=="" set "INTERACTIVE=1"
if not "%~1"=="" set "CMD=%~1"
if defined INTERACTIVE goto menu
goto dispatch

:menu
cls
echo.
echo  ============================================================
echo   PLU-AL10 临时 root 一键工具
echo   Aocaca
echo  ============================================================
echo.
echo  本工具通过 CVE-2026-43499 在 Mate 70 RS 上获取临时 root：
echo    - g182a 拿到内核写权限与 root 守护进程
echo    - 加载 PLU 专用 kernelsu.ko，安装 su 与管理器
echo    - 启动 Zygisk Next 与 LSPosed 使模块能挂载
echo.
echo  硬重启后 root 会丢失，跑一次即恢复；/data 下的内容保留。
echo.
echo  ------------------------------------------------------------
echo   [1] 完整流程   一键跑完（root + 自动拉起已装模块 + 检查）
echo   [2] 推送文件   只传文件到手机
echo   [3] 漏洞利用   只运行 g182a 取得 root 守护进程
echo   [4] 加载模块   只加载 kernelsu.ko
echo   [5] 修复 su    修复 /data/adb 权限并安装 su
echo   [6] 启动Zygisk 启动 Zygisk Next（重启 zygote）
echo   [7] 启动LSPosed 启动 LSPosed（先起 lspd 再重启 zygote）
echo   [8] 检查状态   查看 root / Zygisk / LSPosed 状态
echo   [9] 配置管理器 配置 KernelSU / FinaSU 管理器并替换 libksud.so
echo   [0] 退出
echo  ------------------------------------------------------------
echo.
set "CMD="
set /p "CMD=请输入数字后回车: "
if "%CMD%"=="" goto menu
if "%CMD%"=="0" goto end
if "%CMD%"=="1" set "CMD=all"
if "%CMD%"=="2" set "CMD=push"
if "%CMD%"=="3" set "CMD=exploit"
if "%CMD%"=="4" set "CMD=load"
if "%CMD%"=="5" set "CMD=su"
if "%CMD%"=="6" set "CMD=zygisk"
if "%CMD%"=="7" set "CMD=lsposed"
if "%CMD%"=="8" set "CMD=status"
if "%CMD%"=="9" set "CMD=manager"

:dispatch
echo.
echo  正在检查 adb 与手机连接...
if /i "%ADB_BIN%"=="adb" (where adb >nul 2>nul || goto no_adb) else (if not exist "%ADB_BIN%" goto no_adb)
set "NDEV=0"
for /f "skip=1 tokens=1,2" %%a in ('call %ADB% devices 2^>nul') do if "%%b"=="device" set /a NDEV+=1
if %NDEV% GTR 1 if not defined SERIAL goto multi_dev
%ADB% get-state >nul 2>nul
if errorlevel 1 goto no_device
echo  读取版本信息...
set "DEV_MODEL="
set "DEV_BUILD="
set "DEV_INC="
set "DEV_KERN="
for /f "delims=" %%A in ('call %ADB% shell getprop ro.product.model 2^>nul') do set "DEV_MODEL=%%A"
for /f "delims=" %%A in ('call %ADB% shell getprop ro.build.display.id 2^>nul') do set "DEV_BUILD=%%A"
for /f "delims=" %%A in ('call %ADB% shell getprop ro.build.version.incremental 2^>nul') do set "DEV_INC=%%A"
for /f "delims=" %%A in ('call %ADB% shell uname -r 2^>nul') do set "DEV_KERN=%%A"
echo  设备型号：%DEV_MODEL%
echo  系统版本：%DEV_BUILD%
echo  增量版本：%DEV_INC%
echo  内核版本：%DEV_KERN%
set "VER_OK=1"
set "INC_OK="
if /i not "%DEV_MODEL%"=="PLU-AL10" set "VER_OK=0"
echo %DEV_KERN% END | findstr /R /C:"^5\.10\.43 " /C:" 5\.10\.43 " >nul || set "VER_OK=0"
echo %DEV_INC% END  | findstr /R /C:"^4\.3\.0\.208[ (]" /C:" 4\.3\.0\.208[ (]" >nul && set "INC_OK=1"
echo %DEV_BUILD% END | findstr /R /C:"^4\.3\.0\.208[ (]" /C:" 4\.3\.0\.208[ (]" >nul && set "INC_OK=1"
if not defined INC_OK set "VER_OK=0"
if "%VER_OK%"=="0" goto ver_bad
echo  版本核对通过。
set "RC=0"
set "PUSHED="
set "FULL="
if /i "%CMD%"=="all" goto run_all
if /i "%CMD%"=="push" goto run_push
if /i "%CMD%"=="exploit" goto run_exploit
if /i "%CMD%"=="load" goto run_load
if /i "%CMD%"=="su" goto run_su
if /i "%CMD%"=="zygisk" goto run_zygisk
if /i "%CMD%"=="lsposed" goto run_lsposed
if /i "%CMD%"=="status" goto run_status
if /i "%CMD%"=="manager" goto run_manager
echo  [错误] 未知的参数：%CMD%
set "RC=2"
goto done

:no_adb
echo.
echo  [错误] 电脑上找不到 adb。请安装 Android platform-tools 并把它加进 PATH。
set "RC=1"
goto done
:no_device
echo.
echo  [错误] 没有检测到手机。请确认：数据线连着、USB 调试已开、手机上的授权弹窗点了允许。
set "RC=1"
goto done
:multi_dev
echo.
echo  [错误] 同时连着多台设备，请先 set SERIAL=序列号 再运行。
echo  可以用 adb devices 查看序列号。
set "RC=1"
goto done
:ver_bad
echo.
echo  ============================================================
echo   版本不一致，已中止，未对手机做任何改动。
echo   本工具只支持：HUAWEI PLU-AL10 (Mate 70 RS)，HarmonyOS 4.3.0.208，内核 5.10.43。
echo   当前设备：型号=%DEV_MODEL%  版本=%DEV_BUILD%  内核=%DEV_KERN%
echo   需要适配请找 Aocaca
echo  ============================================================
set "RC=1"
goto done

:run_all
set "FULL=1"
set "DEV_UPTIME="
for /f "tokens=1" %%A in ('call %ADB% shell cut -d. -f1 /proc/uptime 2^>nul') do set "DEV_UPTIME=%%A"
if not defined DEV_UPTIME goto uptime_err
echo %DEV_UPTIME%| findstr /R "^[0-9][0-9]*$" >nul || goto uptime_err
if %DEV_UPTIME% LSS 150 goto uptime_low
echo  开机时长：%DEV_UPTIME% 秒（已满 150 秒，允许执行）。
echo.
echo  ============================================================
echo   开始完整流程，最多 7 步，请保持手机连接不要拔线。
echo  ============================================================
goto run_all_go
:uptime_low
set /a "UPTIME_WAIT=150 - %DEV_UPTIME%"
echo.
echo  ============================================================
echo   [已拦截] 设备刚开机不久（当前已开机 %DEV_UPTIME% 秒，低于 150 秒）。
echo   开机初期系统服务与内存状态尚不稳定，已拒绝执行完整流程。
echo   请再等待约 %UPTIME_WAIT% 秒（开机满 150 秒以上）后再选 [1]。
echo  ============================================================
set "RC=1"
goto done
:uptime_err
echo.
echo  ============================================================
echo   [已拦截] 无法读取设备开机时长（/proc/uptime），已拒绝执行完整流程。
echo   请确认设备连接稳定后再试。
echo  ============================================================
set "RC=1"
goto done
:run_all_go
call :step_adb
call :check_dev
if errorlevel 1 goto dev_lost
if defined KSU_LIVE goto already_root
goto full_root
:already_root
%ADB% shell "/data/adb/su -c id" > "%TEMP%\plu_su_chk.txt" 2>&1
findstr /C:"uid=0" "%TEMP%\plu_su_chk.txt" >nul && goto already_full_ready
echo   kernelsu 已加载但 /data/adb/su 未就绪，跳过漏洞与加载，继续恢复 su 与模块。
goto after_root
:already_full_ready
echo.
echo  ============================================================
echo   [已拦截] 手机当前已处于完整 root 状态（kernelsu 与 su 均已就绪）。
echo   未重复执行完整流程（避免无故重启 zygote 关闭前台应用）。
echo   - 查看运行状态：请选 [8] 检查状态
echo   - 拉起/重启模块：请选 [6] 启动Zygisk 或 [7] 启动LSPosed
echo   - 配置管理器：请选 [9] 配置管理器
echo   - 重头来过：请先硬重启手机后再选 [1]
echo  ============================================================
goto done

:full_root
call :step_push
if errorlevel 1 set "FAIL_STEP=2 传送文件"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
call :probe_plu_daemon
if defined PLU_DAEMON goto skip_exploit_to_load
call :step_exploit
if errorlevel 2 goto dev_lost
if errorlevel 1 set "FAIL_STEP=3 运行漏洞程序"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
goto do_step_load
:skip_exploit_to_load
echo   检测到 root 守护进程 (@plu_su) 已在运行，跳过第 3 步漏洞利用。
:do_step_load
call :step_load
if errorlevel 1 set "FAIL_STEP=4 加载 kernelsu.ko"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
:after_root
call :step_push_once
if errorlevel 1 set "FAIL_STEP=2 传送文件"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
call :step_su
if errorlevel 1 set "FAIL_STEP=5 修复 su"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
call :step_znlsp
if errorlevel 1 set "FAIL_STEP=6 启动 Zygisk+LSPosed"
if errorlevel 1 goto step_fail
call :check_dev
if errorlevel 1 goto dev_lost
call :step_verify
if errorlevel 1 set "FAIL_STEP=7 检查结果"
if errorlevel 1 goto step_fail
goto verdict

:run_push
call :step_push
if errorlevel 1 set "FAIL_STEP=推送文件"
if errorlevel 1 goto step_fail
goto verdict
:run_exploit
call :probe_ksu_live
if defined KSU_LIVE goto already_live_block
call :probe_plu_daemon
if defined PLU_DAEMON goto daemon_already_block
%ADB% shell "if [ -f %PKG%/g182a ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto need_push_block
call :step_exploit
if errorlevel 2 goto dev_lost
if errorlevel 1 set "FAIL_STEP=运行漏洞程序"
if errorlevel 1 goto step_fail
goto verdict
:run_load
call :probe_ksu_live
if defined KSU_LIVE goto already_live_block
%ADB% shell "if [ -f %PKG%/g182a ] && [ -f %PKG%/kernelsu.ko ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto need_push_block
call :probe_plu_daemon
if not defined PLU_DAEMON goto need_daemon_block
call :step_load
if errorlevel 1 set "FAIL_STEP=加载 kernelsu.ko"
if errorlevel 1 goto step_fail
goto verdict
:already_live_block
echo.
echo  ============================================================
echo   [已拦截] 检测到 kernelsu 已加载（当前已处于 root 状态）。
echo   未执行 %CMD%，如需重新执行请先硬重启手机后再试。
echo  ============================================================
goto done
:daemon_already_block
echo.
echo  ============================================================
echo   [已拦截] 检测到 root 守护进程 (@plu_su) 已在运行。
echo   请直接选 [4] 加载模块，切勿重复触发漏洞。
echo  ============================================================
goto done
:need_push_block
echo.
echo  ============================================================
echo   [已拦截] 设备上缺少必要文件（%PKG%）。
echo   未执行 %CMD%，请先选 [2] 推送文件（或直接选 [1] 完整流程）。
echo  ============================================================
set "RC=1"
goto done
:need_daemon_block
echo.
echo  ============================================================
echo   [已拦截] 未检测到 root 守护进程 (@plu_su)。
echo   未执行 load，请先选 [3] 漏洞利用（或直接选 [1] 完整流程）。
echo  ============================================================
set "RC=1"
goto done
:run_su
call :probe_ksu_live
if not defined KSU_LIVE goto need_ksu_block
%ADB% shell "/data/adb/su -c 'id && test -x /data/adb/ksu/bin/ksud && echo KSU_BIN_OK'" > "%TEMP%\plu_su_chk.txt" 2>&1
findstr /C:"uid=0" "%TEMP%\plu_su_chk.txt" >nul && findstr /C:"KSU_BIN_OK" "%TEMP%\plu_su_chk.txt" >nul && goto su_already_ready
%ADB% shell "if [ -f %PKG%/su_plu ] && [ -f %PKG%/setup_ksu.sh ] && [ -f %PKG%/restore_su_env.sh ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto need_push_block
call :step_su
if errorlevel 1 set "FAIL_STEP=修复 su"
if errorlevel 1 goto step_fail
goto verdict
:su_already_ready
echo.
echo  ============================================================
echo   [已拦截] 检测到 /data/adb/su (uid=0) 与 ksud 已正常可用。
echo   未重复执行 su 修复（如需检查状态请选 [8]）。
echo  ============================================================
goto done
:need_ksu_block
echo.
echo  ============================================================
echo   [已拦截] 未检测到 kernelsu 内核模块（当前尚未取得临时 root）。
echo   未执行 %CMD%，请先跑 [1] 完整流程（或依次跑 [2]/[3]/[4]）后再试。
echo  ============================================================
set "RC=1"
goto done
:run_zygisk
call :step_zygisk
if errorlevel 1 set "FAIL_STEP=启动Zygisk"
if errorlevel 1 goto step_fail
goto verdict
:run_lsposed
call :step_lsposed
if errorlevel 1 set "FAIL_STEP=启动LSPosed"
if errorlevel 1 goto step_fail
goto verdict
:run_status
call :step_verify
if errorlevel 1 set "RC=1"
goto verdict
:run_manager
call :step_manager
if errorlevel 1 set "FAIL_STEP=配置管理器"
if errorlevel 1 goto step_fail
goto verdict

:check_dev
%ADB% get-state >nul 2>nul
if errorlevel 1 exit /b 1
exit /b 0

:step_fail
echo.
echo  ============================================================
echo    [中止] 步骤 %FAIL_STEP% 未通过，剩余步骤已取消执行。
echo    请把上面这步的报错保存下来，重启手机后重试或发给作者。
echo  ============================================================
set "RC=1"
goto done
:dev_lost
echo.
echo  ============================================================
echo   [掉线] 检测到设备已断开连接。
echo   可能原因：内核 panic、系统崩溃或数据线松动。
echo   剩余步骤已取消执行，请等待手机重启后再试。
echo  ============================================================
set "RC=2"
goto done

:probe_ksu_live
set "KSU_LIVE="
%ADB% shell "grep -m1 '^kernelsu ' /proc/modules" > "%TEMP%\plu_ksu.txt" 2>&1
findstr /B /C:"kernelsu " "%TEMP%\plu_ksu.txt" >nul && set "KSU_LIVE=1"
exit /b 0

:probe_plu_daemon
set "PLU_DAEMON="
%ADB% shell "grep -q '@plu_su' /proc/net/unix 2>/dev/null && echo DAEMON_OK" > "%TEMP%\plu_dmn.txt" 2>&1
findstr /C:"DAEMON_OK" "%TEMP%\plu_dmn.txt" >nul && set "PLU_DAEMON=1"
exit /b 0

:step_adb
echo.
echo  [步骤 1/7] 检查手机连接与 root 状态
call :probe_ksu_live
type "%TEMP%\plu_ksu.txt"
if not defined KSU_LIVE echo   当前没有加载 kernelsu 模块，属于正常情况。
if defined KSU_LIVE echo   发现 kernelsu 已加载，手机目前处于 root 状态。
echo   第 1 步完成。
exit /b 0

:step_push
echo.
echo  [步骤 2/7] 传送文件到手机
call :push_payload
if errorlevel 1 goto fail_push
exit /b 0
:step_push_once
if defined PUSHED exit /b 0
call :push_payload
if errorlevel 1 goto fail_push
exit /b 0
:fail_push
echo  [失败] 文件传送失败，请检查数据线和手机存储空间。
exit /b 1

:push_payload
echo   正在传输 %PKG% ...
%ADB% shell mkdir -p %PKG%
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\exploit\g182a" "%PKG%/g182a" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\ksu\build\kernelsu.ko" "%PKG%/kernelsu.ko" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\ksu\build\ksud.real" "%PKG%/ksud.real" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\ksu\userspace\su_plu" "%PKG%/su_plu" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\ksu\userspace\libksud_launcher_raw" "%PKG%/libksud_launcher" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\restore_su_env.sh" "%PKG%/restore_su_env.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\fix_ksu_perm.sh" "%PKG%/fix_ksu_perm.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\fix_app_perm.sh" "%PKG%/fix_app_perm.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\setup_ksu.sh" "%PKG%/setup_ksu.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\patch_libksud.sh" "%PKG%/patch_libksud.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\patch_finasu.sh" "%PKG%/patch_finasu.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\zn_up.sh" "%PKG%/zn_up.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\lsp_up.sh" "%PKG%/lsp_up.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\znlsp_up.sh" "%PKG%/znlsp_up.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\verify_lsp.sh" "%PKG%/verify_lsp.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\recover_after_reboot.sh" "%PKG%/recover_after_reboot.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\diag_modules.sh" "%PKG%/diag_modules.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\diag_lsp_bridge.sh" "%PKG%/diag_lsp_bridge.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\lsp_check.sh" "%PKG%/lsp_check.sh" >nul
if errorlevel 1 exit /b 1
%ADB% push "%SRC%\scripts\lsp_keep_lspd.sh" "%PKG%/lsp_keep_lspd.sh" >nul
if errorlevel 1 exit /b 1
%ADB% shell "chmod 755 %PKG%/*.sh %PKG%/g182a %PKG%/su_plu %PKG%/ksud.real %PKG%/libksud_launcher"
if errorlevel 1 exit /b 1
set "PUSHED=1"
echo   文件已传到 %PKG%
exit /b 0

:step_exploit
echo.
echo  [步骤 3/7] 运行漏洞程序，取得 root 守护进程
echo   g182a 会触发 CVE-2026-43499，需要几十秒，期间手机可能卡顿。
echo   设备侧同时写 /data/local/tmp/g182a.log，panic/掉线后可用 cat 取回全量日志。
%ADB% shell "%PKG%/g182a 11 156 0 0 0 2 128 32 14 1 2>&1 | tee /data/local/tmp/g182a.log"
set "EC=%errorlevel%"
%ADB% shell "grep -q 'ESCALATE PASS' /data/local/tmp/g182a.log && echo ESC_OK" > "%TEMP%\plu_esc.txt" 2>&1
findstr /C:"ESC_OK" "%TEMP%\plu_esc.txt" >nul || goto explode_check
echo   漏洞程序已执行完成，第 3 步完成。
exit /b 0
:explode_check
echo  -- 设备侧日志 /data/local/tmp/g182a.log 尾部 --
%ADB% shell "tail -n 40 /data/local/tmp/g182a.log 2>/dev/null" 2>nul
echo  -------------------------
%ADB% get-state >nul 2>nul
if errorlevel 1 exit /b 2
echo  [警告] 漏洞程序没有输出 [plu] ESCALATE PASS。请硬重启后再试。
exit /b 1

:step_load
echo.
echo  [步骤 4/7] 加载 kernelsu.ko 内核模块
%ADB% shell "if [ -f %PKG%/kernelsu.ko ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto fail_load
%ADB% shell "%PKG%/g182a c __mod %PKG%/kernelsu.ko 2>&1 | tee -a /data/local/tmp/g182a.log"
%ADB% shell "grep -m1 '^kernelsu ' /proc/modules" > "%TEMP%\plu_mod.txt" 2>&1
type "%TEMP%\plu_mod.txt"
findstr /B /C:"kernelsu " "%TEMP%\plu_mod.txt" >nul || goto fail_load
%ADB% shell "if [ -c /dev/ksu_plu ]; then echo NODE_OK; else echo NODE_MISSING; fi" > "%TEMP%\plu_node.txt" 2>&1
type "%TEMP%\plu_node.txt"
findstr /C:"NODE_OK" "%TEMP%\plu_node.txt" >nul || goto fail_load
echo   模块已加载，/dev/ksu_plu 存在，第 4 步完成。
exit /b 0
:fail_load
echo  [失败] kernelsu.ko 没有加载成功（缺文件、加载失败或 /dev/ksu_plu 不存在）。
exit /b 1

:step_su
echo.
echo  [步骤 5/7] 修复 /data/adb 权限并安装 su
%ADB% shell "if [ -f %PKG%/su_plu ] && [ -f %PKG%/setup_ksu.sh ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto fail_su
%ADB% shell "rm -f /data/local/tmp/su_plu /data/local/tmp/ksud.real /data/local/tmp/restore_su_env.sh /data/local/tmp/fix_ksu_perm.sh /data/local/tmp/fix_app_perm.sh /data/local/tmp/setup_ksu.sh && cp -f %PKG%/su_plu /data/local/tmp/su_plu && cp -f %PKG%/ksud.real /data/local/tmp/ksud.real && for f in restore_su_env.sh fix_ksu_perm.sh fix_app_perm.sh setup_ksu.sh; do cp -f %PKG%/$f /data/local/tmp/$f || exit 1; done && chmod 755 /data/local/tmp/su_plu /data/local/tmp/ksud.real /data/local/tmp/*.sh"
if errorlevel 1 goto fail_su
%ADB% shell "chmod 755 /data/local/tmp/su_plu /data/local/tmp/ksud.real /data/local/tmp/*.sh"
if errorlevel 1 goto fail_su
%ADB% shell /data/local/tmp/su_plu -c /data/local/tmp/restore_su_env.sh
if errorlevel 1 goto fail_su
%ADB% shell /data/local/tmp/su_plu -c /data/local/tmp/setup_ksu.sh
if errorlevel 1 goto fail_su
%ADB% shell /data/adb/su -c id | findstr /C:"uid=0" >nul
if errorlevel 1 goto fail_su
echo   su 已可用，第 5 步完成。
exit /b 0
:fail_su
echo  [失败] su 安装或权限修复失败（上面有具体报错）。
exit /b 1

:step_znlsp
echo.
echo  [步骤 6/7] 启动 Zygisk Next + LSPosed
set "HAS_ZN=0"
set "HAS_LSP=0"
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisksu && echo ZN_DIR_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"ZN_DIR_OK" "%TEMP%\plu_modchk.txt" >nul && set "HAS_ZN=1"
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisk_lsposed && echo LSP_DIR_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"LSP_DIR_OK" "%TEMP%\plu_modchk.txt" >nul && set "HAS_LSP=1"
if "%HAS_ZN%%HAS_LSP%"=="00" goto skip_znlsp_none
if "%HAS_ZN%%HAS_LSP%"=="01" goto skip_znlsp_nozn
if "%HAS_ZN%%HAS_LSP%"=="10" goto znlsp_only_zn
echo   顺序：起 zygiskd → 起 lspd 并等 lspbridge socket → 重启 zygote → 等 system_server 的 companion 连上。
echo   顺序不能反：zygote 重启时 companion 会立刻 connect，lspd 还没建 socket 就是 Connection refused。
%ADB% shell "rm -f /data/local/tmp/znlsp_up.log /data/local/tmp/zn_daemon.log /data/local/tmp/lspd_daemon.log && : > /data/local/tmp/znlsp_up.log && : > /data/local/tmp/zn_daemon.log && : > /data/local/tmp/lspd_daemon.log && chmod 666 /data/local/tmp/znlsp_up.log /data/local/tmp/zn_daemon.log /data/local/tmp/lspd_daemon.log && echo LOG_DEL_OK" > "%TEMP%\plu_logdel.txt" 2>&1
findstr /C:"LOG_DEL_OK" "%TEMP%\plu_logdel.txt" >nul || goto fail_znlsp
%ADB% shell /data/adb/su -c %PKG%/znlsp_up.sh | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
%ADB% shell "grep -q 'RESULT=OK' /data/local/tmp/znlsp_up.log && echo RESULT_OK" > "%TEMP%\plu_znlsp.txt" 2>&1
findstr /C:"RESULT_OK" "%TEMP%\plu_znlsp.txt" >nul || goto fail_znlsp
echo   Zygisk Next 与 LSPosed 已启动（桥接已建立），第 6 步完成。
exit /b 0
:znlsp_only_zn
echo   检测到已安装 Zygisk Next（未安装 LSPosed），仅启动 Zygisk Next...
%ADB% shell "rm -f /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log && : > /data/local/tmp/zn_up.log && : > /data/local/tmp/zn_daemon.log && chmod 666 /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log && echo LOG_DEL_OK" > "%TEMP%\plu_logdel.txt" 2>&1
findstr /C:"LOG_DEL_OK" "%TEMP%\plu_logdel.txt" >nul || goto fail_zn_only
%ADB% shell /data/adb/su -c %PKG%/zn_up.sh | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
%ADB% shell "grep -q 'RESULT=OK' /data/local/tmp/zn_up.log && echo RESULT_OK" > "%TEMP%\plu_zn.txt" 2>&1
findstr /C:"RESULT_OK" "%TEMP%\plu_zn.txt" >nul || goto fail_zn_only
echo   Zygisk Next 已启动（未安装 LSPosed，已跳过 LSPosed），第 6 步完成。
exit /b 0
:skip_znlsp_none
echo   [跳过] 尚未安装 Zygisk Next / LSPosed 模块，跳过模块启动。
echo   提示：临时 root 已可用；如需使用模块，请先选菜单 [9] 配置管理器，安装 Zygisk Next / LSPosed 后再选 [6]/[7] 拉起。
exit /b 0
:skip_znlsp_nozn
echo   [跳过] 检测到 LSPosed 但未安装 Zygisk Next（LSPosed 依赖 Zygisk Next），跳过模块启动。
echo   提示：请先在 KernelSU / FinaSU 管理器中安装 Zygisk Next 模块后再拉起。
exit /b 0
:fail_zn_only
echo  [失败] zn_up.sh 没有跑通，设备侧日志 /data/local/tmp/zn_up.log 里有详细原因。
exit /b 1
:fail_znlsp
echo  [失败] znlsp_up.sh 没有跑通，设备侧日志 /data/local/tmp/znlsp_up.log 里有 RESULT=FAIL 与 [X] 行。
exit /b 1

:step_zygisk
echo.
echo  [单独操作] 启动 Zygisk Next
%ADB% shell "/data/adb/su -c 'id'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"uid=0" "%TEMP%\plu_modchk.txt" >nul || goto need_root
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisksu && echo MOD_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"MOD_OK" "%TEMP%\plu_modchk.txt" >nul || goto skip_zygisk
%ADB% shell "if [ -f %PKG%/zn_up.sh ]; then echo ZSH_OK; else echo ZSH_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"ZSH_OK" "%TEMP%\plu_file.txt" >nul || call :push_zn_up
%ADB% shell "rm -f /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log && : > /data/local/tmp/zn_up.log && : > /data/local/tmp/zn_daemon.log && chmod 666 /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log && echo LOG_DEL_OK" > "%TEMP%\plu_logdel.txt" 2>&1
findstr /C:"LOG_DEL_OK" "%TEMP%\plu_logdel.txt" >nul || goto fail_zygisk
%ADB% shell /data/adb/su -c %PKG%/zn_up.sh | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
%ADB% shell "grep -q 'RESULT=OK' /data/local/tmp/zn_up.log && echo RESULT_OK" > "%TEMP%\plu_zn.txt" 2>&1
findstr /C:"RESULT_OK" "%TEMP%\plu_zn.txt" >nul || goto fail_zygisk
echo   Zygisk Next 已单独启动（nsdaemon 已出现）。
exit /b 0
:skip_zygisk
echo   [跳过] 手机上没装 Zygisk Next（/data/adb/modules/zygisksu 不存在）。
exit /b 0
:need_root
echo  [失败] 还没有 root（/data/adb/su -c id 没有返回 uid=0）。
echo  先跑菜单 [1] 完整流程或 [3]/[4]/[5] 取得临时 root 再试。
exit /b 1
:fail_zygisk
echo  [失败] Zygisk Next 没有注入成功（LSPosed 依赖它）。
exit /b 1

:step_lsposed
echo.
echo  [单独操作] 启动 LSPosed
%ADB% shell "/data/adb/su -c 'id'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"uid=0" "%TEMP%\plu_modchk.txt" >nul || goto need_root
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisk_lsposed && echo MOD_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"MOD_OK" "%TEMP%\plu_modchk.txt" >nul || goto skip_lsp
%ADB% shell "pidof zn-daemon >/dev/null && echo ZN_RUN_OK" > "%TEMP%\plu_pid.txt" 2>&1
findstr /C:"ZN_RUN_OK" "%TEMP%\plu_pid.txt" >nul || goto need_zn_for_lsp
%ADB% shell "if [ -f %PKG%/lsp_up.sh ] && [ -f %PKG%/diag_lsp_bridge.sh ]; then echo LSH_OK; else echo LSH_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"LSH_OK" "%TEMP%\plu_file.txt" >nul || call :push_lsp_up
%ADB% shell "rm -f /data/local/tmp/lsp_up.log /data/local/tmp/lspd_daemon.log && : > /data/local/tmp/lsp_up.log && : > /data/local/tmp/lspd_daemon.log && chmod 666 /data/local/tmp/lsp_up.log /data/local/tmp/lspd_daemon.log && echo LOG_DEL_OK" > "%TEMP%\plu_logdel.txt" 2>&1
findstr /C:"LOG_DEL_OK" "%TEMP%\plu_logdel.txt" >nul || goto fail_lsp
%ADB% shell /data/adb/su -c %PKG%/lsp_up.sh | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
%ADB% shell "grep -q 'RESULT=OK' /data/local/tmp/lsp_up.log && echo RESULT_OK" > "%TEMP%\plu_lsp.txt" 2>&1
findstr /C:"RESULT_OK" "%TEMP%\plu_lsp.txt" >nul || goto fail_lsp
echo   LSPosed 已单独启动（桥接已建立）。
exit /b 0
:skip_lsp
echo   [跳过] 手机上没装 LSPosed（/data/adb/modules/zygisk_lsposed 不存在）。
exit /b 0
:need_zn_for_lsp
echo  [已拦截] 未检测到 Zygisk Next (zn-daemon)，LSPosed 依赖它。
echo  请先选菜单 [6] 启动Zygisk，再运行 [7] 启动LSPosed。
exit /b 1
:fail_lsp
echo  [失败] LSPosed 没有起来或桥接没建立。
%ADB% shell "rm -f /data/local/tmp/lsp_diag.log && : > /data/local/tmp/lsp_diag.log && chmod 666 /data/local/tmp/lsp_diag.log" >nul 2>&1
%ADB% shell /data/adb/su -c %PKG%/diag_lsp_bridge.sh | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
%ADB% shell "cat /data/local/tmp/lsp_diag.log" | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
exit /b 1

:step_verify
echo.
echo  [步骤 7/7] 检查结果
set "KSUS=0"
set "NODES=0"
set "ROOTS=0"
set "HAS_ZN=0"
set "HAS_LSP=0"
set "ZYG=0"
set "LSPD=0"
set "LSPOK=0"
set "VERIFY_MODE=full"
%ADB% shell "grep -m1 '^kernelsu ' /proc/modules" > "%TEMP%\plu_v1.txt" 2>&1
type "%TEMP%\plu_v1.txt"
findstr /B /C:"kernelsu " "%TEMP%\plu_v1.txt" >nul && set "KSUS=1"
%ADB% shell "if [ -c /dev/ksu_plu ]; then echo NODE_OK; else echo NODE_MISSING; fi" > "%TEMP%\plu_v2.txt" 2>&1
type "%TEMP%\plu_v2.txt"
findstr /C:"NODE_OK" "%TEMP%\plu_v2.txt" >nul && set "NODES=1"
%ADB% shell "/data/adb/su -c id" > "%TEMP%\plu_v3.txt" 2>&1
type "%TEMP%\plu_v3.txt"
findstr /C:"uid=0" "%TEMP%\plu_v3.txt" >nul && set "ROOTS=1"
if not "%ROOTS%"=="1" goto verify_summary
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisksu && echo ZN_DIR_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"ZN_DIR_OK" "%TEMP%\plu_modchk.txt" >nul && set "HAS_ZN=1"
%ADB% shell "/data/adb/su -c 'test -d /data/adb/modules/zygisk_lsposed && echo LSP_DIR_OK'" > "%TEMP%\plu_modchk.txt" 2>&1
findstr /C:"LSP_DIR_OK" "%TEMP%\plu_modchk.txt" >nul && set "HAS_LSP=1"
%ADB% shell "for n in zn-daemon zn-nsdaemon-zygote zn-zygisk-companion64 lspd; do echo $n=$(pidof $n); done"
if not "%HAS_ZN%"=="1" goto verify_summary
%ADB% shell "pidof zn-daemon >/dev/null && echo ZN_OK" > "%TEMP%\plu_pid.txt" 2>&1
findstr /C:"ZN_OK" "%TEMP%\plu_pid.txt" >nul && set "ZYG=1"
if not "%HAS_LSP%"=="1" goto verify_summary
%ADB% shell "pidof lspd >/dev/null && echo LSPD_OK" > "%TEMP%\plu_pid.txt" 2>&1
findstr /C:"LSPD_OK" "%TEMP%\plu_pid.txt" >nul && set "LSPD=1"
%ADB% shell "if [ -f %PKG%/verify_lsp.sh ]; then echo VSH_OK; else echo VSH_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"VSH_OK" "%TEMP%\plu_file.txt" >nul || call :push_verify_lsp
%ADB% shell "/data/adb/su -c 'sh %PKG%/verify_lsp.sh'" > "%TEMP%\plu_verify.txt" 2>&1
type "%TEMP%\plu_verify.txt" | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
findstr /C:"RESULT=OK" "%TEMP%\plu_verify.txt" >nul && set "LSPOK=1"
:verify_summary
echo.
if "%KSUS%"=="1" echo   [通过] 内核模块 kernelsu 已加载。
if not "%KSUS%"=="1" echo   [未通过] 内核模块 kernelsu 没有加载。
if "%NODES%"=="1" echo   [通过] 设备节点 /dev/ksu_plu 存在。
if not "%NODES%"=="1" echo   [未通过] 设备节点 /dev/ksu_plu 不存在。
if "%ROOTS%"=="1" echo   [通过] su 可以执行命令。
if not "%ROOTS%"=="1" echo   [未通过] su 无法执行命令。
if not "%ROOTS%"=="1" goto verify_fail
if "%HAS_ZN%%HAS_LSP%"=="00" goto verify_nomod
if "%HAS_ZN%%HAS_LSP%"=="01" goto verify_nozn
if "%HAS_ZN%%HAS_LSP%"=="10" goto verify_znonly
if "%ZYG%"=="1" echo   [通过] zn-daemon 正在运行。
if not "%ZYG%"=="1" echo   [未通过] zn-daemon 没有运行。
if "%LSPD%"=="1" echo   [通过] lspd 正在运行。
if not "%LSPD%"=="1" echo   [未通过] lspd 没有运行。
if "%LSPOK%"=="1" echo   [通过] LSPosed 审核确认已真实激活。
if not "%LSPOK%"=="1" echo   [未通过] LSPosed 审核未通过。
echo.
if "%KSUS%%NODES%%ROOTS%%ZYG%%LSPD%%LSPOK%"=="111111" goto verify_ok
goto verify_fail
:verify_znonly
set "VERIFY_MODE=znonly"
if "%ZYG%"=="1" echo   [通过] zn-daemon 正在运行。
if not "%ZYG%"=="1" echo   [未通过] zn-daemon 没有运行。
echo   [跳过] 未安装 LSPosed 模块，已跳过 lspd 与桥接审核。
echo.
if "%KSUS%%NODES%%ROOTS%%ZYG%"=="1111" goto verify_ok
goto verify_fail
:verify_nomod
set "VERIFY_MODE=nomod"
echo   [跳过] 未安装 Zygisk Next / LSPosed 模块，已跳过模块检查。
echo.
if "%KSUS%%NODES%%ROOTS%"=="111" goto verify_ok
goto verify_fail
:verify_nozn
set "VERIFY_MODE=nozn"
echo   [提示] 已安装 LSPosed 但缺少 Zygisk Next，LSPosed 无法单独运行。
echo.
if "%KSUS%%NODES%%ROOTS%"=="111" goto verify_ok
goto verify_fail
:verify_fail
echo.
exit /b 1
:verify_ok
echo   检查全部通过，第 7 步完成。
exit /b 0
:push_verify_lsp
%ADB% shell mkdir -p %PKG% >nul 2>nul
%ADB% push "%SRC%\scripts\verify_lsp.sh" "%PKG%/verify_lsp.sh" >nul 2>nul
%ADB% shell chmod 755 %PKG%/verify_lsp.sh >nul 2>nul
exit /b 0
:push_zn_up
%ADB% shell mkdir -p %PKG% >nul 2>nul
%ADB% push "%SRC%\scripts\zn_up.sh" "%PKG%/zn_up.sh" >nul 2>nul
%ADB% shell chmod 755 %PKG%/zn_up.sh >nul 2>nul
exit /b 0
:push_lsp_up
%ADB% shell mkdir -p %PKG% >nul 2>nul
%ADB% push "%SRC%\scripts\lsp_up.sh" "%PKG%/lsp_up.sh" >nul 2>nul
%ADB% push "%SRC%\scripts\diag_lsp_bridge.sh" "%PKG%/diag_lsp_bridge.sh" >nul 2>nul
%ADB% shell chmod 755 %PKG%/lsp_up.sh %PKG%/diag_lsp_bridge.sh >nul 2>nul
exit /b 0
:push_mgr_files
%ADB% shell mkdir -p %PKG% >nul 2>nul
%ADB% push "%SRC%\scripts\patch_libksud.sh" "%PKG%/patch_libksud.sh" >nul 2>nul
%ADB% push "%SRC%\scripts\patch_finasu.sh" "%PKG%/patch_finasu.sh" >nul 2>nul
%ADB% push "%SRC%\ksu\userspace\libksud_launcher_raw" "%PKG%/libksud_launcher" >nul 2>nul
%ADB% push "%SRC%\ksu\build\ksud.real" "%PKG%/ksud.real" >nul 2>nul
%ADB% shell chmod 755 %PKG%/patch_libksud.sh %PKG%/patch_finasu.sh %PKG%/libksud_launcher %PKG%/ksud.real >nul 2>nul
exit /b 0

:step_manager
echo.
echo  [配置管理器] 配置 KernelSU / FinaSU 管理器并替换 libksud.so
%ADB% shell "/data/adb/su -c 'id'" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"uid=0" "%TEMP%\plu_file.txt" >nul || goto manager_nosu
call :push_mgr_files
%ADB% shell "if [ -f %PKG%/patch_libksud.sh ] && [ -f %PKG%/libksud_launcher ] && [ -f %PKG%/ksud.real ]; then echo FILE_OK; else echo FILE_MISSING; fi" > "%TEMP%\plu_file.txt" 2>&1
findstr /C:"FILE_OK" "%TEMP%\plu_file.txt" >nul || goto manager_nofiles
%ADB% shell "if pm path me.weishu.kernelsu >/dev/null 2>&1 || pm path me.yuki.fina >/dev/null 2>&1 || pm path me.yuki.fina.pr >/dev/null 2>&1; then echo MGR_INSTALLED; else echo MGR_NONE; fi" > "%TEMP%\plu_mgr.txt" 2>&1
findstr /C:"MGR_INSTALLED" "%TEMP%\plu_mgr.txt" >nul && goto manager_skip_install
echo   未检测到已安装的管理器，正在安装仓库自带的官方 KernelSU.apk...
%ADB% install -r "%SRC%\ksu\build\KernelSU.apk"
if errorlevel 1 exit /b 1
goto manager_do_patch
:manager_skip_install
echo   检测到手机已安装 KernelSU / FinaSU 管理器，跳过安装官方 APK，直接为其打补丁...
:manager_do_patch
%ADB% shell "rm -f /data/local/tmp/patch_libksud.sh /data/local/tmp/libksud_launcher /data/local/tmp/ksud.real && cp -f %PKG%/patch_libksud.sh /data/local/tmp/ && cp -f %PKG%/libksud_launcher /data/local/tmp/ && cp -f %PKG%/ksud.real /data/local/tmp/ && chmod 755 /data/local/tmp/patch_libksud.sh /data/local/tmp/libksud_launcher /data/local/tmp/ksud.real"
if errorlevel 1 exit /b 1
%ADB% shell "/data/adb/su -c 'sh /data/local/tmp/patch_libksud.sh'" > "%TEMP%\plu_patch.txt" 2>&1
type "%TEMP%\plu_patch.txt" | powershell -NoProfile -Command "[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(936);while(($l=[Console]::In.ReadLine()) -ne $null){[Console]::WriteLine($l)}"
findstr /C:"PATCH_DONE" "%TEMP%\plu_patch.txt" >nul || exit /b 1
echo   管理器已配置。
exit /b 0
:manager_nofiles
echo  [失败] %PKG% 下缺 patch_libksud.sh / libksud_launcher / ksud.real，请先跑 [2] 推送文件。
exit /b 1
:manager_nosu
echo  [失败] 尚未取得有效 root（/data/adb/su -c id 未返回 uid=0），请先跑完 root 相关步骤。
exit /b 1

:verdict
if not "%FULL%"=="1" goto verdict_single
echo.
if not "%RC%"=="0" goto verdict_bad
echo  ============================================================
if "%VERIFY_MODE%"=="nomod" echo   [OK] 临时 root 已成功（尚未安装 Zygisk/LSPosed 模块）
if "%VERIFY_MODE%"=="nomod" echo   提示：如需使用模块，请返回菜单后选 [9] 配置管理器并安装模块。
if "%VERIFY_MODE%"=="znonly" echo   [OK] 临时 root + Zygisk Next 已成功（未安装 LSPosed）
if "%VERIFY_MODE%"=="nozn" echo   [OK] 临时 root 已成功（LSPosed 依赖 Zygisk Next，请先在 Manager 中安装）
if "%VERIFY_MODE%"=="full" echo   [OK] 临时 root 已成功（Zygisk Next + LSPosed 已就绪）
echo  ============================================================
goto done
:verdict_single
if not "%RC%"=="0" goto verdict_bad
echo  ============================================================
echo   单步操作已完成（只跑了 %CMD%，没有做全流程检查）。
echo  ============================================================
goto done
:verdict_bad
echo  ============================================================
echo   流程结束，有步骤没有通过，请看上面的报错。
echo  ============================================================
goto done

:done
if "%RC%"=="0" del "%TEMP%\plu_*.txt" >nul 2>nul
if not "%RC%"=="0" echo  [排错日志] 本次 plu_*.txt 临时文件保留在 %TEMP% 下，发问题时一并带上。
echo.
if defined INTERACTIVE goto done_menu
endlocal & exit /b %RC%
:done_menu
echo  按任意键返回菜单
pause >nul
goto menu

:end
echo.
endlocal
exit /b 0
