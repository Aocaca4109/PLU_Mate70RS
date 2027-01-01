#!/system/bin/sh
# 硬重启后一键恢复：提权 -> 加载 kernelsu.ko -> 修 su -> 起 zygiskd -> 先起 lspd 等 socket
# -> 重启 zygote -> 等 sent service to bridge
# 用法: sh recover_after_reboot.sh [包目录]   默认 /data/local/tmp/PLU_test
PKG=${1:-/data/local/tmp/PLU_test}
ZN=/data/adb/modules/zygisksu
LSP=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/recover.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }

# 阶段 0（无 root 也可跑）：只查 /data/local/tmp 下的包文件
for f in g182a kernelsu.ko su_plu ksud.real restore_su_env.sh fix_ksu_perm.sh fix_app_perm.sh setup_ksu.sh; do
  [ -f "$PKG/$f" ] || { echo "MISSING $PKG/$f"; exit 1; }
done

say "== [1] exploit（阶段 1，需要 root 前的 exploit，无 root 也可执行）=="
"$PKG/g182a" 11 156 0 0 0 2 128 32 14 1

say "== [2] load kernelsu.ko =="
"$PKG/g182a" c __mod "$PKG/kernelsu.ko"
grep -m1 '^kernelsu ' /proc/modules || { say "KSU_NOT_LIVE"; exit 1; }
ls -l /dev/ksu_plu

# 从这里开始需要 root 上下文：全部用 su_plu -c 执行
say "== [3] restore su / data/adb（阶段 2，经 su_plu 提权）=="
"$PKG/su_plu" -c "cp -f $PKG/su_plu /data/local/tmp/su_plu; cp -f $PKG/ksud.real /data/local/tmp/ksud.real; for f in restore_su_env.sh fix_ksu_perm.sh fix_app_perm.sh setup_ksu.sh; do cp -f $PKG/\$f /data/local/tmp/\$f; done; chmod 755 /data/local/tmp/su_plu /data/local/tmp/ksud.real /data/local/tmp/*.sh"
/data/local/tmp/su_plu -c /data/local/tmp/restore_su_env.sh
/data/local/tmp/su_plu -c /data/local/tmp/setup_ksu.sh

# 模块目录检查挪到拿到 root 之后（/data/adb/modules 无 root 读不到），未安装时自适应跳过
HAS_ZN=0
HAS_LSP=0
/data/adb/su -c "[ -d '$ZN' ]" && HAS_ZN=1
/data/adb/su -c "[ -d '$LSP' ]" && HAS_LSP=1
if [ "$HAS_ZN" -eq 0 ]; then
  if [ "$HAS_LSP" -eq 1 ]; then
    say "[跳过] 检测到 LSPosed 但未安装 Zygisk Next，跳过模块拉起（临时 root 已可用）"
  else
    say "[跳过] 未安装 Zygisk Next / LSPosed 模块，核心临时 root 已恢复"
  fi
  /data/adb/su -c id 2>&1
  say "RESULT=OK"
  say "RECOVER_DONE"
  exit 0
fi

# 后续模块拉起必须在 root (uid=0) 上下文中运行，直接复用已加固的 zn_up.sh / znlsp_up.sh
if [ "$HAS_LSP" -eq 0 ]; then
  say "== [4] 未安装 LSPosed，通过 root 执行 zn_up.sh 拉起 Zygisk Next =="
  [ -f "$PKG/zn_up.sh" ] || { say "FAIL: 缺少 $PKG/zn_up.sh"; say "RESULT=FAIL"; exit 2; }
  rm -f /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log && : > /data/local/tmp/zn_up.log && : > /data/local/tmp/zn_daemon.log && chmod 666 /data/local/tmp/zn_up.log /data/local/tmp/zn_daemon.log
  if /data/adb/su -c "sh '$PKG/zn_up.sh'"; then
    [ -f /data/local/tmp/zn_up.log ] && cat /data/local/tmp/zn_up.log >> "$LOG"
    /data/adb/su -c id 2>&1
    say "RESULT=OK"
    say "RECOVER_DONE"
    exit 0
  fi
  [ -f /data/local/tmp/zn_up.log ] && cat /data/local/tmp/zn_up.log >> "$LOG"
  say "FAIL: zn_up.sh 未通过，详见 /data/local/tmp/zn_up.log 与 $LOG"
  say "RESULT=FAIL"
  exit 7
fi

say "== [4] 通过 root 执行 znlsp_up.sh 拉起 Zygisk Next + LSPosed =="
[ -f "$PKG/znlsp_up.sh" ] || { say "FAIL: 缺少 $PKG/znlsp_up.sh"; say "RESULT=FAIL"; exit 2; }
rm -f /data/local/tmp/znlsp_up.log /data/local/tmp/zn_daemon.log /data/local/tmp/lspd_daemon.log && : > /data/local/tmp/znlsp_up.log && : > /data/local/tmp/zn_daemon.log && : > /data/local/tmp/lspd_daemon.log && chmod 666 /data/local/tmp/znlsp_up.log /data/local/tmp/zn_daemon.log /data/local/tmp/lspd_daemon.log
if /data/adb/su -c "sh '$PKG/znlsp_up.sh'"; then
  [ -f /data/local/tmp/znlsp_up.log ] && cat /data/local/tmp/znlsp_up.log >> "$LOG"
  /data/adb/su -c id 2>&1
  say "RESULT=OK"
  say "RECOVER_DONE"
  exit 0
fi
[ -f /data/local/tmp/znlsp_up.log ] && cat /data/local/tmp/znlsp_up.log >> "$LOG"
say "FAIL: znlsp_up.sh 未通过，详见 /data/local/tmp/znlsp_up.log 与 $LOG"
say "RESULT=FAIL"
exit 7
