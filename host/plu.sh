#!/usr/bin/env bash
# PLU-AL10 (Mate 70 RS) 临时 root 流程 —— PC 端 host 脚本
# 在电脑上运行：./plu.sh <命令>
# 依赖：adb 在 PATH 里；设备已开 USB 调试并授权
# 环境变量：ADB=adb  SERIAL=<序列号>  SRC=<仓库根目录>
set -euo pipefail

ADB_BIN=${ADB:-adb}
ADB=("$ADB_BIN")
[ -n "${SERIAL:-}" ] && ADB+=(-s "$SERIAL")
SRC=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}
PKG_DIR=${PKG_DIR:-/data/local/tmp/PLU_test}
MOD_ZIPS=${MOD_ZIPS:-}

run() { "${ADB[@]}" shell "$@"; }
push() { "${ADB[@]}" push "$1" "$2"; }
dev_sh() { "${ADB[@]}" shell "sh $1"; }

cmd_push() {
  run mkdir -p "$PKG_DIR"
  push "$SRC/exploit/g182a" "$PKG_DIR/g182a"
  push "$SRC/ksu/build/kernelsu.ko" "$PKG_DIR/kernelsu.ko"
  push "$SRC/ksu/userspace/su_plu" "$PKG_DIR/su_plu"
  push "$SRC/ksu/build/ksud.real" "$PKG_DIR/ksud.real"
  push "$SRC/ksu/userspace/libksud_launcher_raw" "$PKG_DIR/libksud_launcher"
  push "$SRC/scripts/restore_su_env.sh" "$PKG_DIR/restore_su_env.sh"
  push "$SRC/scripts/fix_ksu_perm.sh" "$PKG_DIR/fix_ksu_perm.sh"
  push "$SRC/scripts/fix_app_perm.sh" "$PKG_DIR/fix_app_perm.sh"
  push "$SRC/scripts/setup_ksu.sh" "$PKG_DIR/setup_ksu.sh"
  push "$SRC/scripts/patch_libksud.sh" "$PKG_DIR/patch_libksud.sh"
  push "$SRC/scripts/patch_finasu.sh" "$PKG_DIR/patch_finasu.sh"
  push "$SRC/scripts/znlsp_up.sh" "$PKG_DIR/znlsp_up.sh"
  push "$SRC/scripts/zn_up.sh" "$PKG_DIR/zn_up.sh"
  push "$SRC/scripts/lsp_up.sh" "$PKG_DIR/lsp_up.sh"
  push "$SRC/scripts/verify_lsp.sh" "$PKG_DIR/verify_lsp.sh"
  push "$SRC/scripts/recover_after_reboot.sh" "$PKG_DIR/recover_after_reboot.sh"
  push "$SRC/scripts/diag_lsp_bridge.sh" "$PKG_DIR/diag_lsp_bridge.sh"
  push "$SRC/scripts/diag_modules.sh" "$PKG_DIR/diag_modules.sh"
  run chmod 755 "$PKG_DIR/g182a" "$PKG_DIR/su_plu" "$PKG_DIR/ksud.real" "$PKG_DIR/libksud_launcher" "$PKG_DIR"/*.sh
  echo "pushed to $PKG_DIR"
}

cmd_manager() {
  "${ADB[@]}" install -r "$SRC/ksu/build/KernelSU.apk"
  push "$SRC/ksu/userspace/libksud_launcher_raw" /data/local/tmp/libksud_launcher
  push "$SRC/ksu/build/ksud.real" /data/local/tmp/ksud.real
  push "$SRC/scripts/patch_libksud.sh" /data/local/tmp/patch_libksud.sh
  push "$SRC/scripts/patch_finasu.sh" /data/local/tmp/patch_finasu.sh
  run chmod 755 /data/local/tmp/libksud_launcher /data/local/tmp/ksud.real /data/local/tmp/patch_libksud.sh /data/local/tmp/patch_finasu.sh
  run "/data/adb/su -c 'sh /data/local/tmp/patch_libksud.sh'"
}

cmd_exploit() {
  run "$PKG_DIR/g182a" 11 156 0 0 0 2 128 32 14 1
}

cmd_load() {
  run "$PKG_DIR/g182a" c __mod "$PKG_DIR/kernelsu.ko"
  run grep -m1 '^kernelsu ' /proc/modules
  run ls -l /dev/ksu_plu
}

cmd_su() {
  push "$SRC/ksu/userspace/su_plu" /data/local/tmp/su_plu
  run chmod 755 /data/local/tmp/su_plu
  push "$SRC/ksu/build/ksud.real" /data/local/tmp/ksud.real
  push "$SRC/scripts/restore_su_env.sh" /data/local/tmp/restore_su_env.sh
  push "$SRC/scripts/fix_ksu_perm.sh" /data/local/tmp/fix_ksu_perm.sh
  push "$SRC/scripts/fix_app_perm.sh" /data/local/tmp/fix_app_perm.sh
  push "$SRC/scripts/setup_ksu.sh" /data/local/tmp/setup_ksu.sh
  run chmod 755 /data/local/tmp/su_plu /data/local/tmp/ksud.real /data/local/tmp/*.sh
  run /data/local/tmp/su_plu -c /data/local/tmp/restore_su_env.sh
  run /data/local/tmp/su_plu -c /data/local/tmp/setup_ksu.sh
  run /data/adb/su -c id
}

cmd_zygisk() {
  push "$SRC/scripts/zn_up.sh" /data/local/tmp/zn_up.sh
  run chmod 755 /data/local/tmp/zn_up.sh
  run "/data/adb/su -c /data/local/tmp/zn_up.sh"
  run "cat /data/local/tmp/zn_up.log"
  run "grep -q 'RESULT=OK' /data/local/tmp/zn_up.log" || return 1
}

cmd_lsposed() {
  push "$SRC/scripts/lsp_up.sh" /data/local/tmp/lsp_up.sh
  run chmod 755 /data/local/tmp/lsp_up.sh
  run "/data/adb/su -c /data/local/tmp/lsp_up.sh"
  run "cat /data/local/tmp/lsp_up.log"
  run "grep -q 'RESULT=OK' /data/local/tmp/lsp_up.log" || return 1
}

cmd_znlsp() {
  local has_zn=0 has_lsp=0
  run "/data/adb/su -c 'test -d /data/adb/modules/zygisksu'" >/dev/null 2>&1 && has_zn=1
  run "/data/adb/su -c 'test -d /data/adb/modules/zygisk_lsposed'" >/dev/null 2>&1 && has_lsp=1
  if [ "$has_zn" -eq 0 ] && [ "$has_lsp" -eq 0 ]; then
    echo "[跳过] 未检测到 Zygisk Next / LSPosed 模块，跳过模块启动（临时 root 已可用）。"
    return 0
  fi
  if [ "$has_zn" -eq 0 ] && [ "$has_lsp" -eq 1 ]; then
    echo "[跳过] 检测到 LSPosed 但未安装 Zygisk Next（LSPosed 依赖 Zygisk Next），跳过模块启动。"
    return 0
  fi
  if [ "$has_zn" -eq 1 ] && [ "$has_lsp" -eq 0 ]; then
    echo "[信息] 检测到 Zygisk Next（未安装 LSPosed），仅启动 Zygisk Next。"
    cmd_zygisk
    return $?
  fi
  push "$SRC/scripts/znlsp_up.sh" /data/local/tmp/znlsp_up.sh
  run chmod 755 /data/local/tmp/znlsp_up.sh
  run "/data/adb/su -c /data/local/tmp/znlsp_up.sh"
  run "cat /data/local/tmp/znlsp_up.log"
  run "grep -q 'RESULT=OK' /data/local/tmp/znlsp_up.log" || return 1
}

cmd_status() {
  local fail=0 has_zn=0 has_lsp=0
  run 'grep -m1 "^kernelsu " /proc/modules' || { echo KSU_NOT_LIVE; fail=1; }
  run 'test -c /dev/ksu_plu && ls -l /dev/ksu_plu' || { echo NODE_MISSING; fail=1; }
  if run '/data/adb/su -c id' | grep -q 'uid=0'; then
    run "/data/adb/su -c 'test -d /data/adb/modules/zygisksu'" >/dev/null 2>&1 && has_zn=1
    run "/data/adb/su -c 'test -d /data/adb/modules/zygisk_lsposed'" >/dev/null 2>&1 && has_lsp=1
  else
    echo "[status] su 无法执行命令"
    return 1
  fi
  run 'for n in zn-daemon zn-nsdaemon-zygote zn-zygisk-companion64 lspd; do echo "$n=$(pidof $n)"; done'
  if [ "$has_zn" -eq 0 ] && [ "$has_lsp" -eq 0 ]; then
    echo "[status] 未安装 Zygisk Next / LSPosed 模块，核心临时 root 正常。"
    return "$fail"
  fi
  if [ "$has_zn" -eq 1 ]; then
    run 'pidof zn-daemon >/dev/null' || { echo "[status] zn-daemon 未运行"; fail=1; }
  fi
  if [ "$has_zn" -eq 1 ] && [ "$has_lsp" -eq 1 ]; then
    run 'grep lspbridge /proc/net/unix || echo NO_LSPBRIDGE_SOCKET'
    run 'cat /data/adb/zygisksu/.abort_msg 2>/dev/null && echo ABORT_MSG_PRESENT || echo NO_ABORT_MSG'
    push "$SRC/scripts/verify_lsp.sh" /data/local/tmp/verify_lsp.sh
    run chmod 755 /data/local/tmp/verify_lsp.sh
    if ! run "/data/adb/su -c 'sh /data/local/tmp/verify_lsp.sh'" | grep -q 'RESULT=OK'; then
      echo "[status] LSPosed 审核未通过（末次输出无 RESULT=OK）"
      return 1
    fi
  elif [ "$has_zn" -eq 0 ] && [ "$has_lsp" -eq 1 ]; then
    echo "[status] 提示：已安装 LSPosed 但未安装 Zygisk Next，LSPosed 无法单独运行。"
  else
    echo "[status] 未安装 LSPosed 模块，已跳过 LSPosed 审核。"
  fi
  return "$fail"
}

dev_ok() {
  "${ADB[@]}" get-state >/dev/null 2>&1
}

cmd_all() {
  local step
  for step in cmd_push cmd_exploit cmd_load cmd_su cmd_znlsp cmd_status; do
    $step
    if ! dev_ok; then
      echo "[dev_lost] 检测到设备已断开连接。可能原因：内核 panic、系统崩溃或数据线松动。"
      echo "剩余步骤已取消执行，请等待手机重启后再试。"
      exit 2
    fi
  done
}

check_version() {
  local model build inc kern
  model=$(run getprop ro.product.model 2>/dev/null | tr -d '\r')
  build=$(run getprop ro.build.display.id 2>/dev/null | tr -d '\r')
  inc=$(run getprop ro.build.version.incremental 2>/dev/null | tr -d '\r')
  kern=$(run uname -r 2>/dev/null | tr -d '\r')
  echo "device: model=$model build=$build pre=$inc kernel=$kern"
  case "$model" in PLU-AL10) ;; *) return 1;; esac
  case "$kern" in 5.10.43|5.10.43-*) ;; *) return 1;; esac
  echo "$build" | grep -qE '(^| )4\.3\.0\.208([ (]|$)' || echo "$inc" | grep -qE '(^| )4\.3\.0\.208([ (]|$)' || return 1
  return 0
}

case "${1:-}" in
  push|exploit|load|su|zygisk|lsposed|znlsp|manager|status|all)
    check_version || { echo "版本不一致，已中止，未对手机做任何改动。需要适配请找 Aocaca"; exit 1; }
    "cmd_$1"
    ;;
  *) echo "usage: $0 {push|exploit|load|su|zygisk|lsposed|znlsp|manager|status|all}"; exit 2 ;;
esac
