#!/system/bin/sh
# 只读体检：不改任何进程、不重启 zygote。必须 root 运行。
# 用法: sh lsp_check.sh
# 退出码 0 = 全部通过；1 = 有未通过项
LSP=/data/adb/modules/zygisk_lsposed
ZN=/data/adb/modules/zygisksu
LOG=/data/local/tmp/lsp_check.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }
ok(){ say "[通过] $1"; }
bad(){ say "[未通过] $1"; FAIL=$((FAIL+1)); }
FAIL=0

[ "$(id -u)" = "0" ] || { echo "[未通过] 必须 root 运行 (uid=$(id -u))"; exit 1; }

say "== 系统 =="
say "kernelsu=$(grep -m1 '^kernelsu ' /proc/modules)"
say "boot_completed=$(getprop sys.boot_completed)"
say "procs: zn-daemon=$(pidof zn-daemon) ns=$(pidof zn-nsdaemon-zygote) comp=$(pidof zn-zygisk-companion64) lspd=$(pidof lspd) zygote64=$(pidof zygote64) ss=$(pidof system_server)"

say "== 逐项 =="
grep -q "^kernelsu " /proc/modules && ok "kernelsu 已加载" || bad "kernelsu 未加载 -> 先跑 recover_after_reboot.sh"
[ -e /dev/ksu_plu ] && ok "/dev/ksu_plu 存在" || bad "/dev/ksu_plu 缺失"
[ "$(/data/adb/su -c id 2>/dev/null | cut -d' ' -f1)" = "uid=0(root)" ] && ok "su 返回 uid=0" || bad "su 不可用"

for d in "$ZN" "$LSP"; do
  [ -d "$d" ] && ok "目录 $d" || bad "缺目录 $d"
done
for f in module.prop daemon lspd zygisk/arm64-v8a.so zn_modules.txt lib/libpreload64.so; do
  [ -f "$LSP/$f" ] && ok "lsposed/$f" || bad "缺 $LSP/$f"
done
for m in "$ZN" "$LSP"; do
  for f in disable remove update; do
    [ -e "$m/$f" ] && bad "$(basename $m)/$f 存在 -> Manager 里启用/重装该模块"
  done
done
[ -e /data/adb/zygisksu/.abort_msg ] && bad "/data/adb/zygisksu/.abort_msg 存在" || ok "无 .abort_msg"
[ -s "$LSP/zn_modules.txt" ] && ok "zn_modules.txt 非空" || bad "zn_modules.txt 为空"

[ -n "$(pidof zn-daemon)" ] && ok "zn-daemon 在跑" || bad "zn-daemon 不在"
[ -n "$(pidof zn-nsdaemon-zygote)" ] && ok "zn-nsdaemon-zygote 在跑（zygote 已注入）" || bad "zn-nsdaemon-zygote 不在（zygote 没被注入）"
[ -n "$(pidof lspd)" ] && ok "lspd 在跑" || bad "lspd 不在"
grep -q lspbridge /proc/net/unix 2>/dev/null && ok "lspbridge socket 在: $(grep lspbridge /proc/net/unix | head -1 | awk '{print $NF}')" || bad "没有 lspbridge socket（lspd 没在监听）"

LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
if [ -n "$LOGF" ]; then
  # 顺序感知桥接判据（同 verify_lsp.sh）
  STATE=$(awk '
    /starting server|system restarted/{sent=0; post=0; next}
    /sent service to bridge/{sent=1; post=0; next}
    /no response from bridge/{if(sent) post++}
    END{ if(sent && post==0) print "OK"; else if(sent) print "BROKEN"; else print "NOTYET" }' "$LOGF" 2>/dev/null)
  case "$STATE" in
    OK)     ok "桥接已建立且未断: $LOGF" ;;
    BROKEN) bad "桥接曾建立但之后又断了（sent 之后出现 no response）: $LOGF" ;;
    NOTYET) bad "没有 sent service to bridge（桥接没连上）: $LOGF" ;;
  esac
else
  bad "没有 verbose 日志"
fi

say "== 结论 =="
if [ "$FAIL" -eq 0 ]; then say "RESULT=OK"; exit 0; fi
say "RESULT=FAIL (未通过 $FAIL 项)"
exit 1
