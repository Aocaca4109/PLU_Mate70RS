#!/system/bin/sh
# 起 zygiskd -> 起 lspd 并等 lspbridge socket -> 重启 zygote -> 等 system_server 的 companion 连上
# 顺序不能反：zygote 重启时 system_server 里的 companion 会立刻 connect lspbridge-<uuid>，
# 此时 lspd 若还没把 socket 建出来，三次重试都是 ECONNREFUSED，之后 lspd 只会刷
# "no response from bridge"（实测见 2027-01-01 17:38 verbose 日志）。
# 用法: sh znlsp_up.sh        （必须 root）
# 日志: /data/local/tmp/znlsp_up.log
ZN=/data/adb/modules/zygisksu
LSP=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/znlsp_up.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }
ok(){ say "[OK] $1"; }
bad(){ say "[X] $1"; FAIL=$((FAIL+1)); }
FAIL=0

[ "$(id -u)" = "0" ] || { echo "[X] 必须 root"; exit 1; }

say "== 闸门 =="
grep -q "^kernelsu " /proc/modules && ok "kernelsu 已加载" || bad "kernelsu 未加载 -> 先跑 recover_after_reboot.sh"
[ -e /dev/ksu_plu ] && ok "/dev/ksu_plu" || bad "/dev/ksu_plu 缺失"
[ -d "$ZN" ] && ok "$ZN" || bad "缺 $ZN"
[ -d "$LSP" ] && ok "$LSP" || bad "缺 $LSP"
for m in "$ZN" "$LSP"; do
  for f in disable remove update; do
    [ -e "$m/$f" ] && bad "$(basename $m)/$f 存在 -> Manager 里启用/重装该模块"
  done
done
if [ -e /data/adb/zygisksu/.abort_msg ]; then
  say "[提示] 检测到上次残留 /data/adb/zygisksu/.abort_msg，稍后启动前将清理：$(cat /data/adb/zygisksu/.abort_msg 2>/dev/null)"
else
  ok "无 .abort_msg"
fi
say "  lsposed: $(tr '\n' ' ' < "$LSP/module.prop" 2>/dev/null)"
say "  zygisksu: $(tr '\n' ' ' < "$ZN/module.prop" 2>/dev/null)"
say "  zn_modules.txt: $(tr '\n' ' ' < "$LSP/zn_modules.txt" 2>/dev/null)"
[ "$FAIL" -eq 0 ] || { say "闸门未过，不动任何进程。"; say "RESULT=FAIL"; exit 1; }

say "== 清掉旧进程 =="
for n in lspd zn-zygisk-companion64 zn-nsdaemon-zygote zn-daemon; do
  for p in $(pidof $n); do kill -9 "$p" 2>/dev/null; done
done
sleep 1
rm -f /data/adb/zygisksu/.abort_msg "$ZN/.abort_msg"

say "== 起 zygiskd =="
cd "$ZN" || exit 1
export ZYGISK_ENABLED=1
setsid ./bin/zygiskd daemon </dev/null >>/data/local/tmp/zn_daemon.log 2>&1 &
i=0; while [ $i -lt 10 ]; do [ -n "$(pidof zn-daemon)" ] && break; sleep 1; i=$((i+1)); done
[ -n "$(pidof zn-daemon)" ] || { say "[X] zygiskd 没起来"; tail -20 /data/local/tmp/zn_daemon.log >> "$LOG"; say "RESULT=FAIL"; exit 2; }
say "  zn-daemon=$(pidof zn-daemon) (${i}s)"

say "== 起 lspd，等 lspbridge socket =="
cd "$LSP" || exit 1
setsid ./daemon --force </dev/null >>/data/local/tmp/lspd_daemon.log 2>&1 &
i=0
while [ $i -lt 30 ]; do
  [ -n "$(pidof lspd)" ] && grep -q lspbridge /proc/net/unix 2>/dev/null && break
  sleep 1; i=$((i+1))
done
say "  lspd=$(pidof lspd) (${i}s)"
[ -n "$(pidof lspd)" ] || { say "[X] lspd 起不来"; tail -20 /data/local/tmp/lspd_daemon.log >> "$LOG"; say "RESULT=FAIL"; exit 3; }
grep -q lspbridge /proc/net/unix 2>/dev/null || { say "[X] lspd 在跑但 /proc/net/unix 没有 lspbridge，不重启 zygote"; say "RESULT=FAIL"; exit 4; }
say "  $(grep lspbridge /proc/net/unix | head -1)"

LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
OLD_LOGF="$LOGF"
MARK=0
[ -n "$LOGF" ] && MARK=$(wc -l < "$LOGF" 2>/dev/null)
say "  verbose=$LOGF mark=$MARK"

say "== 重启 zygote =="
OLDZ=$(pidof zygote64); OLDS=$(pidof system_server)
say "  before: zygote64=[$OLDZ] ss=[$OLDS] lspd=$(pidof lspd)"
setprop ctl.restart zygote
i=0
while [ $i -lt 90 ]; do
  NEWZ=$(pidof zygote64); SS=$(pidof system_server)
  if [ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$NEWZ" != "$OLDZ" ] && [ "$SS" != "$OLDS" ]; then break; fi
  sleep 1; i=$((i+1))
done
say "  after: zygote64=[$NEWZ] ss=[$SS] waited=${i}s lspd=$(pidof lspd)"
[ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$SS" != "$OLDS" ] || { say "[X] zygote/system_server 没换代"; say "RESULT=FAIL"; exit 5; }
[ -n "$(pidof lspd)" ] || { say "[X] lspd 随 zygote 重启被带走"; say "RESULT=FAIL"; exit 6; }

say "== 等 sent service to bridge =="
hit=0; i=0
while [ $i -lt 60 ]; do
  # 每轮重新采样日志：处理日志轮换（新文件）、截断（行数回退）、初始不存在（后来创建）
  LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
  if [ -n "$LOGF" ]; then
    LINES=$(wc -l < "$LOGF" 2>/dev/null || echo 0)
    if [ "$LOGF" != "$OLD_LOGF" ] || [ "$LINES" -lt "$MARK" ]; then
      MARK=0
      OLD_LOGF="$LOGF"
    fi
    if [ "$(tail -n +$((MARK+1)) "$LOGF" 2>/dev/null | grep -c 'sent service to bridge')" -gt 0 ]; then
      hit=1; break
    fi
  fi
  sleep 1; i=$((i+1))
done
say "  waited=${i}s hit=${hit} ns=$(pidof zn-nsdaemon-zygote) comp=$(pidof zn-zygisk-companion64) lspd=$(pidof lspd)"

if [ "$hit" -eq 1 ] && [ ! -f /data/adb/zygisksu/.abort_msg ]; then
  ok "桥接已建立：sent service to bridge"
  tail -n +$((MARK+1)) "$LOGF" | grep -nE "starting server|sent service to bridge|no response from bridge|Connection refused|system restarted" | tail -20 >> "$LOG"
  say "RESULT=OK"
  say "== znlsp_up end =="
  exit 0
fi
[ -f /data/adb/zygisksu/.abort_msg ] && say "[X] 新产生了 /data/adb/zygisksu/.abort_msg: $(cat /data/adb/zygisksu/.abort_msg 2>/dev/null)"

say "== 失败，证据 =="
[ -n "$LOGF" ] && tail -n +$((MARK+1)) "$LOGF" | grep -nE "starting server|sent service to bridge|no response|Connection refused|system restarted|not ready" | tail -30 >> "$LOG"
say "-- logcat --"
logcat -d 2>/dev/null | grep -iE "LSPosed|lspbridge|zygisk" | tail -25 >> "$LOG"
say "-- ps --"
(ps -A -o PID,PPID,ARGS 2>/dev/null || ps -A 2>/dev/null) | grep -E "zygote|system_server|zn-|lspd" >> "$LOG"
say "-- zn_daemon.log --"
tail -20 /data/local/tmp/zn_daemon.log 2>/dev/null >> "$LOG"
say "-- lspd_daemon.log --"
tail -20 /data/local/tmp/lspd_daemon.log 2>/dev/null >> "$LOG"
say "RESULT=FAIL"
say "证据在 $LOG"
exit 7
