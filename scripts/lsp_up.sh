#!/system/bin/sh
# 只做 LSPosed（zygiskd 已在跑）：起 lspd -> 等 lspbridge socket -> 重启 zygote -> 等桥接
# 顺序不能反：zygote 重启时 system_server 里的 companion 会立刻 connect lspbridge-<uuid>，
# lspd 还没建 socket 就是 ECONNREFUSED，之后只会刷 no response from bridge。
# 用法: sh lsp_up.sh        （必须 root）
# 日志: /data/local/tmp/lsp_up.log
LSP=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/lsp_up.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }

[ "$(id -u)" = "0" ] || { echo "[X] 必须 root"; exit 1; }
[ -d "$LSP" ] || { say "FAIL: 没有 $LSP"; say "RESULT=FAIL"; exit 1; }
[ -n "$(pidof zn-daemon)" ] || { say "FAIL: zn-daemon 不在，先跑 zn_up.sh"; say "RESULT=FAIL"; exit 1; }
for f in disable remove update; do
  [ -e "$LSP/$f" ] && { say "FAIL: lsposed/$f 存在，Manager 里启用/重装"; say "RESULT=FAIL"; exit 1; }
done

say "== 起 lspd =="
for p in $(pidof lspd); do kill -9 "$p" 2>/dev/null; done
sleep 1
cd "$LSP" || exit 1
setsid ./daemon --force </dev/null >>/data/local/tmp/lspd_daemon.log 2>&1 &
i=0
while [ $i -lt 30 ]; do
  [ -n "$(pidof lspd)" ] && grep -q lspbridge /proc/net/unix 2>/dev/null && break
  sleep 1; i=$((i+1))
done
say "lspd=$(pidof lspd) (${i}s)"
[ -n "$(pidof lspd)" ] || { say "FAIL: lspd 起不来"; tail -20 /data/local/tmp/lspd_daemon.log >> "$LOG"; say "RESULT=FAIL"; exit 2; }
grep -q lspbridge /proc/net/unix 2>/dev/null || { say "FAIL: 没有 lspbridge socket"; say "RESULT=FAIL"; exit 2; }
say "socket: $(grep lspbridge /proc/net/unix | head -1)"

LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
OLD_LOGF="$LOGF"
MARK=0
[ -n "$LOGF" ] && MARK=$(wc -l < "$LOGF" 2>/dev/null)
say "verbose=$LOGF mark=$MARK"

say "== 重启 zygote =="
OLDZ=$(pidof zygote64); OLDS=$(pidof system_server)
setprop ctl.restart zygote
i=0
while [ $i -lt 90 ]; do
  NEWZ=$(pidof zygote64); SS=$(pidof system_server)
  if [ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$NEWZ" != "$OLDZ" ] && [ "$SS" != "$OLDS" ]; then break; fi
  sleep 1; i=$((i+1))
done
say "zygote64=[$NEWZ] ss=[$SS] waited=${i}s lspd=$(pidof lspd)"
[ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$SS" != "$OLDS" ] || { say "FAIL: zygote 没换代"; say "RESULT=FAIL"; exit 3; }
[ -n "$(pidof lspd)" ] || { say "FAIL: lspd 随 zygote 重启被带走"; say "RESULT=FAIL"; exit 4; }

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
say "waited=${i}s hit=${hit} ns=$(pidof zn-nsdaemon-zygote) comp=$(pidof zn-zygisk-companion64) lspd=$(pidof lspd)"
if [ "$hit" -eq 1 ]; then
  say "== lsp_up OK: 桥接已建立 =="
  say "RESULT=OK"
  exit 0
fi
say "== lsp_up FAIL: 60s 内没有 sent service to bridge =="
say "RESULT=FAIL"
[ -n "$LOGF" ] && tail -n +$((MARK+1)) "$LOGF" | grep -nE "starting server|sent service to bridge|no response|Connection refused|system restarted" | tail -20 >> "$LOG"
exit 5
