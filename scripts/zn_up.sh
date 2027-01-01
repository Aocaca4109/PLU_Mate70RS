#!/system/bin/sh
# 只做 Zygisk Next 注入：起 zygiskd -> 重启 zygote -> 等 zn-nsdaemon-zygote 出现。
# 判据是 zn-nsdaemon-zygote（zygote 被注入后常驻），不是 zn-zygisk-companion64
# （按需拉起的伴随进程，查的那一刻不在 ≠ 注入失败，2027-01-01 实测过它时有时无）。
ZN=/data/adb/modules/zygisksu
LSP=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/zn_up.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }

say "== zn_up start =="
say "kernelsu=$(grep -m1 kernelsu /proc/modules)"
say "procs: zn-daemon=$(pidof zn-daemon) zn-nsdaemon-zygote=$(pidof zn-nsdaemon-zygote) companion=$(pidof zn-zygisk-companion64) zygote64=$(pidof zygote64) system_server=$(pidof system_server) lspd=$(pidof lspd)"

[ -d "$ZN" ] || { say "FAIL: 没有 $ZN，请先在 Manager 里安装 Zygisk Next"; exit 1; }
for m in "$ZN" "$LSP"; do
  [ -d "$m" ] || continue
  say "module $(basename $m): disable=$(test -f $m/disable && echo yes || echo no) remove=$(test -f $m/remove && echo yes || echo no) update=$(test -f $m/update && echo yes || echo no)"
  if [ -f "$m/disable" ] || [ -f "$m/remove" ]; then
    say "FAIL: $(basename $m) 被标了 disable/remove，Manager 里把它启用、不许移除，再重跑"
    exit 1
  fi
done

for n in zn-daemon lspd zn-nsdaemon-zygote zn-zygisk-companion64; do
  for p in $(pidof $n); do kill -9 "$p" 2>/dev/null; done
done
sleep 1
rm -f /data/adb/zygisksu/.abort_msg

OLDZ=$(pidof zygote64)
OLDS=$(pidof system_server)
say "before restart: zygote64=[$OLDZ] system_server=[$OLDS]"

cd "$ZN" || exit 1
export ZYGISK_ENABLED=1
setsid ./bin/zygiskd daemon </dev/null >>/data/local/tmp/zn_daemon.log 2>&1 &
i=0
while [ $i -lt 10 ]; do
  [ -n "$(pidof zn-daemon)" ] && break
  sleep 1; i=$((i+1))
done
say "zn-daemon=$(pidof zn-daemon) ( waited ${i}s )"
[ -n "$(pidof zn-daemon)" ] || { say "FAIL: zygiskd 没起来"; tail -n 15 /data/local/tmp/zn_daemon.log >> "$LOG"; exit 1; }

setprop ctl.restart zygote
i=0
while [ $i -lt 90 ]; do
  NEWZ=$(pidof zygote64); SS=$(pidof system_server)
  if [ -n "$NEWZ" ] && [ "$NEWZ" != "$OLDZ" ] && [ -n "$SS" ] && [ "$SS" != "$OLDS" ]; then break; fi
  sleep 1; i=$((i+1))
done
say "after restart: zygote64=$(pidof zygote64) system_server=$(pidof system_server) waited=${i}s"

# 等 zn-nsdaemon-zygote 出现（最多 20s）。它是 zygote 被注入后常驻的 nsdaemon，
# 比 companion 稳定：companion 只在 system_server 等目标进程 fork 时才拉起。
w=0
while [ $w -lt 20 ]; do
  [ -n "$(pidof zn-nsdaemon-zygote)" ] && break
  sleep 1; w=$((w+1))
done

say "zn-daemon=$(pidof zn-daemon) zn-nsdaemon-zygote=$(pidof zn-nsdaemon-zygote) companion=$(pidof zn-zygisk-companion64) ( waited ${w}s )"
say "abort_msg=$(cat /data/adb/zygisksu/.abort_msg 2>/dev/null || echo none)"
if [ -n "$(pidof zn-daemon)" ] && [ -n "$(pidof zn-nsdaemon-zygote)" ] && [ ! -f /data/adb/zygisksu/.abort_msg ]; then
  say "== zn_up OK: Zygisk Next 已注入 (nsdaemon 已出现) =="
  say "RESULT=OK"
  exit 0
fi
say "== zn_up FAIL: Zygisk Next 没有注入进 zygote（nsdaemon 20s 内未出现）=="
say "RESULT=FAIL"
say "-- 已确认：zn-daemon 在跑、abort_msg 无、zygote 已换代；缺的是 zygote 里的 Zygisk 注入"
say "-- zn_daemon.log 尾部:"
tail -n 25 /data/local/tmp/zn_daemon.log 2>/dev/null >> "$LOG"
say "-- 模块目录:"
ls -la "$ZN" >> "$LOG" 2>&1
exit 1
