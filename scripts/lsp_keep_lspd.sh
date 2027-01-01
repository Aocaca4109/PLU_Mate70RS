#!/system/bin/sh
# 桥接竞态修复验证：lspd 已在跑并监听 lspbridge 抽象 socket 时，只重启 zygote，
# 让新的 system_server 里的 companion 去连已经存在的 socket。
# 用法: sh lsp_keep_lspd.sh   （必须 root）
# 日志: /data/local/tmp/lsp_keep_lspd.log
LOG=/data/local/tmp/lsp_keep_lspd.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }

[ "$(id -u)" = "0" ] || { echo "[X] 需要 root"; exit 1; }

say "== 现状 =="
say "lspd=$(pidof lspd) comp=$(pidof zn-zygisk-companion64) ns=$(pidof zn-nsdaemon-zygote) zn-daemon=$(pidof zn-daemon) zygote64=$(pidof zygote64) ss=$(pidof system_server)"
SOCK=$(grep -c lspbridge /proc/net/unix 2>/dev/null || echo 0)
say "lspbridge socket 条目: $SOCK"
grep lspbridge /proc/net/unix 2>/dev/null | head -5 >> "$LOG"

[ -n "$(pidof lspd)" ] || { say "[X] lspd 不在，先起 lspd 等它监听 socket，再跑本脚本"; exit 1; }
[ "$SOCK" -gt 0 ] || { say "[X] lspd 在跑但 /proc/net/unix 里没有 lspbridge，别重启 zygote，先查 lspd"; exit 1; }
[ -n "$(pidof zn-daemon)" ] || { say "[X] zn-daemon 不在，重启 zygote 不会注入"; exit 1; }

OLDZ=$(pidof zygote64); OLDS=$(pidof system_server); OLDL=$(pidof lspd)
say "before: lspd=[$OLDL] zygote64=[$OLDZ] ss=[$OLDS]"

say "== 只重启 zygote，不动 lspd =="
setprop ctl.restart zygote
i=0
while [ $i -lt 90 ]; do
  NEWZ=$(pidof zygote64); SS=$(pidof system_server)
  if [ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$NEWZ" != "$OLDZ" ] && [ "$SS" != "$OLDS" ]; then break; fi
  sleep 1; i=$((i+1))
done
say "after: zygote64=[$NEWZ] ss=[$SS] waited=${i}s lspd_now=$(pidof lspd) comp=$(pidof zn-zygisk-companion64)"
[ -n "$(pidof lspd)" ] || { say "[X] lspd 随 zygote 重启一起没了（进程组被带走了）"; exit 3; }

sleep 8
say "settled: lspd=$(pidof lspd) comp=$(pidof zn-zygisk-companion64) ns=$(pidof zn-nsdaemon-zygote)"
F=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
say "verbose: $F"
grep -nE "starting server|sent service to bridge|no response from bridge|Connection refused|system restarted" "$F" 2>/dev/null | tail -30 >> "$LOG"
say "-- logcat LSPosed/zygisk --"
logcat -d 2>/dev/null | grep -iE "LSPosed|lspbridge|zygisk" | tail -25 >> "$LOG"

if [ -n "$F" ] && grep -q "sent service to bridge" "$F"; then
  say "[OK] 桥接已建立（sent service to bridge）"
  exit 0
fi
say "[X] 未见 sent service to bridge"
exit 4
