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

# 模块目录检查挪到拿到 root 之后（/data/adb/modules 无 root 读不到）
for d in "$ZN" "$LSP"; do
  /data/adb/su -c "[ -d '$d' ]" || { echo "MISSING $d (请先在 Manager 里装好 Zygisk Next 和 LSPosed)"; exit 1; }
done

say "== [4] 清旧进程 + 起 zygiskd =="
for n in lspd zn-zygisk-companion64 zn-nsdaemon-zygote zn-daemon; do
  for p in $(pidof $n); do kill -9 "$p" 2>/dev/null; done
done
sleep 1
rm -f "$ZN/.abort_msg"
cd "$ZN" || exit 1
export ZYGISK_ENABLED=1
setsid ./bin/zygiskd daemon </dev/null >>/data/local/tmp/zn_daemon.log 2>&1 &
i=0; while [ $i -lt 10 ]; do [ -n "$(pidof zn-daemon)" ] && break; sleep 1; i=$((i+1)); done
[ -n "$(pidof zn-daemon)" ] || { say "FAIL: zygiskd 没起来"; tail -20 /data/local/tmp/zn_daemon.log >> "$LOG"; exit 2; }
say "zn-daemon=$(pidof zn-daemon)"

say "== [5] 先起 lspd，等 lspbridge socket =="
cd "$LSP" || exit 1
setsid ./daemon --force </dev/null >>/data/local/tmp/lspd_daemon.log 2>&1 &
i=0
while [ $i -lt 30 ]; do
  [ -n "$(pidof lspd)" ] && grep -q lspbridge /proc/net/unix 2>/dev/null && break
  sleep 1; i=$((i+1))
done
say "lspd=$(pidof lspd) (${i}s)"
[ -n "$(pidof lspd)" ] || { say "FAIL: lspd 起不来"; tail -20 /data/local/tmp/lspd_daemon.log >> "$LOG"; exit 3; }
grep -q lspbridge /proc/net/unix 2>/dev/null || { say "FAIL: 没有 lspbridge socket，不重启 zygote"; exit 4; }

LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
MARK=0
[ -n "$LOGF" ] && MARK=$(wc -l < "$LOGF" 2>/dev/null)
say "verbose=$LOGF mark=$MARK"

say "== [6] 重启 zygote =="
OLDZ=$(pidof zygote64); OLDS=$(pidof system_server)
setprop ctl.restart zygote
i=0
while [ $i -lt 90 ]; do
  NEWZ=$(pidof zygote64); SS=$(pidof system_server)
  if [ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$NEWZ" != "$OLDZ" ] && [ "$SS" != "$OLDS" ]; then break; fi
  sleep 1; i=$((i+1))
done
say "zygote64=[$NEWZ] system_server=[$SS] waited=${i}s lspd=$(pidof lspd)"
[ -n "$NEWZ" ] && [ -n "$SS" ] && [ "$SS" != "$OLDS" ] || { say "FAIL: zygote 没换代"; exit 5; }
[ -n "$(pidof lspd)" ] || { say "FAIL: lspd 随 zygote 重启被带走"; exit 6; }

say "== [7] 等 sent service to bridge =="
hit=0; i=0
while [ $i -lt 60 ]; do
  # 每轮重新采样日志：处理日志轮换（新文件）、截断（行数回退）、初始不存在（后来创建）
  LOGF=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
  if [ -n "$LOGF" ]; then
    LINES=$(wc -l < "$LOGF" 2>/dev/null || echo 0)
    if [ "$LINES" -lt "$MARK" ]; then MARK=0; fi
    if [ "$(tail -n +$((MARK+1)) "$LOGF" 2>/dev/null | grep -c 'sent service to bridge')" -gt 0 ]; then
      hit=1; break
    fi
  fi
  sleep 1; i=$((i+1))
done
say "waited=${i}s hit=${hit} ns=$(pidof zn-nsdaemon-zygote) comp=$(pidof zn-zygisk-companion64) lspd=$(pidof lspd)"
/data/adb/su -c id 2>&1
if [ "$hit" -eq 1 ]; then
  say "RESULT=OK"
  say "RECOVER_DONE"
  exit 0
fi
say "RESULT=FAIL"
say "-- verbose 新行 --"
[ -n "$LOGF" ] && tail -n +$((MARK+1)) "$LOGF" | grep -nE "starting server|sent service to bridge|no response|Connection refused|system restarted" | tail -20 >> "$LOG"
say "-- logcat --"
logcat -d 2>/dev/null | grep -iE "LSPosed|lspbridge|zygisk" | tail -25 >> "$LOG"
say "证据在 $LOG"
exit 7
