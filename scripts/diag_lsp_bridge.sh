#!/system/bin/sh
# LSPosed 桥接没响应时的证据收集：一次跑完，输出可直接贴给作者。
LSP=/data/adb/modules/zygisk_lsposed
ZN=/data/adb/modules/zygisksu
LOG=/data/local/tmp/lsp_diag.log
: > "$LOG"
say(){ echo "$1"; echo "$1" >> "$LOG"; }

say "== lsp_diag start $(date) =="
say "id=$(id)"
say "kernelsu=$(grep -m1 kernelsu /proc/modules)"
say "procs: zn-daemon=$(pidof zn-daemon) zn-nsdaemon-zygote=$(pidof zn-nsdaemon-zygote) zn-zygisk-companion64=$(pidof zn-zygisk-companion64) lspd=$(pidof lspd) zygote64=$(pidof zygote64) system_server=$(pidof system_server)"
say "abort_msg=$(cat /data/adb/zygisksu/.abort_msg 2>/dev/null || echo none)"

say "-- lsposed 模块目录 --"
ls -la "$LSP" 2>&1 | sed 's/^/  /' >> "$LOG"
say "  files=$(ls $LSP 2>/dev/null | tr '\n' ' ')"
say "  disable=$(test -f $LSP/disable && echo yes || echo no) remove=$(test -f $LSP/remove && echo yes || echo no) update=$(test -f $LSP/update && echo yes || echo no)"
say "  module.prop: $(tr '\n' ' ' < $LSP/module.prop 2>/dev/null)"
say "  zygisk 目录: $(ls $LSP/zygisk 2>/dev/null | tr '\n' ' ')"
say "  lib 目录: $(ls $LSP/lib 2>/dev/null | tr '\n' ' ')"

say "-- zygisksu 模块目录 --"
say "  files=$(ls $ZN 2>/dev/null | tr '\n' ' ')"
say "  disable=$(test -f $ZN/disable && echo yes || echo no) remove=$(test -f $ZN/remove && echo yes || echo no)"
say "  module.prop: $(tr '\n' ' ' < $ZN/module.prop 2>/dev/null)"

say "-- 所有模块的状态文件 --"
for d in /data/adb/modules/*; do
  [ -d "$d" ] || continue
  say "  $(basename $d): disable=$(test -f $d/disable && echo yes || echo no) remove=$(test -f $d/remove && echo yes || echo no) update=$(test -f $d/update && echo yes || echo no)"
done

say "-- lspd verbose 日志里的 bridge 行 --"
F=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
say "  newest=$F"
[ -n "$F" ] && grep -n -iE "bridge|starting server|no response" "$F" 2>/dev/null | tail -20 | sed 's/^/  /' >> "$LOG"

say "-- lspd 自己的日志 --"
tail -n 20 /data/local/tmp/lspd_daemon.log 2>/dev/null | sed 's/^/  /' >> "$LOG"

say "-- logcat 里 zygisk/lsposed 最近 40 行 --"
logcat -d 2>/dev/null | grep -iE "zygisk|lsposed|lspd" | tail -40 | sed 's/^/  /' >> "$LOG"

say "-- /data/adb/lspd 下的 socket/文件 --"
ls -la /data/adb/lspd 2>&1 | sed 's/^/  /' >> "$LOG"
say "== lsp_diag end =="
echo "已写入 $LOG"
