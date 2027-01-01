#!/system/bin/sh
# 审核 LSPosed 是否真的激活成功。必须以 root 运行（su -c）。
# 判定依据（按 2027-01-01 17:57 实测修正）：
#   a) lspd 进程存在
#   b) 最新 verbose 日志里，最后一次 "starting server" 或 "system restarted" 之后，
#      出现过 "sent service to bridge"，且之后没有 "no response from bridge"
#      —— 桥接是否真的通，只看这一条，不看进程先后。
#   c) 给了模块名时，modules 日志里出现过它
# 说明：新顺序是「先起 lspd -> 等 lspbridge socket -> 再重启 zygote」，所以 lspd 的启动
#       时刻必然早于当前 system_server；拿 tick 比先后会把正常状态误判成「旧 zygote 遗留」。
#       zn-zygisk-companion64 是按需拉起的伴随进程，同样不作为失败判据，只打印。
MOD="${1:-}"
LOG=/data/adb/lspd/log
FAIL=0
bad(){ echo "[未通过] $1"; FAIL=$((FAIL+1)); }
ok(){ echo "[通过] $1"; }
info(){ echo "[信息] $1"; }

[ "$(id -u)" = "0" ] || { echo "[未通过] 审核脚本必须用 root 运行 (当前 uid=$(id -u))"; exit 1; }

LSPD=$(pidof lspd 2>/dev/null | awk '{print $1}')
SS=$(pidof system_server 2>/dev/null | awk '{print $1}')
COMP=$(pidof zn-zygisk-companion64 2>/dev/null | awk '{print $1}')
ZN=$(pidof zn-daemon 2>/dev/null | awk '{print $1}')

[ -n "$ZN" ] && ok "zn-daemon 在跑 (pid=$ZN)" || bad "zn-daemon 不在，Zygisk Next 未启动"
[ -n "$COMP" ] && info "zn-zygisk-companion64 在跑 (pid=$COMP)" || info "zn-zygisk-companion64 当前不在（伴随进程，按需拉起，不作为失败）"
[ -n "$LSPD" ] && ok "lspd 在跑 (pid=$LSPD)" || bad "lspd 不在"
[ -n "$SS" ] && info "system_server 在跑 (pid=$SS)" || bad "system_server 不在"

LOGF=$(ls -t $LOG/verbose_*.log 2>/dev/null | head -1)
if [ -n "$LOGF" ]; then
  # 顺序感知桥接判据：
  #   OK     = 出现过 sent service to bridge，且它之后没有 no response from bridge
  #   BROKEN = 出现过 sent，但它之后又断了
  #   NOTYET = 还没出现过 sent（先失败后恢复是正常路径，只失败不算数）
  STATE=$(awk '
    /starting server|system restarted/{sent=0; post=0; next}
    /sent service to bridge/{sent=1; post=0; next}
    /no response from bridge/{if(sent) post++}
    END{ if(sent && post==0) print "OK"; else if(sent) print "BROKEN"; else print "NOTYET" }' "$LOGF" 2>/dev/null)
  case "$STATE" in
    OK)
      ok "桥接已建立且未断（sent service to bridge 之后无 no response）: $LOGF"
      ;;
    BROKEN)
      ok "桥接曾建立（sent service to bridge）: $LOGF"
      bad "但建立之后又出现 no response from bridge（桥接断了）: $LOGF"
      ;;
    NOTYET)
      bad "日志里没有 sent service to bridge（桥接没连上）: $LOGF"
      if grep -q "no response from bridge" "$LOGF" 2>/dev/null; then
        info "日志里有 no response from bridge，通常意味着 companion 先于 lspd 的 lspbridge socket 发起连接（Connection refused）"
      fi
      ;;
  esac
else
  bad "没有 $LOG/verbose_*.log 日志，lspd 从未正常启动"
fi

if [ -n "$MOD" ]; then
  MODLOG=$(ls -t $LOG/modules_*.log 2>/dev/null | head -1)
  if [ -n "$MODLOG" ] && grep -q "$MOD" "$MODLOG"; then
    ok "modules 日志里出现模块 $MOD"
  else
    info "modules 日志里暂时没看到 $MOD（模块未启用、或还没启动过带该模块的应用）: $MODLOG"
  fi
fi

echo
if [ "$FAIL" -eq 0 ]; then echo "LSPosed 审核通过：已真实激活。"; echo "RESULT=OK"; exit 0; fi
echo "LSPosed 审核未通过：$FAIL 项异常。"; echo "RESULT=FAIL"
echo "-- 进程:"
for n in zn-daemon zn-nsdaemon-zygote zn-zygisk-companion64 lspd; do echo "$n=$(pidof $n)"; done
echo "-- .abort_msg:"
cat /data/adb/zygisksu/.abort_msg 2>/dev/null || echo "(none)"
echo "-- 最近 verbose 日志尾部:"
TF=$(ls -t $LOG/verbose_*.log 2>/dev/null | head -1)
[ -n "$TF" ] && tail -n 25 "$TF"
echo "-- 最近 logcat(zygisk/lsposed):"
logcat -d 2>/dev/null | grep -iE 'zygisk|lsposed' | tail -30
exit 1
