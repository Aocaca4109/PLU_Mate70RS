#!/system/bin/sh
# 审核脚本：逐项检查临时 root 是否完整可用，全部通过返回 0
FAIL=0
chk() {
  name=$1; shift
  if "$@" >/dev/null 2>&1; then
    echo "[通过] $name"
  else
    echo "[未通过] $name"
    FAIL=$((FAIL+1))
  fi
}

chk "内核模块 kernelsu 已加载" sh -c 'grep -qm1 "^kernelsu " /proc/modules'
chk "设备节点 /dev/ksu_plu 存在" test -e /dev/ksu_plu
chk "su 可以执行命令 (uid=0)" sh -c '[ "$(/data/adb/su -c id 2>/dev/null | cut -d" " -f1)" = "uid=0(root)" ]'
chk "zn-daemon 正在运行" sh -c '[ -n "$(pidof zn-daemon)" ]'
chk "zn-nsdaemon-zygote 正在运行" sh -c '[ -n "$(pidof zn-nsdaemon-zygote)" ]'
chk "lspd 正在运行" sh -c '[ -n "$(pidof lspd)" ]'

echo
if [ "$FAIL" -eq 0 ]; then
  echo "审核通过：临时 root 与 Zygisk/LSPosed 均正常。"
  exit 0
fi
echo "审核未通过：$FAIL 项异常。"
echo "-- 诊断信息："
for n in zn-daemon zn-nsdaemon-zygote zn-zygisk-companion64 lspd; do
  echo "$n=$(pidof $n)"
done
echo "-- .abort_msg:"
cat /data/adb/zygisksu/.abort_msg 2>/dev/null || echo "(none)"
echo "-- lspd 最近日志："
f=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)
[ -n "$f" ] && tail -n 20 "$f"
exit 1
