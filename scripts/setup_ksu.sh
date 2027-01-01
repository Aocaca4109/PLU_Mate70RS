#!/system/bin/sh
set -e
# 建立 /data/adb/ksu 基础布局（需要 root）
K=/data/adb/ksu
mkdir -p $K/bin
cp -f /data/local/tmp/ksud.real $K/bin/ksud.real
cp -f /data/local/tmp/ksud.real $K/bin/ksud
cp -f /data/local/tmp/su_plu $K/bin/su
chmod 755 $K/bin/ksud $K/bin/ksud.real $K/bin/su
ln -sf $K/bin/ksud /data/adb/ksud
chmod 600 /dev/ksu_plu 2>/dev/null
echo "== layout =="
ls -l $K/bin /data/adb/ksud
echo "== version =="
$K/bin/ksud -V 2>&1 | head -10
