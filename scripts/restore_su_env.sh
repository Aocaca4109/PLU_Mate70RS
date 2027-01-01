#!/system/bin/sh
set -e
echo "== fix /data/adb =="
mkdir -p /data/adb
chown 0:0 /data/adb 2>/dev/null
chmod 0711 /data/adb
chcon u:object_r:system_data_file:s0 /data/adb 2>/dev/null || true
if [ -x /data/local/tmp/su_plu ]; then
  cat /data/local/tmp/su_plu > /data/adb/su.new
  chown 0:0 /data/adb/su.new
  chmod 0755 /data/adb/su.new
  chcon u:object_r:system_file:s0 /data/adb/su.new 2>/dev/null || true
  mv -f /data/adb/su.new /data/adb/su
  echo "installed /data/adb/su from su_plu"
else
  echo "WARN: /data/local/tmp/su_plu missing"
fi
echo "== allow shell =="
/data/local/tmp/su_plu --allow 2000 2>&1 || true
echo "== permissive domains =="
[ -x /data/local/tmp/fix_ksu_perm.sh ] && /data/local/tmp/su_plu -c /data/local/tmp/fix_ksu_perm.sh
[ -x /data/local/tmp/fix_app_perm.sh ] && /data/local/tmp/su_plu -c /data/local/tmp/fix_app_perm.sh
echo "== layout =="
ls -ldZ /data/adb /data/adb/su 2>&1
echo "== direct su =="
/data/adb/su -c id 2>&1
echo "== sucompat =="
su -c id 2>&1
echo RESTORE_SU_DONE
