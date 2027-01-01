#!/system/bin/sh
echo "== modules dir =="
ls -la /data/adb/modules
for d in /data/adb/modules/*; do
  [ -d "$d" ] || continue
  echo "--- $d"
  cat "$d/module.prop" 2>/dev/null
  for f in disable update remove skip_mount; do
    [ -e "$d/$f" ] && echo "flag: $f"
  done
done
echo "== ksu layout =="
ls -la /data/adb/ksu /data/adb/ksu/bin 2>&1
ls -l /data/adb/ksud /data/adb/su 2>&1
echo "== module list (ksud) =="
/data/adb/ksu/bin/ksud module list 2>&1 | head -40
echo "== module list (ksud.real) =="
/data/adb/ksu/bin/ksud.real module list 2>&1 | head -40
echo "== zygisk/lsposed dirs =="
ls -la /data/adb/modules/zygisksu /data/adb/modules/zygisk_lsposed 2>&1 | head -40
echo DIAG_MODULES_DONE
