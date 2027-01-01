#!/system/bin/sh
set -e
PKG=me.weishu.kernelsu
NEW=/data/local/tmp/libksud_launcher
REAL=/data/local/tmp/ksud.real
echo "== force-stop manager =="
am force-stop $PKG || true
echo "== find libksud.so =="
LIB=$(find /data/app -path "*$PKG*" -name libksud.so 2>/dev/null | head -1)
echo "LIB=$LIB"
if [ -z "$LIB" ]; then echo "libksud.so not found"; exit 1; fi
DIR=${LIB%/*}
ls -lZ "$LIB"
echo "== backup =="
[ -f /data/adb/libksud.so.orig ] || cat "$LIB" > /data/adb/libksud.so.orig
echo "== copy ksud.real next to libksud.so =="
cat "$REAL" > "$DIR/ksud.real"
chmod 755 "$DIR/ksud.real"
chcon u:object_r:apk_data_file:s0 "$DIR/ksud.real" 2>/dev/null || true
ls -lZ "$DIR/ksud.real"
echo "== replace libksud.so in place =="
cat "$NEW" > "$LIB"
chmod 755 "$LIB"
ls -lZ "$LIB"
sha256sum "$LIB" "$NEW" "$DIR/ksud.real" "$REAL"
echo "== launch manager =="
monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true

# 若设备上同时安装了 FinaSU (me.yuki.fina / me.yuki.fina.pr)，一并完成适配（保留其原版 libksud.so 为同目录 ksud.real）
for FPKG in me.yuki.fina me.yuki.fina.pr; do
  if pm path "$FPKG" >/dev/null 2>&1; then
    echo "== auto-patch FinaSU: $FPKG =="
    am force-stop "$FPKG" || true
    FLIB=$(find /data/app -path "*$FPKG*" -name libksud.so 2>/dev/null | head -1)
    if [ -n "$FLIB" ]; then
      FDIR=${FLIB%/*}
      FSZ=$(wc -c < "$FLIB" 2>/dev/null || echo 0)
      if [ "$FSZ" -gt 200000 ]; then
        cp -f "$FLIB" "$FDIR/ksud.real"
        cp -f "$FLIB" "/data/adb/libksud_${FPKG}.orig" 2>/dev/null || true
      elif [ ! -f "$FDIR/ksud.real" ] && [ -f "/data/adb/libksud_${FPKG}.orig" ]; then
        cp -f "/data/adb/libksud_${FPKG}.orig" "$FDIR/ksud.real"
      fi
      if [ -f "$FDIR/ksud.real" ]; then
        chmod 755 "$FDIR/ksud.real"
        chcon u:object_r:apk_data_file:s0 "$FDIR/ksud.real" 2>/dev/null || true
        cat "$NEW" > "$FLIB"
        chmod 755 "$FLIB"
        chcon u:object_r:apk_data_file:s0 "$FLIB" 2>/dev/null || true
        FDATA="/data/user/0/$FPKG"
        if [ -d "$FDATA" ]; then
          chmod 711 "$FDATA" 2>/dev/null || true
          [ -d "$FDATA/cache" ] && chmod 711 "$FDATA/cache" 2>/dev/null || true
          [ -f "$FDATA/cache/main.jar" ] && chmod 644 "$FDATA/cache/main.jar" 2>/dev/null || true
        fi
        echo "FinaSU ($FPKG) patched ok"
      fi
    fi
  fi
done
echo PATCH_DONE
