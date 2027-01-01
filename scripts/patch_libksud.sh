#!/system/bin/sh
set -e
PKG=me.weishu.kernelsu
NEW=/data/local/tmp/libksud_launcher
REAL=/data/local/tmp/ksud.real
PATCHED=0

if pm path "$PKG" >/dev/null 2>&1; then
  echo "== force-stop manager ($PKG) =="
  am force-stop "$PKG" || true
  echo "== find libksud.so =="
  LIB=""
  APK_PATH=$(pm path "$PKG" 2>/dev/null | head -1 | sed 's/^package://' || true)
  if [ -n "$APK_PATH" ]; then
    CAND="$(dirname "$APK_PATH")/lib/arm64/libksud.so"
    if [ -f "$CAND" ]; then
      LIB="$CAND"
    fi
  fi
  if [ -z "$LIB" ]; then
    LIB=$(find /data/app -path "*/${PKG}-*" -name libksud.so 2>/dev/null | head -1 || true)
  fi
  echo "LIB=$LIB"
  if [ -z "$LIB" ]; then echo "libksud.so not found for $PKG"; exit 1; fi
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
  monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
  PATCHED=$((PATCHED+1))
else
  echo "[跳过] 未安装官方 KernelSU ($PKG)，仅检测并适配已安装的 FinaSU。"
fi

# 若设备上同时安装了 FinaSU (me.yuki.fina / me.yuki.fina.pr)，一并完成适配（保留其原版 libksud.so 为同目录 ksud.real）
for FPKG in me.yuki.fina me.yuki.fina.pr; do
  if pm path "$FPKG" >/dev/null 2>&1; then
    echo "== auto-patch FinaSU: $FPKG =="
    am force-stop "$FPKG" || true
    FLIB=""
    FAPK=$(pm path "$FPKG" 2>/dev/null | head -1 | sed 's/^package://' || true)
    if [ -n "$FAPK" ]; then
      FCAND="$(dirname "$FAPK")/lib/arm64/libksud.so"
      if [ -f "$FCAND" ]; then
        FLIB="$FCAND"
      fi
    fi
    if [ -z "$FLIB" ]; then
      FLIB=$(find /data/app -path "*/${FPKG}-*" -name libksud.so 2>/dev/null | head -1 || true)
    fi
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
        monkey -p "$FPKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
        PATCHED=$((PATCHED+1))
      fi
    fi
  fi
done
if [ "$PATCHED" -eq 0 ]; then
  echo "[失败] 未检测到任何受支持的管理器（me.weishu.kernelsu / me.yuki.fina / me.yuki.fina.pr）。"
  exit 1
fi
echo "PATCH_DONE (patched=$PATCHED)"
