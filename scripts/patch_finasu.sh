#!/system/bin/sh
# FinaSU (me.yuki.fina / me.yuki.fina.pr) 管理器 libksud.so 适配脚本
# 用法（root 执行）：
#   sh /data/local/tmp/patch_finasu.sh [包名] [launcher路径]
# 默认自动检测 me.yuki.fina，其次 me.yuki.fina.pr；
# 关键：保留 FinaSU APK 自带原版 libksud.so 为同目录 ksud.real，绝不拿官方 KernelSU 的 ksud.real 覆盖。
set -e

PKG="${1:-}"
LAUNCHER="${2:-}"
SCRIPT_DIR=$(dirname "$0")
if [ -z "$LAUNCHER" ]; then
  for cand in \
    "$SCRIPT_DIR/libksud_launcher" \
    "$SCRIPT_DIR/libksud_launcher_raw" \
    /data/local/tmp/PLU_test/libksud_launcher \
    /data/local/tmp/libksud_launcher_raw \
    /data/local/tmp/libksud_launcher_finasu \
    /data/local/tmp/libksud_launcher; do
    if [ -f "$cand" ]; then
      LAUNCHER="$cand"
      break
    fi
  done
fi

if [ -z "$PKG" ]; then
  if pm path me.yuki.fina >/dev/null 2>&1; then
    PKG="me.yuki.fina"
  elif pm path me.yuki.fina.pr >/dev/null 2>&1; then
    PKG="me.yuki.fina.pr"
  else
    echo "[失败] 未检测到 FinaSU（me.yuki.fina / me.yuki.fina.pr），请先安装 FinaSU APK。"
    exit 1
  fi
fi

if [ -z "$LAUNCHER" ] || [ ! -f "$LAUNCHER" ]; then
  echo "[失败] 找不到裸启动器（请推送 libksud_launcher_raw 到 /data/local/tmp/libksud_launcher_raw）"
  exit 1
fi

echo "== 1. 停止 $PKG =="
am force-stop "$PKG" || true

echo "== 2. 定位 libksud.so =="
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
if [ -z "$LIB" ]; then
  echo "[失败] 未在 /data/app 下找到 $PKG 的 libksud.so（请确认已安装 arm64 版 APK）"
  exit 1
fi
DIR=${LIB%/*}
ls -lZ "$LIB"

echo "== 3. 保留 FinaSU 原版 libksud.so 为同目录 ksud.real =="
# 通过体积防呆：裸启动器 < 150KB，FinaSU 原版 Rust ksud 通常 > 2MB
LIB_SZ=$(wc -c < "$LIB" 2>/dev/null || echo 0)
if [ "$LIB_SZ" -gt 200000 ]; then
  cp -f "$LIB" "$DIR/ksud.real"
  cp -f "$LIB" "/data/adb/libksud_${PKG}.orig" 2>/dev/null || true
  echo "已将 FinaSU 原版 libksud.so (${LIB_SZ} B) 保存为 $DIR/ksud.real"
elif [ -f "$DIR/ksud.real" ]; then
  echo "检测到 libksud.so 已替换过，保留现有 $DIR/ksud.real"
elif [ -f "/data/adb/libksud_${PKG}.orig" ]; then
  cp -f "/data/adb/libksud_${PKG}.orig" "$DIR/ksud.real"
  echo "已从备份恢复 $DIR/ksud.real"
else
  echo "[失败] 当前 libksud.so 体积过小 (${LIB_SZ} B) 且无 ksud.real 备份，请重装 FinaSU APK 后再跑。"
  exit 1
fi
chmod 755 "$DIR/ksud.real"
chcon u:object_r:apk_data_file:s0 "$DIR/ksud.real" 2>/dev/null || true

echo "== 4. 部署裸启动器到 libksud.so =="
cat "$LAUNCHER" > "$LIB"
chmod 755 "$LIB"
chcon u:object_r:apk_data_file:s0 "$LIB" 2>/dev/null || true
sha256sum "$LIB" "$LAUNCHER" "$DIR/ksud.real"

echo "== 5. 修复 /data/user/0/$PKG/cache 权限（避免超级用户页空白） =="
APP_DATA="/data/user/0/$PKG"
if [ -d "$APP_DATA" ]; then
  chmod 711 "$APP_DATA" 2>/dev/null || true
  [ -d "$APP_DATA/cache" ] && chmod 711 "$APP_DATA/cache" 2>/dev/null || true
  [ -f "$APP_DATA/cache/main.jar" ] && chmod 644 "$APP_DATA/cache/main.jar" 2>/dev/null || true
fi

echo "== 6. 启动 $PKG =="
monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
echo "FINASU_PATCH_DONE"
