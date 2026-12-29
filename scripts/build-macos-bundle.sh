#!/usr/bin/env bash
# ClipDrift macOS Apple Silicon (arm64) 标准应用包 (.app) 与安装镜像 (.dmg / .zip) 构建脚本
# 仅使用 macOS 自带系统工具（sips / iconutil / codesign / ditto / hdiutil），零外部依赖。

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_VERSION="${1:-$(grep -E '^version\s*=' "$REPO_ROOT/Cargo.toml" | head -1 | sed -E 's/.*"([^"]+)".*/\1/')}"
BIN_DIR="${2:-$REPO_ROOT/target/release}"
OUT_DIR="${3:-$REPO_ROOT/dist/macos}"

UI_BIN="$BIN_DIR/clipdrift-ui"
DAEMON_BIN="$BIN_DIR/clipdriftd"
PREBUILT_ICNS="$REPO_ROOT/assets/icon.icns"
LOGO_PNG="$REPO_ROOT/assets/logo.png"

if [[ ! -x "$UI_BIN" || ! -x "$DAEMON_BIN" ]]; then
  echo "ERROR: Missing compiled release binaries in $BIN_DIR (expected clipdrift-ui & clipdriftd)" >&2
  exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

APP_BUNDLE="$OUT_DIR/ClipDrift.app"
CONTENTS="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS/MacOS"
RES_DIR="$CONTENTS/Resources"
mkdir -p "$MACOS_DIR" "$RES_DIR"

# 1. 复制预生成的多尺寸 Retina 图标（若缺失则自动从 logo.png 现场合成）
if [[ -f "$PREBUILT_ICNS" ]]; then
  cp "$PREBUILT_ICNS" "$RES_DIR/ClipDrift.icns"
else
  ICONSET_DIR="$OUT_DIR/ClipDrift.iconset"
  mkdir -p "$ICONSET_DIR"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$LOGO_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$LOGO_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET_DIR" -o "$RES_DIR/ClipDrift.icns"
  rm -rf "$ICONSET_DIR"
fi

# 2. 组装标准 ClipDrift.app 应用包
cp "$UI_BIN" "$MACOS_DIR/clipdrift-ui"
cp "$DAEMON_BIN" "$MACOS_DIR/clipdriftd"
chmod +x "$MACOS_DIR/clipdrift-ui" "$MACOS_DIR/clipdriftd"
cp "$REPO_ROOT/LICENSE" "$RES_DIR/LICENSE"
cp "$REPO_ROOT/README.md" "$RES_DIR/README.md"

cat > "$CONTENTS/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>ClipDrift</string>
  <key>CFBundleExecutable</key>
  <string>clipdrift-ui</string>
  <key>CFBundleIconFile</key>
  <string>ClipDrift</string>
  <key>CFBundleIdentifier</key>
  <string>io.clipdrift.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>ClipDrift</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${APP_VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${APP_VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
</dict>
</plist>
EOF

# 3. 执行本地临时签名（Ad-hoc signing，确保 Apple Silicon 原生直接运行无损坏报错）
codesign --force --deep --sign - "$APP_BUNDLE"

# 4. 生成保留应用包元数据的 .zip 归档
ZIP_PATH="$OUT_DIR/ClipDrift-macos-arm64.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

# 5. 生成带 Applications 拖拽快捷入口的压缩 .dmg 安装镜像
DMG_STAGE="$OUT_DIR/dmg-stage"
DMG_PATH="$OUT_DIR/ClipDrift-macos-arm64.dmg"
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/ClipDrift.app"
ln -s /Applications "$DMG_STAGE/Applications"
hdiutil create \
  -volname "ClipDrift ${APP_VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGE"

echo "Built macOS Apple Silicon bundle artifacts in $OUT_DIR:"
ls -lh "$DMG_PATH" "$ZIP_PATH"
