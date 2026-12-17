#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
. scripts/project-env.sh
cargo build --locked --offline -p sg-worker
app="${1:-reports/Security Guardian.app}"
res="$app/Contents/Resources"
export CLANG_MODULE_CACHE_PATH="$PWD/.local/clang-modules"
mkdir -p "$app/Contents/MacOS" "$res/fixtures" "$res/samples"
clang -Wall -Werror -fobjc-arc -O2 -framework Cocoa -framework WebKit \
  desktop/macos/main.m -o "$app/Contents/MacOS/Guardian"
cp "$CARGO_TARGET_DIR/debug/sg-worker" "$res/"
cp desktop/macos/scanner.html "$res/"
cp crates/scanner/fixtures/{rules.json,manifest.json,manifest.sig.hex} "$res/fixtures/"
cp crates/scanner/fixtures/{known,review,pattern,variant}.txt "$res/samples/"
printf 'Ordinary text for the offline demo.\n' > "$res/samples/notes.txt"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Security Guardian</string>
<key>CFBundleExecutable</key><string>Guardian</string>
<key>CFBundleIdentifier</key><string>org.securityguardian.classroom</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
codesign --verify --strict "$app"
