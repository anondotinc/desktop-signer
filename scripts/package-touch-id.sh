#!/bin/sh
# Native development package. No Apple team, profile or network required.
set -eu
cd "$(dirname "$0")/.."
. scripts/release-env.sh
umask 077
out="target/touch-id"
mkdir -p "$out"
stage="$(mktemp -d "$out/build.XXXXXX")"
app="$stage/Anon Desktop Signer Touch ID.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cp assets/icon/AnonDesktopSigner.icns "$app/Contents/Resources/AnonDesktopSigner.icns"
cp macos/Info.plist "$app/Contents/Info.plist"
plutil -replace CFBundleIdentifier -string inc.anon.signer.dev.touchid "$app/Contents/Info.plist"
plutil -replace CFBundleName -string "Anon Desktop Signer Touch ID" "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"

helper="$app/Contents/Helpers/Anon Signer Touch ID"
arch="$(uname -m)"
xcrun swiftc -warnings-as-errors -O -target "$arch-apple-macosx12.0" macos/TouchID.swift -o "$helper"
codesign --force --options runtime --timestamp=none --sign - --identifier inc.anon.signer.dev.touchid.helper "$helper"
digest="$(shasum -a 256 "$helper")"
ANON_SIGNER_TOUCH_ID_SHA256="${digest%% *}" cargo build --locked --offline --profile touch-id \
    --bin anon-desktop-signer --features local-touch-id
bin="$app/Contents/MacOS/anon-desktop-signer"
cp target/touch-id/anon-desktop-signer "$bin"
codesign --force --options runtime --timestamp=none --sign - "$app"
codesign --verify --strict --deep "$app"
lipo "$bin" -verify_arch "$arch"
test "$(shasum -a 256 "$helper")" = "$digest"
"$bin" --check-touch-id
printf 'App at %s\n' "$app"
