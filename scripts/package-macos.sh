#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/release-env.sh

# Release packaging consumes only the verified app path on stdout.
app_only=false
release_input=false
if [ "$#" -eq 1 ] && { [ "$1" = --app-only ] || [ "$1" = --release-input ]; }; then
    app_only=true
    if [ "$1" = --release-input ]; then
        # Build both slices for later Developer ID signing. CI gets no profile or keys.
        release_input=true
    fi
    exec 3>&1 1>&2
elif [ "$#" -ne 0 ]; then
    printf '%s\n' 'Usage: scripts/package-macos.sh [--app-only|--release-input]' >&2
    exit 1
fi

# A provisioned .app can use the Data Protection Keychain. Any signing
# input opts in, including an empty variable. Never fall back on error.
signer_profile=${ANON_SIGNER_MACOS_PROFILE-}
signer_identity=${ANON_SIGNER_MACOS_IDENTITY-}
signer_entitlements=${ANON_SIGNER_MACOS_ENTITLEMENTS-}
if [ -n "${ANON_SIGNER_MACOS_PROFILE+x}${ANON_SIGNER_MACOS_IDENTITY+x}${ANON_SIGNER_MACOS_ENTITLEMENTS+x}" ]; then
    if [ "$release_input" = true ]; then
        printf '%s\n' 'The release input must be ad hoc. Provision it during notarization.' >&2
        exit 1
    fi
    case "$signer_identity" in
        ''|-*|[[:space:]]*)
            printf '%s\n' 'ANON_SIGNER_MACOS_IDENTITY must name a non-ad-hoc signing identity.' >&2
            exit 1
            ;;
    esac
    if [ ! -f "$signer_profile" ] || [ ! -r "$signer_profile" ] || [ ! -s "$signer_profile" ]; then
        printf '%s\n' 'Set ANON_SIGNER_MACOS_PROFILE to a readable Mac provisioning profile.' >&2
        exit 1
    fi
    if [ ! -f "$signer_entitlements" ] || [ ! -r "$signer_entitlements" ] ||
        ! plutil -lint -- "$signer_entitlements" >/dev/null 2>&1; then
        printf '%s\n' 'Set ANON_SIGNER_MACOS_ENTITLEMENTS to a readable entitlements plist.' >&2
        exit 1
    fi
    # SecItemAdd defaults to the first keychain access group. Lookup and
    # removal can also reach app groups. Keep all three operations private.
    entitlement() {
        /usr/libexec/PlistBuddy -c "Print :$1" "$signer_entitlements" 2>/dev/null
    }
    bad_entitlements() {
        printf '%s\n' 'Use the private Mac application identifier for inc.anon.signer.dev and a team identifier, without shared access groups.' >&2
        exit 1
    }
    app_id=$(entitlement com.apple.application-identifier) || bad_entitlements
    team_id=$(entitlement com.apple.developer.team-identifier) || bad_entitlements
    # Older app ID prefixes can differ from the team ID.
    prefix=${app_id%.inc.anon.signer.dev}
    if [ "$prefix" = "$app_id" ] || [ -z "$prefix" ] || [ -z "$team_id" ]; then
        bad_entitlements
    fi
    case "$prefix$team_id" in
        *[!A-Z0-9]*) bad_entitlements ;;
    esac
    if entitlement com.apple.security.application-groups >/dev/null; then
        bad_entitlements
    fi
    if entitlement keychain-access-groups >/dev/null; then
        group=$(entitlement keychain-access-groups:0) || bad_entitlements
        if [ "$group" != "$app_id" ] || entitlement keychain-access-groups:1 >/dev/null; then
            bad_entitlements
        fi
    fi
    unset ANON_SIGNER_MACOS_PROFILE ANON_SIGNER_MACOS_IDENTITY ANON_SIGNER_MACOS_ENTITLEMENTS
fi

set -- --release --locked --bin anon-desktop-signer --target aarch64-apple-darwin --target x86_64-apple-darwin
if [ "$release_input" = true ] || [ -n "$signer_profile" ]; then
    set -- "$@" --features provisioned-macos
fi
cargo build "$@"
out="target/macos"
mkdir -p "$out"
stage="$(mktemp -d "$out/build.XXXXXX")"
app="$stage/Anon Desktop Signer.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp assets/icon/AnonDesktopSigner.icns "$app/Contents/Resources/AnonDesktopSigner.icns"
bin="$app/Contents/MacOS/anon-desktop-signer"
lipo -create target/aarch64-apple-darwin/release/anon-desktop-signer target/x86_64-apple-darwin/release/anon-desktop-signer -output "$bin"
cp macos/Info.plist "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
if [ -n "$signer_profile" ]; then
    if ! cp -- "$signer_profile" "$app/Contents/embedded.provisionprofile" 2>/dev/null; then
        printf '%s\n' 'Could not embed the Mac provisioning profile.' >&2
        exit 1
    fi
    if ! codesign --force --sign "$signer_identity" --entitlements "$signer_entitlements" "$app" >/dev/null 2>&1; then
        printf '%s\n' 'Mac signing failed. Check the identity, provisioning profile and entitlements.' >&2
        exit 1
    fi
else
    # Ad hoc local build. No publisher identity or notarization.
    codesign --force --sign - "$app"
fi
codesign --verify --strict --all-architectures "$app"
lipo "$bin" -verify_arch x86_64 arm64
# The archive records file times. Use the commit time, not the build time.
find "$app" -exec touch -h -t "$(date -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)" {} +
if [ "$app_only" = true ]; then
    printf '%s\n' "$app" >&3
    exit 0
fi
ditto -c -k --norsrc --noextattr --noqtn --keepParent "$app" "$out/Anon-Desktop-Signer-universal.zip"
printf 'App at %s\n' "$app"
shasum -a 256 "$out/Anon-Desktop-Signer-universal.zip"
