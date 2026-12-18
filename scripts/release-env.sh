#!/bin/sh
# Source before a release build: `. scripts/release-env.sh`, from the repository root.
# Keeps the builder's home folder, checkout path and clock out of the binary, so two
# machines that build the same commit with the pinned toolchain can compare hashes.
anon_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
anon_checkout="$(pwd)"
if command -v cygpath >/dev/null 2>&1; then
  anon_cargo_home="$(cygpath -w "$anon_cargo_home")"
  anon_checkout="$(cygpath -w "$anon_checkout")"
fi
# The encoded form separates flags with 0x1f, so a path with spaces stays one flag.
CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s' \
  "--remap-path-prefix=$anon_cargo_home=/cargo" \
  "--remap-path-prefix=$anon_checkout=/src")"
export CARGO_ENCODED_RUSTFLAGS
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH
MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
export MACOSX_DEPLOYMENT_TARGET
# Archives store local time. One zone for everyone.
TZ=UTC
export TZ
unset anon_cargo_home anon_checkout
