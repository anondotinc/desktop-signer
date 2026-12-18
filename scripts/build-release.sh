#!/usr/bin/env bash
# Build one release archive for this host. No upload or tagging.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { printf '%s\n' "$1" >&2; exit 1; }
usage='Usage: scripts/build-release.sh v0.1.0 [macos|windows|linux] [--allow-dirty]'
tag=${1-}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "$usage"
shift
case "$(uname -s):$(uname -m)" in
    Darwin:arm64|Darwin:x86_64) platform=macos ;;
    Linux:x86_64) platform=linux ;;
    MINGW*:x86_64|MSYS*:x86_64) platform=windows ;;
    *) fail 'Use a Mac, x86-64 Linux, or x86-64 Windows with Git Bash.' ;;
esac
if [[ $# -gt 0 && ${1-} != --allow-dirty ]]; then
    [[ "$1" == "$platform" ]] || fail "Expected the native platform $platform."
    shift
fi
out=target/release-assets
if [[ ${1-} == --allow-dirty ]]; then
    out=target/release-preview
    shift
    printf '%s\n' 'Preview only. Local changes may differ from the recorded commit.' >&2
fi
[[ $# == 0 ]] || fail "$usage"
if [[ -n ${ANON_SIGNER_MACOS_PROFILE+x}${ANON_SIGNER_MACOS_IDENTITY+x}${ANON_SIGNER_MACOS_ENTITLEMENTS+x} ]]; then
    fail 'Mac signing is a separate step after the native build.'
fi
python=python3
if ! "$python" -I -c 'import tomllib' 2>/dev/null; then
    python=python
    "$python" -I -c 'import tomllib' 2>/dev/null || fail 'Python 3.11 or newer is required.'
fi
version=$("$python" -I -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["package"]["version"], end="")')
[[ "$tag" == "v$version" ]] || fail 'The release tag must match the version in Cargo.toml.'

commit=$(git rev-parse --verify HEAD)
check_source() {
    local current changes
    current=$(git rev-parse --verify HEAD)
    [[ "$current" == "$commit" ]] || fail 'Source commit changed during the build.'
    changes=$(git status --porcelain --untracked-files=normal)
    [[ "$out" == target/release-preview || -z "$changes" ]] ||
        fail 'Build from a clean checkout or use --allow-dirty for a local preview.'
}
check_source
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$commit")
export SOURCE_DATE_EPOCH
export CARGO_TARGET_DIR=target MACOSX_DEPLOYMENT_TARGET=12.0
# shellcheck source=scripts/release-env.sh
. scripts/release-env.sh

case "$platform" in
    macos)
        app=$(scripts/package-macos.sh --release-input)
        suffix=macos-universal.zip
        input=$app
        ;;
    windows)
        triple=x86_64-pc-windows-msvc
        # Keep PE timestamps reproducible and include the C runtime in the portable build.
        export CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS"$'\x1f-Clink-arg=/Brepro\x1f-Ctarget-feature=+crt-static'
        cargo build --release --locked --bin anon-desktop-signer --target "$triple"
        suffix=windows-x86_64.zip
        input="target/$triple/release/anon-desktop-signer.exe"
        ;;
    linux)
        triple=x86_64-unknown-linux-gnu
        cargo build --release --locked --bin anon-desktop-signer --target "$triple"
        suffix=linux-x86_64.tar.gz
        input="target/$triple/release/anon-desktop-signer"
        ;;
esac
check_source

# Normalize permissions, order, ownership and UTC timestamps. Include only
# the executable and known resources, never a directory of developer files.
"$python" -I - "$platform" "$input" "$out" "anon-desktop-signer-$tag-$suffix" "$commit" "$version" <<'PY'
from pathlib import Path
import gzip, hashlib, os, plistlib, sys, tarfile, tempfile, time, zipfile

platform, source, out, name, commit, version = sys.argv[1:]
source, out = Path(source), Path(out)
epoch = int(os.environ["SOURCE_DATE_EPOCH"])
if platform == "macos":
    binary = source / "Contents/MacOS/anon-desktop-signer"
    info = source / "Contents/Info.plist"
    if source.name != "Anon Desktop Signer.app" or plistlib.loads(info.read_bytes()).get("CFBundleShortVersionString") != version:
        sys.exit("Unexpected Mac application or version.")
    files = [binary, info, source / "Contents/Resources/AnonDesktopSigner.icns",
             source / "Contents/_CodeSignature/CodeResources"]
else:
    binary = source
    files = [source]
    if platform == "linux":
        files.append(Path("assets/icon/AnonDesktopSigner.png"))
notices = [Path("THIRD-PARTY-NOTICES.txt"), Path("RUST-NOTICES.txt"), Path("RIGHTS.txt")]
files.extend(notices)
if any(f.is_symlink() or not f.is_file() or not f.stat().st_size for f in files):
    sys.exit("Missing or invalid release payload.")

out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=out) as stage:
    archive = Path(stage) / name
    if platform == "linux":
        with archive.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=epoch) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for f in files:
                member = tarfile.TarInfo(f.name)
                member.size = f.stat().st_size
                member.mode = 0o755 if f == binary else 0o644
                member.mtime = epoch
                with f.open("rb") as stream:
                    tar.addfile(member, stream)
    else:
        with zipfile.ZipFile(archive, "w") as z:
            for f in files:
                path = f.name if f in notices else f.relative_to(source.parent).as_posix()
                member = zipfile.ZipInfo(path, time.gmtime(max(epoch, 315532800))[:6])
                member.create_system = 3
                member.external_attr = (0o100755 if f == binary else 0o100644) << 16
                z.writestr(member, f.read_bytes(), zipfile.ZIP_DEFLATED, compresslevel=9)

    with archive.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    checksum = archive.with_name(name + ".sha256")
    revision = archive.with_name(name + ".commit")
    checksum.write_bytes(f"{digest}  {name}\n".encode("ascii"))
    # Even if copied into release-assets, a preview must fail assembly.
    revision.write_bytes((("preview-" if out.name == "release-preview" else "") + commit + "\n").encode("ascii"))
    for path in (archive, checksum, revision):
        path.replace(out / path.name)
    print(f"{out / name}  {digest}")
PY
