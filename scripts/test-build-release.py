"""Exercise native packaging with synthetic payloads, no compiler or signing."""
import hashlib
import io
import os
from pathlib import Path
import json
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

SCRIPTS = Path(__file__).resolve().parent
TAG = "v0.1.0"
COMMIT = "c" * 40


def stub(path, script):
    path.write_text("#!/bin/sh\nset -eu\n" + script + "\n")
    path.chmod(0o755)


def check_mac_feature(tools):
    # Stop at cargo, before native tools run. Check the real packaging script
    # so a change to the build flags cannot silently drop Device from the ZIP.
    shutil.copy2(SCRIPTS / "package-macos.sh", tools)
    stub(tools / "cargo", 'printf "%s\\n" "$@"\nexit 44')
    env = dict(HOME=str(tools.parent), PATH=f"{tools}:{os.environ['PATH']}", SOURCE_DATE_EPOCH="1700000000")
    for flags, provisioned in (([], False), (["--app-only"], False), (["--release-input"], True)):
        command = ["sh", str(tools / "package-macos.sh"), *flags]
        result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert result.returncode == 44, result.stdout
        args = result.stdout.splitlines()
        assert "aarch64-apple-darwin" in args and "x86_64-apple-darwin" in args
        assert ("--features" in args) == provisioned
        assert ("provisioned-macos" in args) == provisioned
        assert "local-touch-id" not in args
    for variable in ("PROFILE", "IDENTITY", "ENTITLEMENTS"):
        result = subprocess.run(["sh", str(tools / "package-macos.sh"), "--release-input"],
                                env={**env, "ANON_SIGNER_MACOS_" + variable: ""}, capture_output=True)
        assert result.returncode == 1 and b"must be ad hoc" in result.stderr


def check(root):
    tools = root / "scripts"
    tools.mkdir()
    for script in ("build-release.sh", "release-env.sh"):
        shutil.copy2(SCRIPTS / script, tools)
    check_mac_feature(tools)
    (root / "Cargo.toml").write_text('[package]\nversion = "0.1.0"\n')
    notices = ["THIRD-PARTY-NOTICES.txt", "RUST-NOTICES.txt", "RIGHTS.txt"]
    for name in notices:
        shutil.copyfile(SCRIPTS.parent / name, root / name)
    icon = root / "assets/icon/AnonDesktopSigner.png"
    icon.parent.mkdir(parents=True)
    icon.write_bytes(b"test PNG")
    stub(tools / "git", """
case "$1" in
    rev-parse) echo "$COMMIT" ;;
    status) test -z "$DIRTY" || echo modified ;;
    show) echo 1700000000 ;;
    *) exit 45 ;;
esac""")
    stub(tools / "uname", 'if [ "$1" = -s ]; then echo "$HOST_OS"; else echo x86_64; fi')
    stub(tools / "cargo", """
test "$1" = build
test "$3" = --locked
mkdir -p "target/$7/release"
suffix=""
if [ "$HOST_OS" = MINGW64_NT ]; then
    case "$CARGO_ENCODED_RUSTFLAGS" in
        *-Clink-arg=/Brepro*-Ctarget-feature=+crt-static) ;;
        *) exit 46 ;;
    esac
    suffix=".exe"
fi
echo test > "target/$7/release/anon-desktop-signer$suffix"
echo ignored > "target/$7/release/extra-file"
""")
    stub(tools / "package-macos.sh", """
test "$1" = --release-input
app="target/test/Anon Desktop Signer.app"
c="$app/Contents"
mkdir -p "$c/MacOS" "$c/Resources" "$c/_CodeSignature"
echo test > "$c/MacOS/anon-desktop-signer"
echo test > "$c/Resources/AnonDesktopSigner.icns"
echo test > "$c/_CodeSignature/CodeResources"
echo '<plist><dict><key>CFBundleShortVersionString</key><string>0.1.0</string></dict></plist>' > "$c/Info.plist"
echo "$app"
""")

    def run(*args, host="Linux", dirty="", success=True, **extra):
        env = dict(HOME=str(root), PATH=f"{tools}:{os.environ['PATH']}",
                   HOST_OS=host, DIRTY=dirty, COMMIT=COMMIT, **extra)
        result = subprocess.run(["bash", "scripts/build-release.sh", *args], cwd=root,
                                env=env, capture_output=True, text=True, check=False)
        assert (result.returncode == 0) == success, (args, result.stderr)

    run("v0.2.0", success=False)
    run(TAG, "windows", success=False)
    run(TAG, "--unknown", success=False)
    run(TAG, dirty="yes", success=False)
    run(TAG, ANON_SIGNER_MACOS_IDENTITY="", success=False)
    for notice in notices:
        (root / notice).rename(root / "absent")
        run(TAG, success=False)
        (root / "absent").rename(root / notice)
    run(TAG, "--allow-dirty", dirty="yes")
    assert not (root / "target/release-assets").exists()
    assert len(list((root / "target/release-preview").glob("*"))) == 3
    preview = next((root / "target/release-preview").glob("*.commit"))
    assert preview.read_text() == f"preview-{COMMIT}\n"

    for host, platform, suffix in [
        ("Linux", "linux", "linux-x86_64.tar.gz"),
        ("Darwin", "macos", "macos-universal.zip"),
        ("MINGW64_NT", "windows", "windows-x86_64.zip"),
    ]:
        run(TAG, platform, host=host)
        name = f"anon-desktop-signer-{TAG}-{suffix}"
        out = root / "target/release-assets"
        archive = out / name
        data = archive.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        assert (out / (name + ".sha256")).read_bytes() == f"{checksum}  {name}\n".encode()
        assert (out / (name + ".commit")).read_bytes() == f"{COMMIT}\n".encode()
        if platform == "linux":
            with tarfile.open(archive) as tar:
                assert tar.getnames() == ["anon-desktop-signer", icon.name] + notices
                for n in notices:
                    assert tar.extractfile(n).read() == (root / n).read_bytes()
                assert tar.getmembers()[0].mode == 0o755
        else:
            with zipfile.ZipFile(archive) as z:
                assert len(z.namelist()) == (4 if platform == "macos" else 1) + len(notices)
                assert z.namelist()[-len(notices):] == notices
                for n in notices:
                    assert z.read(n) == (root / n).read_bytes()
                binary = z.infolist()[0]
                assert binary.external_attr >> 16 == 0o100755
                assert z.read(binary) == b"test\n"
        run(TAG, host=host)
        assert archive.read_bytes() == data

    # Use the actual assembler and dry-run publisher, with no network or
    # credentials. No fixture can leave this temporary directory.
    assemble = runpy.run_path(str(SCRIPTS / "assemble-release.py"))["assemble"]
    def reject():
        try:
            assemble(root, TAG, COMMIT)
        except ValueError:
            return
        raise AssertionError("Invalid release input accepted")

    # A fresh checksum cannot make an unusable package safe to stage.
    mac = next(out.glob("*-macos-universal.zip"))
    original = mac.read_bytes()
    sidecar = mac.with_name(mac.name + ".sha256")
    def replace_mac(payload):
        mac.write_bytes(payload)
        sidecar.write_text(f"{hashlib.sha256(payload).hexdigest()}  {mac.name}\n")

    # Forging a fresh checksum cannot authorize modified notices or an unverified ticket.
    for change in (*notices, "CodeResources", "embedded.provisionprofile"):
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(original)) as source, zipfile.ZipFile(output, "w") as changed:
            directory = source.start_dir
            for member in source.infolist():
                if member.filename == notices[0] and change not in notices:
                    extra = zipfile.ZipInfo("Anon Desktop Signer.app/Contents/" + change)
                    extra.external_attr = 0o100644 << 16
                    changed.writestr(extra, b"test", zipfile.ZIP_DEFLATED)
                payload = source.read(member)
                if member.filename == change:
                    payload += b"changed"
                changed.writestr(member, payload)
        replace_mac(output.getvalue())
        reject()
    try:
        assemble(root, TAG, COMMIT, notarized_macos="bad")
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid Apple team accepted")

    broken = bytearray(original)
    broken[directory + 16] ^= 1  # CRC in the first central directory entry
    replace_mac(broken)
    reject()
    broken = bytearray(original)
    broken[directory + 40:directory + 42] = (0o100644).to_bytes(2, "little")
    replace_mac(broken)
    reject()
    replace_mac(original)
    revision = out / (name + ".commit")
    revision.write_bytes(preview.read_bytes())
    reject()
    revision.write_text("b" * 40 + "\n")
    reject()
    revision.write_text(COMMIT + "\n")
    archive.write_bytes(b"changed")
    reject()
    archive.write_bytes(data)
    archive.rename(out / "missing")
    reject()
    (out / "missing").rename(archive)
    release = assemble(root, TAG, COMMIT)
    assert release == assemble(root, TAG, COMMIT)
    manifest = json.loads((release / "release.json").read_bytes())
    assert manifest["commit"] == COMMIT and manifest["prerelease"] is False
    assert manifest["macos_notarized"] is False and manifest["macos_device_unlock"] is False
    assert len(manifest["assets"]) == 3
    result = subprocess.check_output(
        ["node", str(SCRIPTS / "publish-release.mjs"), TAG, "--dir", str(release)],
        env={"PATH": os.environ["PATH"]}, text=True)
    plan = json.loads(result)
    assert plan["mode"] == "dry-run" and len(plan["files"]) == 5
    (release / "SHA256SUMS").write_text("conflict")
    reject()
    assert (release / "SHA256SUMS").read_text() == "conflict"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="signer packaging ") as directory:
        check(Path(directory))
    print("Native packaging, repeatability, assembly and offline publisher checks passed.")
