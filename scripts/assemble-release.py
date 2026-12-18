"""Join the three native jobs into one immutable release candidate."""
from pathlib import Path
import argparse
import gzip
import hashlib
import json
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile


MAC = "Anon Desktop Signer.app/Contents/"
NOTICES = ["THIRD-PARTY-NOTICES.txt", "RUST-NOTICES.txt", "RIGHTS.txt"]
ARCHIVES = {
    "macos-universal.zip": [MAC + path for path in (
        "MacOS/anon-desktop-signer", "Info.plist", "Resources/AnonDesktopSigner.icns",
        "_CodeSignature/CodeResources",
    )],
    "windows-x86_64.zip": ["anon-desktop-signer.exe"],
    "linux-x86_64.tar.gz": ["anon-desktop-signer", "AnonDesktopSigner.png"],
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_payload(path, suffix, *, notarized=False):
    """Inspect names and file types in place. Never extract a downloaded archive."""
    expected = ARCHIVES[suffix].copy()
    if notarized:
        check(suffix == "macos-universal.zip", "Only the Mac archive may have a notarization ticket.")
        expected.extend([MAC + "embedded.provisionprofile", MAC + "CodeResources"])
    expected.extend(NOTICES)
    expected_text = {name: (Path(__file__).resolve().parents[1] / name).read_bytes() for name in NOTICES}
    modes = [0o755] + [0o644] * (len(expected) - 1)
    error = f"Unexpected payload in {path.name}."
    limit = 256 * 1024 * 1024
    check(path.stat().st_size <= limit, error)
    if suffix.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            check(archive.namelist() == expected, error)
            check(all(i.external_attr >> 16 == stat.S_IFREG | mode and 0 < i.file_size <= limit
                      and i.compress_type == zipfile.ZIP_DEFLATED and not i.flag_bits & 1
                      for i, mode in zip(archive.infolist(), modes)), error)
            check(sum(i.file_size for i in archive.infolist()) <= limit and archive.testzip() is None, error)
            for name, text in expected_text.items():
                check(archive.getinfo(name).file_size == len(text) and archive.read(name) == text,
                      f"Unexpected {name} in {path.name}.")
    else:
        # Bound decompression and read through the gzip checksum. Tar readers
        # can otherwise stop at the last member without reaching the trailer.
        with gzip.open(path, "rb") as stream:
            total = 0
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                check(total <= limit, error)
        with tarfile.open(path, "r:gz") as archive:
            check(archive.getnames() == expected, error)
            check(all(i.isfile() and i.size > 0 and i.mode == mode
                      for i, mode in zip(archive.getmembers(), modes)), error)
            for name, text in expected_text.items():
                check(archive.extractfile(name).read() == text, f"Unexpected {name} in {path.name}.")


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def assemble(root, tag, commit, *, notarized_macos=None):
    with (root / "Cargo.toml").open("rb") as file:
        version = tomllib.load(file)["package"]["version"]
    check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) and tag == "v" + version,
          "Expected the release tag for Cargo.toml.")
    check(re.fullmatch("[0-9a-f]{40}", commit), "Missing Git commit.")
    source = root / "target/release-assets"
    use_signed = notarized_macos is not None
    if use_signed:
        check(re.fullmatch("[A-Z0-9]{10}", notarized_macos), "Invalid Apple team ID.")
        check(sys.platform == "darwin", "Verify and assemble the notarized app on macOS.")
    dest = root / ("target/notarized-releases" if use_signed else "target/releases") / tag
    check(source.is_dir() and not source.is_symlink(), "Missing native release jobs.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    assets = []
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        stage = Path(temp) / tag
        stage.mkdir()
        for suffix in ARCHIVES:
            name = f"anon-desktop-signer-{tag}-{suffix}"
            signed = use_signed and suffix == "macos-universal.zip"
            job = root / "target/notarized" / tag if signed else source
            check(job.is_dir() and not job.is_symlink(), f"Missing native job for {name}.")
            archive, revision, checksum = [job / (name + s) for s in ("", ".commit", ".sha256")]
            for path in (archive, revision, checksum):
                check(path.is_file() and not path.is_symlink(), f"Missing regular file {path.name}.")
            check(revision.read_bytes() == f"{commit}\n".encode(), f"Wrong commit or preview for {name}.")
            copy = stage / name
            shutil.copyfile(archive, copy)
            sha = digest(copy)
            check(checksum.read_bytes() == f"{sha}  {name}\n".encode(), f"Checksum mismatch for {name}.")
            if signed:
                verify = runpy.run_path(str(Path(__file__).with_name("notarize-macos.py")))["verify_notarized"]
                verify(copy, notarized_macos)
            else:
                check_payload(copy, suffix)
            assets.append(dict(name=name, size=copy.stat().st_size, sha256=sha))
        manifest = dict(tag=tag, version=version, commit=commit, prerelease=False,
                        macos_notarized=use_signed, macos_device_unlock=use_signed, assets=assets)
        metadata = stage / "release.json"
        metadata.write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
        sums = [f"{a['sha256']}  {a['name']}\n" for a in assets]
        sums.append(f"{digest(metadata)}  release.json\n")
        (stage / "SHA256SUMS").write_bytes("".join(sums).encode("ascii"))
        if dest.exists() or dest.is_symlink():
            check(dest.is_dir() and not dest.is_symlink()
                  and sorted(p.name for p in dest.iterdir()) == sorted(p.name for p in stage.iterdir())
                  and all(p.is_file() and not p.is_symlink() and digest(p) == digest(stage / p.name)
                          for p in dest.iterdir()), "Existing candidate differs. Preserve it for review.")
        else:
            stage.rename(dest)
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="checkout containing the release inputs and output folders")
    parser.add_argument("--notarized-macos", metavar="TEAM_ID", help="verify a separately notarized Mac build")
    args = parser.parse_args()
    root = args.source_root.resolve(strict=True)
    commit = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=root, text=True).strip()
    try:
        print(assemble(root, args.tag, commit, notarized_macos=args.notarized_macos))
    except (ValueError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Assembly failed. {error}")
