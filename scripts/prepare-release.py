"""Download and reassemble a reviewed, successful GitHub Actions release build. Read-only on GitHub."""
import argparse
import hashlib
import io
import json
from pathlib import Path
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


ROOT = Path(__file__).resolve().parents[1]
REPO = "anondotinc/desktop-signer"
WORKFLOW = ".github/workflows/desktop.yml"
JOBS = {
    "macos-15": "macos-universal.zip",
    "windows-2025": "windows-x86_64.zip",
    "ubuntu-24.04": "linux-x86_64.tar.gz",
}
LIMIT = 256 * 1024 * 1024
ASSEMBLER = runpy.run_path(str(ROOT / "scripts/assemble-release.py"))


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def github(path):
    # Keep temporary download URLs, errors and credentials out of logs.
    result = subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                             f"repos/{REPO}/actions/{path}"], capture_output=True, timeout=300)
    check(result.returncode == 0, "GitHub download failed. Check the run, artifact retention and gh access.")
    return result.stdout


def inventory(run, tag, commit, get):
    path = f"runs/{run}"
    data = json.loads(get(path))
    check(data["id"] == run and data["path"] == WORKFLOW and data["event"] == "workflow_dispatch"
          and data["repository"]["full_name"] == data["head_repository"]["full_name"] == REPO
          and data["head_sha"] == commit and data["status"] == "completed" and data["conclusion"] == "success",
          "Expected a successful manual Desktop signer workflow on the reviewed commit.")
    result = json.loads(get(path + "/artifacts?per_page=100"))
    expected = {f"signer-native-{job}" for job in JOBS} | {f"signer-{tag}"}
    records = result["artifacts"]
    check(result["total_count"] == len(records) == len(expected)
          and {r["name"] for r in records} == expected, "Unexpected workflow artifacts.")
    for record in records:
        origin = record["workflow_run"]
        check(origin["id"] == run and origin["head_sha"] == commit
              and origin["repository_id"] == origin["head_repository_id"] == data["repository"]["id"]
              and record["expired"] is False and type(record["id"]) is int and record["id"] > 0
              and 0 < record["size_in_bytes"] <= LIMIT and re.fullmatch("sha256:[0-9a-f]{64}", record["digest"]),
              "Expired or unverified workflow artifact.")
    return {r["name"]: r for r in records}


def download(record, expected, dest, get):
    data = get(f"artifacts/{record['id']}/zip")
    check(len(data) == record["size_in_bytes"] and "sha256:" + hashlib.sha256(data).hexdigest() == record["digest"],
          f"GitHub artifact digest mismatch for {record['name']}.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        check(len(members) == len(expected) and {m.filename for m in members} == expected
              and sum(m.file_size for m in members) <= LIMIT, "Unexpected files in GitHub artifact.")
        for member in members:
            # Windows runners can omit Unix mode bits. Create fresh regular files only.
            check(stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG) and not member.is_dir()
                  and member.file_size > 0 and not member.flag_bits & 1, "Invalid GitHub artifact member.")
            with (dest / member.filename).open("xb") as out, archive.open(member) as src:
                shutil.copyfileobj(src, out)


def matching(dest, source):
    if not dest.exists() and not dest.is_symlink():
        return False
    check(dest.is_dir() and not dest.is_symlink() and {p.name for p in dest.iterdir()} == {p.name for p in source.iterdir()}
          and all(p.is_file() and not p.is_symlink() and ASSEMBLER["digest"](p) == ASSEMBLER["digest"](source / p.name)
                  for p in dest.iterdir()), f"Conflicting files at {dest}. Preserve them and use a fresh checkout.")
    return True


def prepare(root, tag, commit, run, get=github):
    version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
    check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) and tag == "v" + version
          and re.fullmatch("[0-9a-f]{40}", commit) and run > 0, "Check the version, full commit SHA and run ID.")
    target = root / "target"
    check(not target.is_symlink() and not (target / "releases").is_symlink(), "Unexpected release path symlink.")
    target.mkdir(exist_ok=True)
    records = inventory(run, tag, commit, get)
    with tempfile.TemporaryDirectory(dir=target) as directory:
        stage = Path(directory)
        native, hosted = stage / "target/release-assets", stage / "hosted"
        native.mkdir(parents=True)
        hosted.mkdir()
        shutil.copyfile(root / "Cargo.toml", stage / "Cargo.toml")
        names = {"SHA256SUMS", "release.json"}
        for job, suffix in JOBS.items():
            name = f"anon-desktop-signer-{tag}-{suffix}"
            download(records["signer-native-" + job], {name, name + ".commit", name + ".sha256"}, native, get)
            names.add(name)
        download(records["signer-" + tag], names, hosted, get)
        candidate = ASSEMBLER["assemble"](stage, tag, commit)
        matching(hosted, candidate)
        subprocess.run(["node", root / "scripts/publish-release.mjs", tag, "--github", "--commit", commit,
                        "--dir", candidate, "--dry-run"], check=True, stdout=subprocess.DEVNULL)
        # Check both destinations before making either visible. Never replace a different build.
        assets, bundle = target / "release-assets", target / "releases" / tag
        have_assets, have_bundle = matching(assets, native), matching(bundle, candidate)
        bundle.parent.mkdir(exist_ok=True)
        if not have_assets:
            native.rename(assets)
        if not have_bundle:
            candidate.rename(bundle)
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tag", help="vX.Y.Z matching Cargo.toml")
    parser.add_argument("--commit", required=True, help="reviewed full Git SHA")
    parser.add_argument("--run", type=int, required=True, help="manual workflow run ID")
    args = parser.parse_args()
    try:
        check(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() == args.commit
              and not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT),
              "Use a clean checkout of the reviewed Git commit.")
        output = prepare(ROOT, args.tag, args.commit, args.run)
        print(f"Verified all four workflow artifacts and reassembled the five release files at {output}")
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Preparation failed. {error}")
