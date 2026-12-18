"""Build the offline Rust notices. Run cargo fetch --locked once, then use --check or --write."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import textwrap
import tomllib
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "RUST-NOTICES.txt"
CACHE = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo") / "registry/cache"
TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
)
LOCAL = {"anon-desktop-signer", "anon-railgun"}
LEGAL = re.compile(r"^(?:licen[cs]e|unlicense|copying|copyright|notice|authors)(?:$|[.-])", re.I)

# Some crates omit their workspace license. The revision comes from the locked
# archive's .cargo_vcs_info.json. Files with the same name across objc2 revisions
# were byte-identical. Verification never fetches these files from upstream.
REFERENCES = {
    "a71229f8eab05000491982a0e6b4b3e66b3e0c6c": ("DoumanAsh/clipboard-win", ("LICENSE",)),
    "5a796b5f8d20776729599a0635470551f205319e": ("Lightprotocol/light-poseidon", ("LICENSE",)),
    "8271551172eb6fa4cba47369aedd93790c623df9": ("aclysma/profiling", ("LICENSE-APACHE", "LICENSE-MIT")),
    "be3f8050d63d92a4c9f206d5a083ec538f9c6d58": ("alloy-rs/ruint", ("LICENSE",)),
    "1669e52a7ccfc3489c1b0999b9ed48894a0b3887": ("emilk/egui", ("LICENSE-APACHE", "LICENSE-MIT")),
    "4fc083f1c6d6784577e38b0ee8dbd344481e2fd2": ("madsmtm/objc2", ("LICENSE.txt",)),
    "5237cbf081d04ef75a1f6a207b4018e7c1ae7438": ("madsmtm/objc2", ("LICENSE.txt",)),
    "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b": ("madsmtm/objc2", ("LICENSE.md",)),
    "8852b424193ca41602281b3d7540d7c8ed51e49a": ("madsmtm/objc2", ("LICENSE.md",)),
    "8d214f5477365ffcbcbb7de058c86ed9a518efb7": ("madsmtm/objc2", ("LICENSE.md",)),
    "b4167b582b2f75f9a1be75495c41b765344fd03c": ("madsmtm/objc2", ("LICENSE.md",)),
    "d7d2fa23ceaa5e6096c923b081040e5d81b3b9df": ("madsmtm/objc2", ("LICENSE.md",)),
    "e282618be4c3a3b9542957e0c8540e9588472ce8": ("madsmtm/objc2", ("LICENSE.txt",)),
    "86676b08e89cb99fdff0c882453ad0746dd070cf": ("paritytech/parity-common", ("LICENSE-APACHE2", "LICENSE-MIT")),
}
HASHES = {
    "clipboard-win-LICENSE.txt": "c9bff75738922193e67fa726fa225535870d2aa1059f91452c411736284ad566",
    "egui-LICENSE-APACHE.txt": "8173d5c29b4f956d532781d2b86e4e30f83e6b7878dce18c919451d6ba707c90",
    "egui-LICENSE-MIT.txt": "95ca92f5f8ea5231f1580b3a2a799e8260af3114b900e1def5355a7f44bcf60c",
    "light-poseidon-LICENSE.txt": "0680188788d40a9a950c4f5a7cafe43520f504b5d4e0b681af263dcc6d356b57",
    "objc2-LICENSE.md": "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54",
    "objc2-LICENSE.txt": "e353f37b12aefbb9f9b29490e837cfee05d9bda70804b3562839a3285c1df1e5",
    "parity-common-LICENSE-APACHE2.txt": "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2",
    "parity-common-LICENSE-MIT.txt": "4fd70c448a560ab3226168373907c277e610a6cc21f8d618decee144421070ca",
    "profiling-LICENSE-APACHE.txt": "10d30a673cd5e9349bdc02aeb48f14b3386d27d0da32df8f0a555d4aa16aa551",
    "profiling-LICENSE-MIT.txt": "c8167fdeeed46d3f244d3f85c5bf998ce889343691c32be2c61a8bc4b5c08333",
    "ruint-LICENSE.txt": "9de1e5b5b50b059e58009b7044705557dd07ec87555bca518bef8b5acc002908",
}

# These texts have no package-specific copyright claim. Reuse them when a
# manifest or workspace declares the license without supplying its terms.
TERMS = {
    "MIT": ("endi 1.1.1", "LICENSE-MIT"),
    "Zlib": ("glow 0.16.0", "LICENSE-ZLIB"),
    "Apache-2.0": ("aead 0.5.2", "LICENSE-APACHE"),
    "CC0-1.0": ("hex-conservative 0.2.3", "LICENSE"),
}


def runtime_packages():
    """Include ordinary libraries beneath proc macros but omit the macros themselves."""
    packages = set()
    for target in TARGETS:
        lines = subprocess.check_output(
            ["cargo", "tree", "--locked", "--offline", "--color", "never",
             "--prefix", "none", "--format", "{p}", "--edges", "normal",
             "-p", "anon-desktop-signer", "--target", target],
            text=True, encoding="utf-8", cwd=ROOT,
        ).splitlines()
        for line in lines:
            match = re.fullmatch(r"([A-Za-z0-9_-]+) v(\S+)(?: .+)?", line)
            if not match:
                raise ValueError(f"Unexpected cargo tree entry on {target}")
            name, version = match.groups()
            if name not in LOCAL and "(proc-macro)" not in line:
                packages.add(f"{name} {version}")
    if not packages:
        raise ValueError("Empty dependency graph")
    return sorted(packages)


def archive_bytes(package):
    key = f"{package['name']}-{package['version']}"
    if package.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
        raise ValueError(f"Review the new package source for {key}")
    for candidate in CACHE.glob(f"*/{key}.crate"):
        data = candidate.read_bytes()
        if sha256(data).hexdigest() == package["checksum"]:
            return data
    raise ValueError(f"Missing verified {key}.crate. Run cargo fetch --locked first.")


def workspace_licenses(manifest, revision):
    repo, paths = REFERENCES[revision]
    if manifest.get("repository", "").split("/tree/")[0] != "https://github.com/" + repo:
        raise ValueError(f"Unexpected repository for {manifest['name']}")
    for path in paths:
        filename = f"{repo.split('/')[-1]}-{path}"
        if not filename.endswith((".txt", ".md")):
            filename += ".txt"
        data = (ROOT / "assets/licenses/rust" / filename).read_bytes()
        if sha256(data).hexdigest() != HASHES[filename]:
            raise ValueError(f"Check the pinned copy of {filename} for {revision}")
        yield f"https://github.com/{repo}/blob/{revision}/{path}", data.decode("utf-8")


# Some otherwise MIT or Apache crates contain separate BSD, W3C and other
# notices inside source files. Retain the entire applicable comment block.
ATTRIBUTION = re.compile(
    r"(?:SPDX-FileCopyrightText:|Copyright\s*(?:\([cC]\)|©|[12]\d{3}|The |by )|"
    r"©\s*[12]\d{3}|Permission is hereby granted, free of charge|"
    r"Redistribution and use in source and binary forms)", re.I,
)
COMMENT = re.compile(
    r"(?ms)^[ \t]*/\*(.*?)\*/|^(?:[ \t]*//(?![!/])[^\n]*\n)+|^(?:[ \t]*//[!/][^\n]*\n)+"
)
PREFIX = re.compile(r"^[ \t]*(?:\*[ \t]?)?(?://[/!]?[ \t]?)?", re.M)


def source_notices(data):
    lower = data.lower()
    if not any(marker in lower for marker in
               (b"copyright", b"\xc2\xa9", b"permission is hereby granted", b"redistribution and use")):
        return
    body = data.decode("utf-8-sig").replace("\r\n", "\n") + "\n"
    if "BEGINNING OF W3C LICENSE" in body:
        start = body.index("// This file contains")
        end = body.index("\n", body.index("END OF W3C SHORT NOTICE"))
        yield PREFIX.sub("", body[start:end])
        body = body[:start] + body[end:]
    for match in COMMENT.finditer(body):
        block = match.group(1) or match.group()
        lines = PREFIX.sub("", block).splitlines()
        claims = [line for line in lines if ATTRIBUTION.search(line)]
        if claims:
            # Inner doc comments often contain whole tutorials beside a credit.
            if block.lstrip().startswith(("//!", "///")):
                yield "\n".join(claims + [line for line in lines if "dual licensed" in line])
            else:
                yield "\n".join(lines)


def collect(package):
    key = f"{package['name']} {package['version']}"
    prefix = f"{package['name']}-{package['version']}/"
    texts = defaultdict(list)
    revision = manifest = None
    has_license = False
    # Never extract arbitrary crate paths into the checkout.
    with tarfile.open(fileobj=io.BytesIO(archive_bytes(package)), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.startswith(prefix):
                continue
            path = member.name[len(prefix):]
            parts = PurePosixPath(path).parts
            if parts[0] in {"tests", "examples", "benches"}:
                continue
            if path == "Cargo.toml":
                manifest = tomllib.loads(archive.extractfile(member).read().decode("utf-8"))["package"]
            elif path == ".cargo_vcs_info.json":
                revision = json.load(archive.extractfile(member))["git"]["sha1"]
            elif ((LEGAL.match(parts[-1]) and not path.endswith(".rs")) or "LICENSES" in parts):
                texts[path].append(archive.extractfile(member).read().decode("utf-8-sig"))
                if len(parts) == 1 and parts[0].lower().startswith(("licen", "unlicense", "copying")):
                    has_license = True
            elif path.endswith(".xml") and package["name"].startswith("wayland-"):
                for node in ET.fromstring(archive.extractfile(member).read()).iter("copyright"):
                    if node.text:
                        texts[path].append(textwrap.dedent(node.text))
            elif path.endswith((".rs", ".c", ".cpp", ".h", ".S", ".s")):
                for text in source_notices(archive.extractfile(member).read()):
                    texts[path].append(text)
            elif path == "README.md" or (path.startswith("data/") and path.endswith(".txt")):
                for line in archive.extractfile(member).read().decode("utf-8").splitlines():
                    if ATTRIBUTION.match(line.lstrip("# ")):
                        texts[path].append(line.lstrip("# "))

    if not manifest or (manifest["name"], manifest["version"]) != (package["name"], package["version"]):
        raise ValueError(f"Unexpected crate metadata in {key}")
    license_id = manifest["license"]
    supplements = []
    if not has_license:
        if key == "bech32 0.9.1" and "THE SOFTWARE." in "".join(texts["src/lib.rs"]):
            pass  # Complete MIT text in the source header.
        elif key in {"dispatch 0.2.0", "bitcoin_hashes 0.14.101"}:
            supplements.append(license_id)
        elif revision in REFERENCES:
            for url, text in workspace_licenses(manifest, revision):
                texts[url].append(text)
            if REFERENCES[revision] == ("madsmtm/objc2", ("LICENSE.md",)):
                supplements.extend(license_id.split(" OR "))
        else:
            raise ValueError(f"Review the missing license text for {key}")
    return license_id, texts, supplements


def record(documents, key, path, entry):
    # Deduplicate only when every non-whitespace token agrees. Keep one
    # original layout and list every package and source that supplied it.
    text = entry.replace("\r\n", "\n").strip("\n")
    normalized = " ".join(text.split())
    if not normalized:
        raise ValueError(f"Empty notice in {key}/{path}")
    if normalized not in documents:
        documents[normalized] = (f"N{len(documents) + 1:03d}", text, defaultdict(set))
    ref, _, sources = documents[normalized]
    sources[key].add(path)
    return ref


def standard_library(documents):
    """Read the notices shipped with rustc, including crates outside the app's Cargo graph."""
    version = tomllib.loads((ROOT / "rust-toolchain.toml").read_text("utf-8"))["toolchain"]["channel"]
    if subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True).split()[1] != version:
        raise ValueError(f"Generate the notices with Rust {version}")
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True)
    docs = Path(sysroot.strip()) / "share/doc/rust"
    html = (docs / "COPYRIGHT-library.html").read_text("utf-8")
    # The pinned HTML body is XML-compatible. Revisit the extraction of its
    # in-tree exceptions, paragraph tails and <details> notices on Rust updates.
    if sha256(html.encode()).hexdigest() != "78c163fcec50e64bfd85fedb850c273595602fafa2b41f30f75d4e410b80ee83":
        raise ValueError(f"Review Rust {version}'s COPYRIGHT-library.html before regenerating")
    body = ET.fromstring(html[html.index("<body>"):html.index("</body>") + 7])
    name = f"Rust {version}"
    rows = [f"{name} standard library", "=" * 28, "Source  share/doc/rust/COPYRIGHT-library.html"]
    for term in ("Apache-2.0", "MIT", "Unicode-3.0", "BSD-2-Clause"):
        path = f"licenses/{term}.txt"
        ref = record(documents, name, path, (docs / path).read_text("utf-8"))
        rows.append(f"{term} terms  {ref}")
    for node in body.iter():
        if node.tag not in {"h2", "h3", "p"}:
            continue
        if node.tag == "h2" and not node.get("id"):
            continue  # Omit the HTML navigation.
        if node.tag == "h3":
            crate = node.text.removeprefix("📦 ")
            rows.extend(["", crate])
        elif node.find("details") is not None:
            refs = []
            for detail in node.findall("details"):
                path = detail.findtext("summary/code")
                text = detail.findtext("pre").rstrip()
                refs.append(record(documents, f"{name} / {crate}", path, text))
            rows.append("Notices  " + ", ".join(refs))
        else:
            if node.tag == "h2" or node.find("b") is None or node.findtext("b") == "File/Directory:":
                rows.append("")
            rows.append(" ".join("".join(node.itertext()).split()))
        if node.tail and node.tail.strip():
            rows.append(node.tail.strip())
    return "\n".join(rows)


def generate():
    lock = (ROOT / "Cargo.lock").read_bytes().replace(b"\r\n", b"\n")
    locked = {}
    for pkg in tomllib.loads(lock.decode("utf-8"))["package"]:
        key = f"{pkg['name']} {pkg['version']}"
        if key in locked:
            raise ValueError(f"Ambiguous package source for {key}")
        locked[key] = pkg
    packages = {key: collect(locked[key]) for key in runtime_packages()}
    documents = {}
    index = []
    for key, (license_id, texts, supplements) in packages.items():
        for term in supplements:
            donor, path = TERMS[term]
            texts[f"{term} terms from {donor}/{path}"] = packages[donor][1][path]
        refs = {record(documents, key, path, entry)
                for path, entries in sorted(texts.items()) for entry in entries}
        if not refs:
            raise ValueError(f"No license for {key}")
        index.append(f"{key} | {license_id} | {', '.join(sorted(refs))}")

    header = f"""Anon Desktop Signer
Third-party Rust dependencies
=============================

The index covers {len(index)} package versions across the following release targets.
{chr(10).join('  ' + t for t in TARGETS)}

The list combines normal Cargo dependencies across targets. A given build
uses a subset. License expressions come from each crate's Cargo.toml and
preserve the alternatives and combinations specified upstream.
The Rust standard library and its dependencies are listed separately.

Each document below lists its sources. Paths are relative to the named
crate archive on crates.io. Links identify licenses supplied in the upstream
workspace. Where a package declares a license without the full text, the
source of the standard terms is named explicitly. File-specific notices,
including those for Wayland protocol definitions, apply to those files.
The JPEG transform in the image crate is based in part on the work of
the Independent JPEG Group.
See THIRD-PARTY-NOTICES.txt for the embedded fonts from epaint_default_fonts.

Generated offline with python3 -I scripts/rust-notices.py --write
Cargo.lock SHA-256 (LF) {sha256(lock).hexdigest()}

Package and version | Declared license | Documents
--------------------------------------------------"""
    sections = [header + "\n" + "\n".join(index), standard_library(documents)]
    for ref, text, sources in documents.values():
        rows = [f"{ref}  " + "=" * 69]
        for key, paths in sources.items():
            rows.append(f"{key}  " + ", ".join(sorted(paths)))
        sections.append("\n".join(rows) + "\n\n" + text)
    return ("\n\n".join(sections) + "\n").encode("utf-8"), len(index), len(documents)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="regenerate the notices")
    mode.add_argument("--check", action="store_true", help="check the notices (default)")
    args = parser.parse_args()
    try:
        content, count, docs = generate()
        if args.write:
            OUTPUT.write_bytes(content)
        elif OUTPUT.read_bytes() != content:
            parser.error("Rust notices differ. Review changes and run this check with --write.")
    except (OSError, KeyError, ValueError, ET.ParseError, tarfile.TarError,
            subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    print(f"Rust notices {'generated' if args.write else 'verified'} for {count} packages ({docs} texts).")
