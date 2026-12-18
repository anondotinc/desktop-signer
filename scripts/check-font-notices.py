"""Verify embedded font notices offline using the Cargo cache. Pass --write to regenerate."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import struct
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
NOTICES = ROOT / "THIRD-PARTY-NOTICES.txt"
GEIST = ("Geist-Regular.ttf", "Geist-Medium.ttf", "Geist-SemiBold.ttf", "GeistMono-Regular.ttf")
FALLBACKS = (
    ("Hack", "Hack-Regular.ttf", "Hack-Regular.txt"),
    ("Noto Emoji", "NotoEmoji-Regular.ttf", "OFL.txt"),
    ("Ubuntu Light", "Ubuntu-Light.ttf", "UFL.txt"),
    ("Emoji Icon Font", "emoji-icon-font.ttf", "emoji-icon-font-mit-license.txt"),
)


def fallback_files(root):
    with (root / "Cargo.lock").open("rb") as lock:
        packages = [p for p in tomllib.load(lock)["package"] if p["name"] == "epaint_default_fonts"]
    if len(packages) != 1 or "checksum" not in packages[0]:
        raise ValueError("Review the source of egui's default fonts in Cargo.lock.")
    package = packages[0]
    name = f"epaint_default_fonts-{package['version']}"
    cache = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo") / "registry/cache"
    for candidate in cache.glob(f"*/{name}.crate"):
        data = candidate.read_bytes()
        if hashlib.sha256(data).hexdigest() != package["checksum"]:
            continue
        # Read only the font files and licenses from the exact locked package.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            files = {Path(m.name).name: archive.extractfile(m).read()
                     for m in archive if m.isfile() and m.name.startswith(f"{name}/fonts/")}
        return package["version"], files
    raise ValueError(f"Missing verified {name}.crate. Run cargo fetch --locked first.")


def copyright_line(font):
    """Read English copyright (name ID 0) from the TrueType name table."""
    count = struct.unpack_from(">H", font, 4)[0]
    for tag, _, offset, size in struct.iter_unpack(">4sIII", font[12:12 + 16 * count]):
        if tag != b"name":
            continue
        table = font[offset:offset + size]
        _, records, strings = struct.unpack_from(">3H", table)
        for platform, _, lang, key, length, start in struct.iter_unpack(">6H", table[6:6 + 12 * records]):
            if (platform, lang, key) == (3, 0x409, 0):
                pos = strings + start
                line = table[pos:pos + length].decode("utf-16-be")
                if len(table[pos:pos + length]) == length and line.strip():
                    return line
    raise ValueError("Expected a copyright notice in the embedded font.")


def generate(root):
    local = root / "assets/fonts"
    version, files = fallback_files(root)
    if {p.name for p in local.glob("*.ttf")} != set(GEIST) or (
        {name for name in files if name.endswith(".ttf")} != {name for _, name, _ in FALLBACKS}
    ):
        raise ValueError("The embedded font inventory changed. Review the licenses before regenerating.")

    # Keep the exact notices, including the distinct project URL in Geist Mono.
    geist = (local / "OFL.txt").read_text(encoding="utf-8")
    owners = [copyright_line((local / name).read_bytes()) for name in GEIST]
    if any(owner not in geist.splitlines() for owner in owners[:3]):
        raise ValueError("Check the copyright notice for each Geist font in assets/fonts/OFL.txt.")
    sections = [
        "Anon Desktop Signer\nThird-party notices for embedded fonts\n"
        "======================================\n\n"
        "The signer uses Geist and Geist Mono for text and values. It includes\n"
        "four fallback fonts from egui for additional characters and symbols.\n"
        f"https://crates.io/crates/epaint_default_fonts/{version}",
        "1. Geist and Geist Mono\n-----------------------\n"
        "The SIL Open Font License below applies to all four files.\n\n"
        f"{GEIST[3]}\n{owners[3]}\n\n"
        f"{', '.join(GEIST[:3])}\n{geist}",
    ]
    for i, (family, font, license_file) in enumerate(FALLBACKS, 2):
        heading = f"{i}. {family}"
        text = files[license_file].decode("utf-8")
        # The icon font has no name ID 0. Its MIT file supplies the copyright.
        if font != "emoji-icon-font.ttf":
            text = copyright_line(files[font]) + "\n\n" + text
        sections.append(f"{heading}\n{'-' * len(heading)}\n{font}\n\n{text}")
    return "\n\n".join(s.rstrip("\n") for s in sections).encode("utf-8") + b"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace the generated notices")
    args = parser.parse_args()
    try:
        content = generate(ROOT)
        if args.write:
            NOTICES.write_bytes(content)
        elif NOTICES.read_bytes() != content:
            parser.error("Font notices differ. Review changes and run this check with --write.")
    except (OSError, KeyError, ValueError, struct.error, tarfile.TarError) as exc:
        parser.error(str(exc))
    print("Embedded font notices generated." if args.write else "Embedded font notices verified.")
