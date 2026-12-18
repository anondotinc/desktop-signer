"""Validate one Mac CI artifact offline, or explicitly sign and submit it to Apple."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSEMBLER = runpy.run_path(str(ROOT / "scripts/assemble-release.py"))
SUFFIX = "macos-universal.zip"
BUNDLE_ID = "inc.anon.signer.dev"
UNSTAPLED = ASSEMBLER["ARCHIVES"][SUFFIX]
BINARY, INFO, ICON, SEAL = UNSTAPLED
APP = Path(BINARY).parts[0]
PROFILE = ASSEMBLER["MAC"] + "embedded.provisionprofile"
SIGNED = [*UNSTAPLED, PROFILE]
TICKET = ASSEMBLER["MAC"] + "CodeResources"
NOTICES = ASSEMBLER["NOTICES"]
ARCHES = ["arm64", "x86_64"]
DEVICE_OK = b"Protected Mac Keychain verified. No fingerprint was requested."


def check(condition, message):
    if not condition:
        raise ValueError(message)


def command(*args):
    # Never echo arguments, native tool output, or profile/identity labels.
    try:
        timeout = 20 if args[-1] == "--check-touch-id" else None
        result = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("Protected Keychain check timed out.") from None
    except OSError:
        raise ValueError(f"Cannot run {Path(args[0]).name}.") from None
    tool = args[1] if args[0] == "/usr/bin/xcrun" else Path(args[0]).name
    if result.returncode and tool == "xcodebuild":
        output = (result.stdout + result.stderr).lower()
        if args[1] == "-exportNotarizedApp":
            if b"pending" in output or b"in progress" in output or b"not yet" in output:
                raise ValueError("Apple is still processing this archive. Retry only --xcode finish.")
            raise ValueError("Xcode could not export the notarized app. Check the archive status in Xcode.")
        if b"no accounts" in output or b"sign in" in output or b"session has expired" in output:
            raise ValueError("Check the account for the signing team in Xcode Settings.")
        raise ValueError("Xcode export failed. Inspect the local archive and submission status in Xcode.")
    check(result.returncode == 0, f"{tool} failed. Check the local release configuration.")
    return result.stdout, result.stderr


def check_source(args, run):
    git = ["/usr/bin/git", "--no-optional-locks", "-C"]
    check(run(*git, args.source_root, "rev-parse", "--verify", "HEAD")[0].strip() == args.commit.encode(),
          "Checked-out commit differs from the approved CI commit.")
    check(not run(*git, args.source_root, "status", "--porcelain", "--untracked-files=normal")[0],
          "Use a clean checkout of the approved commit.")
    if args.source_root != ROOT:
        check(not run(*git, ROOT, "status", "--porcelain", "--untracked-files=normal")[0],
              "Use a clean release tooling checkout.")
        for name in ("Cargo.toml", "macos/Info.plist", "assets/icon/AnonDesktopSigner.icns", *NOTICES):
            check((args.source_root / name).read_bytes() == (ROOT / name).read_bytes(),
                  "Release tooling and source disagree about package metadata or notices.")


def payload(path, *, notarized, sha=None):
    """Read only the fixed files, even if a downloaded ZIP contains unusual paths."""
    check(path.is_file() and not path.is_symlink(), "Expected a regular Mac archive.")
    # Freeze the bytes before hashing. Extract only from this approved snapshot.
    limit = 256 * 1024 * 1024
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    check(len(data) <= limit, "Oversized Mac archive.")
    if sha is not None:
        check(hashlib.sha256(data).hexdigest() == sha, "Archive differs from the approved CI hash.")
    ASSEMBLER["check_payload"](path, SUFFIX, notarized=notarized)
    names = (SIGNED + [TICKET] if notarized else UNSTAPLED) + NOTICES
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        check(archive.namelist() == names and sum(i.file_size for i in archive.infolist()) <= limit,
              "Unexpected Mac package contents.")
        files = {name: archive.read(name) for name in names}
        date = archive.getinfo(BINARY).date_time
    for name, source in [(INFO, "macos/Info.plist"), (ICON, "assets/icon/AnonDesktopSigner.icns"),
                         *((name, name) for name in NOTICES)]:
        check(files[name] == (ROOT / source).read_bytes(), f"Mismatch with checkout for {source}.")
    info = plistlib.loads(files[INFO])
    check(info["CFBundleIdentifier"] == BUNDLE_ID and info["CFBundleExecutable"] == Path(BINARY).name,
          "Unexpected bundle identity.")
    return files, date


def extract(files, directory):
    for name, data in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if name == BINARY else 0o644)
    return directory / APP


def package(directory, path, names, date):
    # Preserve build-release.sh's UTC ZIP date, order and Unix permissions.
    with zipfile.ZipFile(path, "x") as archive:
        for name in names:
            source = directory / name
            check(source.is_file() and not source.is_symlink(), "Missing regular Mac package file.")
            member = zipfile.ZipInfo(name, date)
            member.create_system = 3
            member.external_attr = (0o100755 if name == BINARY else 0o100644) << 16
            archive.writestr(member, source.read_bytes(), zipfile.ZIP_DEFLATED, compresslevel=9)


def distribution_profile(path, team_id, run):
    """Derive only this app's private group, never the profile's wildcard grant."""
    check(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1024 * 1024,
          "Expected a regular Developer ID provisioning profile.")
    xml, _ = run("/usr/bin/security", "cms", "-D", "-i", path)
    try:
        profile = plistlib.loads(xml)
    except (ValueError, plistlib.InvalidFileException):
        raise ValueError("Invalid Developer ID provisioning profile.") from None
    check(isinstance(profile, dict) and profile.get("Platform") == ["OSX"]
          and profile.get("TeamIdentifier") == [team_id]
          and profile.get("ProvisionsAllDevices") is True and "ProvisionedDevices" not in profile,
          "Expected a Mac distribution profile for the approved team and all devices.")
    expires = profile.get("ExpirationDate")
    check(isinstance(expires, datetime) and expires.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc),
          "Expected an unexpired provisioning profile.")
    uuid = profile.get("UUID")
    check(isinstance(uuid, str) and re.fullmatch(r"[\da-fA-F]{8}(-[\da-fA-F]{4}){3}-[\da-fA-F]{12}", uuid),
          "Invalid provisioning profile UUID.")
    certificates = profile.get("DeveloperCertificates")
    check(isinstance(certificates, list) and certificates and all(isinstance(c, bytes) and c for c in certificates),
          "Missing profile signing certificates.")
    prefixes = profile.get("ApplicationIdentifierPrefix")
    check(isinstance(prefixes, list) and len(prefixes) == 1 and isinstance(prefixes[0], str)
          and re.fullmatch("[A-Z0-9]{10}", prefixes[0]), "Invalid Mac application prefix.")
    app_id = f"{prefixes[0]}.{BUNDLE_ID}"
    grants = profile.get("Entitlements")
    check(isinstance(grants, dict) and grants.get("com.apple.application-identifier") == app_id
          and grants.get("com.apple.developer.team-identifier") == team_id
          and not grants.get("com.apple.security.get-task-allow") and not grants.get("get-task-allow")
          and grants.get("keychain-access-groups") in ([app_id], [prefixes[0] + ".*"]),
          "Profile does not authorize this app's private Keychain group.")
    rights = {"com.apple.application-identifier": app_id, "com.apple.developer.team-identifier": team_id,
              "keychain-access-groups": [app_id]}
    managed = profile.get("IsXcodeManaged", False)
    check(isinstance(managed, bool), "Invalid profile management type.")
    return uuid, rights, certificates, managed


def verify_app(app, run, team_id=None, identity=None):
    """Require both CI slices to be ad hoc before signing, then verify each signed slice."""
    tool = "/usr/bin/codesign"
    arches = run("/usr/bin/lipo", "-archs", app.parent / BINARY)[0].decode().split()
    check(sorted(arches) == ARCHES, "Expected only arm64 and x86_64.")
    requirements = []
    expected_rights = {}
    if team_id:
        _, expected_rights, certificates, _ = distribution_profile(app.parent / PROFILE, team_id, run)
        # Apple's TN3127 Developer ID Application branch, excluding the App Store.
        requirements = ["-R", f'=anchor apple generic and identifier "{BUNDLE_ID}"'
                        ' and certificate 1[field.1.2.840.113635.100.6.2.6]'
                        ' and certificate leaf[field.1.2.840.113635.100.6.1.13]'
                        f' and certificate leaf[subject.OU] = "{team_id}"']
    run(tool, "--verify", "--strict", "--deep", "--all-architectures", *requirements, app)
    for arch in ARCHES:
        with tempfile.TemporaryDirectory() as temp:
            prefix = Path(temp) / "certificate"
            extract_cert = [f"--extract-certificates={prefix}"] if team_id else []
            entitlements, details = run(tool, "--display", "--architecture", arch, "--verbose=4",
                                        "--entitlements", "-", "--xml", *extract_cert, app)
            if team_id:
                leaf_file = Path(f"{prefix}0")
                check(leaf_file.is_file() and leaf_file.read_bytes() in certificates,
                      "The provisioning profile does not include the signing certificate.")
        try:
            rights = plistlib.loads(entitlements) if entitlements else {}
        except (ValueError, plistlib.InvalidFileException):
            raise ValueError("Invalid app entitlements.") from None
        check(rights == expected_rights, "Unexpected app entitlements.")
        lines = details.decode().splitlines()
        check(f"Identifier={BUNDLE_ID}" in lines, "Unexpected signing identifier.")
        if not team_id:
            check("Signature=adhoc" in lines, "Expected the ad hoc CI app.")
            continue
        leaf = next((line.removeprefix("Authority=") for line in lines if line.startswith("Authority=")), "")
        check(f"TeamIdentifier={team_id}" in lines and valid_identity(leaf, team_id)
              and (identity is None or leaf == identity), "Unapproved Developer ID identity.")
        identity = leaf
        check(any(line.startswith("Timestamp=") and re.search(r"\d", line) for line in lines),
              "Missing secure timestamp.")
        check(any(line.startswith("CodeDirectory ") and "(runtime)" in line for line in lines),
              "Missing hardened runtime.")


def valid_identity(identity, team_id):
    pattern = rf"Developer ID Application: \S.* \({team_id}\)"
    return identity.isprintable() and re.fullmatch(pattern, identity) is not None


def verify_device(app, run):
    """Check both signed slices for the provider, then exercise it on this Mac."""
    binary = app.parent / BINARY
    with tempfile.TemporaryDirectory() as temp:
        for arch in ARCHES:
            thin = Path(temp) / arch
            run("/usr/bin/lipo", "-thin", arch, binary, "-output", thin)
            # The success diagnostic and its isolated service are compiled only
            # for provisioned-macos, never for the ad hoc Secure Enclave helper.
            code = thin.read_bytes()
            check(DEVICE_OK in code and b"inc.anon.signer.device-unlock.check." in code,
                  "Rebuild both Mac slices with provisioned-macos.")
    output, _ = run(binary, "--check-touch-id")
    check(output.strip() == DEVICE_OK, "Protected Keychain check did not pass.")


def verify_notarized(path, team_id, *, run=command, platform=sys.platform, identity=None):
    """Recheck the exact distribution ZIP in isolation before assembly."""
    check(platform == "darwin", "A Mac is required to verify the notarized archive.")
    check(re.fullmatch("[A-Z0-9]{10}", team_id), "Expected an approved Apple team ID.")
    files, _ = payload(Path(path), notarized=True)
    with tempfile.TemporaryDirectory() as directory:
        app = extract(files, Path(directory))
        verify_app(app, run, team_id, identity)
        run("/usr/bin/xcrun", "stapler", "validate", app)
        run("/usr/sbin/spctl", "--assess", "--type", "execute", "--ignore-cache", "--no-cache", app)
        verify_device(app, run)


def verify_export(app, files, args, run, *, stapled=False):
    """Xcode may re-sign. Compare the deployed code to the approved input on both slices."""
    names = SIGNED + ([TICKET] if stapled else [])
    check(app.is_dir() and not app.is_symlink(), "Missing exported app.")
    entries = list(app.rglob("*"))
    for entry in entries:
        check(not entry.is_symlink() and (entry.is_dir() or entry.is_file()),
              "Unexpected Xcode export entry.")
    check({str(p.relative_to(app.parent)) for p in entries if p.is_file()} == set(names),
          "Unexpected files in Xcode export.")
    check((app.parent / PROFILE).read_bytes() == args.profile_bytes, "Xcode changed the provisioning profile.")
    for name in (INFO, ICON):
        check((app.parent / name).read_bytes() == files[name], "Xcode changed app metadata or icon.")
    verify_app(app, run, args.team_id, args.identity)
    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp) / "input"
        source.write_bytes(files[BINARY])
        for arch in ARCHES:
            slices = []
            for index, path in enumerate((source, app.parent / BINARY)):
                copy = Path(temp) / f"{arch}-{index}"
                run("/usr/bin/lipo", "-thin", arch, path, "-output", copy)
                # Normalize signature padding in __LINKEDIT on disposable, individual slices.
                run("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", BUNDLE_ID, copy)
                run("/usr/bin/codesign", "--remove-signature", copy)
                slices.append(copy.read_bytes())
            check(slices[0] == slices[1], "Xcode changed the executable.")


def xcode_export(args, files, target, directory, run):
    """Keep Xcode's submission state in one private archive. Never retry an upload implicitly."""
    state = target / "xcode-notary" / args.tag
    check(not state.parent.is_symlink() and not state.is_symlink(), "Unexpected Xcode state symlink.")
    archive = state / "Signer.xcarchive"
    applications = archive / "Products/Applications"
    receipt = state / "submitted"
    record = state / "input.json"
    metadata_file = archive / "Info.plist"
    metadata_hash = state / "archive.sha256"
    expected = json.dumps(dict(commit=args.commit, sha256=args.sha256, team=args.team_id,
                               profile=hashlib.sha256(args.profile_bytes).hexdigest())).encode()
    tool = "/usr/bin/xcodebuild"
    info = plistlib.loads(files[INFO])
    # Xcode rejects a managed profile under manual signing. For managed exports
    # pin the team and verify the exact profile and identity after each export.
    options = dict(method="developer-id", teamID=args.team_id, manageAppVersionAndBuildNumber=False,
                   uploadSymbols=False, stripSwiftSymbols=False)
    if args.managed:
        options.update(signingStyle="automatic")
    else:
        options.update(signingStyle="manual", signingCertificate=args.identity,
                       provisioningProfiles={BUNDLE_ID: args.profile_uuid})

    def export(destination):
        settings = directory / "options.plist"
        settings.write_bytes(plistlib.dumps(dict(options, destination=destination)))
        # Xcode needs account access for the upload step, even with a local identity.
        # Never request device registration. Staging uses only installed profiles.
        account = ["-allowProvisioningUpdates"] if destination == "upload" else []
        run(tool, "-exportArchive", "-archivePath", archive, "-exportOptionsPlist", settings,
            "-exportPath", directory / destination, *account)

    if args.xcode == "stage":
        check(not state.exists(), "Existing Xcode archive. Preserve it for review.")
        state.parent.mkdir(exist_ok=True)
        state.mkdir(mode=0o700)
        applications.mkdir(parents=True)
        app = extract({name: files[name] for name in UNSTAPLED}, applications)
        sign_app(app, args, run)
        properties = dict(ApplicationPath=f"Applications/{APP}", Architectures=ARCHES,
                          SigningIdentity=args.identity, Team=args.team_id,
                          **{key: info[key] for key in ("CFBundleIdentifier", "CFBundleShortVersionString",
                                                       "CFBundleVersion")})
        name = "Anon Desktop Signer"
        metadata = dict(ArchiveVersion=2, Name=name, SchemeName=name, ApplicationProperties=properties,
                        CreationDate=datetime.now(timezone.utc).replace(tzinfo=None))
        metadata_file.write_bytes(plistlib.dumps(metadata))
        export("export")
        verify_export(directory / "export" / APP, files, args, run)
        verify_device(directory / "export" / APP, run)
        check_source(args, run)
        metadata_hash.write_bytes(hashlib.sha256(metadata_file.read_bytes()).digest())
        record.write_bytes(expected)
        return "Verified the local Xcode export. Nothing submitted. Use --xcode submit after approval."

    check(record.is_file() and not record.is_symlink() and record.read_bytes() == expected
          and archive.is_dir() and not archive.is_symlink(), "No matching staged Xcode export.")
    if args.xcode == "submit":
        check(not receipt.exists() and not receipt.is_symlink(), "Already submitted. Use --xcode finish.")
        marker = state / "upload-started"
        check(not marker.exists() and not marker.is_symlink(), "Prior upload attempt. Check Xcode before retrying.")
        allowed = {"Info.plist", *("Products/Applications/" + name for name in SIGNED)}
        for path in archive.rglob("*"):
            check(not path.is_symlink() and (path.is_dir() or
                  (path.is_file() and str(path.relative_to(archive)) in allowed)),
                  "Unexpected archive contents.")
        check(metadata_file.is_file() and metadata_hash.is_file() and not metadata_hash.is_symlink()
              and hashlib.sha256(metadata_file.read_bytes()).digest() == metadata_hash.read_bytes(),
              "Xcode archive metadata changed after staging.")
        verify_export(applications / APP, files, args, run)
        check_source(args, run)
        marker.touch(exist_ok=False)
        export("upload")
        receipt.touch(exist_ok=False)
        return "Submitted to Apple. Use --xcode finish to retrieve and verify the notarized app."

    check(receipt.is_file() and not receipt.is_symlink(), "No successful Xcode submission recorded.")
    run(tool, "-exportNotarizedApp", "-archivePath", archive, "-exportPath", directory / "notarized",
        "-allowProvisioningUpdates")
    app = directory / "notarized" / APP
    verify_export(app, files, args, run, stapled=True)
    for name in [*SIGNED, TICKET]:
        (directory / name).write_bytes((app.parent / name).read_bytes())
    return None


def sign_app(app, args, run):
    verify_app(app, run)
    check_source(args, run)
    profile = app.parent / PROFILE
    profile.write_bytes(args.profile_bytes)
    with tempfile.TemporaryDirectory() as temp:
        entitlements = Path(temp) / "Signer.entitlements"
        entitlements.write_bytes(plistlib.dumps(args.rights))
        run("/usr/bin/codesign", "--force", "--sign", args.identity, "--timestamp",
            "--options", "runtime", "--entitlements", entitlements, app)
    verify_app(app, run, args.team_id, args.identity)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Invalid arguments. See --help for usage.")


def prepare(argv, *, run=command, platform=sys.platform):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tag", help="vX.Y.Z matching Cargo.toml")
    parser.add_argument("--commit", required=True, help="approved full Git commit")
    parser.add_argument("--source-root", type=Path, default=ROOT,
                        help="clean checkout that owns the approved CI inputs and output folders")
    parser.add_argument("--sha256", required=True, help="independently approved CI archive digest")
    parser.add_argument("--execute", action="store_true",
                        help="perform the selected operation, including upload for notarytool or Xcode submit")
    parser.add_argument("--identity", help="full Developer ID Application identity including team ID")
    parser.add_argument("--team-id", help="approved ten-character Apple team ID")
    parser.add_argument("--provisioning-profile", type=Path, help="Mac Developer ID provisioning profile file")
    method = parser.add_mutually_exclusive_group()
    method.add_argument("--keychain-profile", help="approved notarytool Keychain profile label only")
    method.add_argument("--xcode", choices=("stage", "submit", "finish"),
                        help="use Xcode's signed-in account, one explicit step at a time")
    args = parser.parse_args(argv)
    args.source_root = args.source_root.resolve(strict=True)
    if args.execute or args.xcode or args.provisioning_profile or any(x is not None for x in (args.team_id, args.identity, args.keychain_profile)):
        check(re.fullmatch("[A-Z0-9]{10}", args.team_id or "")
              and valid_identity(args.identity or "", args.team_id),
              "Supply the approved team ID and matching full Developer ID Application identity.")
        check(args.provisioning_profile is not None, "Supply a Developer ID provisioning profile.")
        if not args.xcode:
            label = args.keychain_profile or ""
            check(label.strip() and label.isprintable() and not label.startswith("-"),
                  "Supply the approved notarytool Keychain profile label.")
    check(not args.execute or platform == "darwin", "Execution requires macOS.")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag) and args.tag == "v" + version,
          "Expected the release tag for Cargo.toml.")
    check(re.fullmatch("[0-9a-f]{40}", args.commit) and re.fullmatch("[0-9a-f]{64}", args.sha256),
          "Supply the full commit and SHA-256 in lowercase hex.")
    check_source(args, run)
    name = f"anon-desktop-signer-{args.tag}-{SUFFIX}"
    target = args.source_root / "target"
    source = target / "release-assets"
    dest = target / "notarized" / args.tag
    check(not any(p.is_symlink() for p in (target, source, dest.parent, dest)),
          "Unexpected release directory symlink.")
    check(not dest.exists(), "Notarized destination already exists. Preserve it for review.")
    for suffix, value in [(".commit", args.commit), (".sha256", f"{args.sha256}  {name}")]:
        sidecar = source / (name + suffix)
        expected = (value + "\n").encode()
        check(sidecar.is_file() and not sidecar.is_symlink()
              and sidecar.stat().st_size == len(expected) and sidecar.read_bytes() == expected,
              f"Missing or mismatched {suffix} sidecar.")
    files, date = payload(source / name, notarized=False, sha=args.sha256)
    check(plistlib.loads(files[INFO])["CFBundleShortVersionString"] == version, "Wrong app version.")
    if not args.execute:
        plan = f"Plan only. Verified {name} against {args.commit} and {args.sha256}.\n"
        if args.xcode:
            return plan + {"stage": "Sign and verify a local Xcode export.",
                           "submit": "Upload the staged Xcode archive to Apple.",
                           "finish": "Retrieve and verify the notarized export."}[args.xcode]
        return (plan + "Execution on macOS would verify both CI signatures, sign, submit to Apple, "
                f"staple and verify before writing {dest.relative_to(args.source_root)}/.")

    dest.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        directory = Path(temp)
        profile = args.provisioning_profile
        check(profile.is_file() and not profile.is_symlink() and 0 < profile.stat().st_size <= 1024 * 1024,
              "Expected a regular Developer ID provisioning profile.")
        # Decode exactly the bytes that will be embedded in the app, even across separate Xcode steps.
        snapshot = directory / "distribution.provisionprofile"
        args.profile_bytes = profile.read_bytes()
        snapshot.write_bytes(args.profile_bytes)
        args.profile_uuid, args.rights, _, args.managed = distribution_profile(snapshot, args.team_id, run)
        app = extract(files, directory)
        if args.xcode:
            result = xcode_export(args, files, target, directory, run)
            if result:
                return result
        else:
            sign_app(app, args, run)
            verify_device(app, run)
            submission = directory / "submission.zip"
            package(directory, submission, SIGNED, date)
            check_source(args, run)
            response, _ = run("/usr/bin/xcrun", "notarytool", "submit", submission,
                              "--keychain-profile", args.keychain_profile, "--wait",
                              "--output-format", "json", "--no-progress")
            try:
                accepted = json.loads(response).get("status") == "Accepted"
            except (ValueError, AttributeError):
                accepted = False
            check(accepted, "Apple did not report an accepted submission.")
            run("/usr/bin/xcrun", "stapler", "staple", app)

        stage = directory / args.tag
        stage.mkdir()
        archive = stage / name
        package(directory, archive, SIGNED + [TICKET] + NOTICES, date)
        verify_notarized(archive, args.team_id, run=run, platform=platform, identity=args.identity)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (stage / (name + ".sha256")).write_bytes(f"{digest}  {name}\n".encode())
        (stage / (name + ".commit")).write_bytes(f"{args.commit}\n".encode())
        check_source(args, run)
        check(not dest.exists() and not dest.is_symlink(), "Notarized destination now exists.")
        stage.rename(dest)
    return f"Verified {dest.relative_to(args.source_root) / name}  {digest}"


if __name__ == "__main__":
    try:
        print(prepare(sys.argv[1:]))
    except (OSError, EOFError, zipfile.BadZipFile, KeyError) as exc:
        sys.exit(f"Mac release failed. Check the release files ({type(exc).__name__}).")
    except ValueError as exc:
        sys.exit(f"Mac release failed. {exc}")
