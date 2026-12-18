"""Offline release checks. Never run even a read-only host signing tool."""
from datetime import datetime
import hashlib
from pathlib import Path
import plistlib
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

TAG = "v0.1.0"
COMMIT = "c" * 40
TEAM = "A1BC234DEF"
IDENTITY = f"Developer ID Application: Example Org ({TEAM})"
PROFILE = "fixture profile"
SIGN = ["--identity", IDENTITY, "--team-id", TEAM, "--keychain-profile", PROFILE]
UUID = "9fabf521-66a8-4d1d-9760-1afac83da118"
BUNDLE = "inc.anon.signer.dev"
APP_ID = f"{TEAM}.{BUNDLE}"
RIGHTS = {"com.apple.application-identifier": APP_ID, "com.apple.developer.team-identifier": TEAM,
          "keychain-access-groups": [APP_ID]}
APP = "Anon Desktop Signer.app/Contents/"
EMBEDDED = APP + "embedded.provisionprofile"
BINARY, INFO, ICON, SEAL, TICKET = [APP + relative for relative in (
    "MacOS/anon-desktop-signer", "Info.plist", "Resources/AnonDesktopSigner.icns",
    "_CodeSignature/CodeResources", "CodeResources",
)]
NOTICES = ["THIRD-PARTY-NOTICES.txt", "RUST-NOTICES.txt", "RIGHTS.txt"]
DATE = (2026, 12, 15, 21, 21, 0)


class MacRelease(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("subprocess.run", side_effect=AssertionError("Real command attempted")))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="test Mac signing ")))
        scripts = self.root / "scripts"
        scripts.mkdir()
        for script in ("notarize-macos.py", "assemble-release.py"):
            shutil.copyfile(Path(__file__).with_name(script), scripts / script)
        self.module = runpy.run_path(str(scripts / "notarize-macos.py"))
        self.archive = self.root / "target/release-assets" / f"anon-desktop-signer-{TAG}-macos-universal.zip"
        self.archive.parent.mkdir(parents=True)
        self.dest = self.root / "target/notarized" / TAG
        (self.root / "Cargo.toml").write_text('[package]\nversion = "0.1.0"\n')
        info = plistlib.dumps(dict(CFBundleIdentifier="inc.anon.signer.dev",
                                   CFBundleExecutable="anon-desktop-signer",
                                   CFBundleShortVersionString="0.1.0", CFBundleVersion="1"))
        self.files = {BINARY: b"adhoc", INFO: info, ICON: b"icon", SEAL: b"seal",
                      NOTICES[0]: b"font notices", NOTICES[1]: b"Rust notices",
                      NOTICES[2]: b"Project rights"}
        for name, path in [(INFO, "macos/Info.plist"), (ICON, "assets/icon/AnonDesktopSigner.icns"),
                           *((name, name) for name in NOTICES)]:
            location = self.root / path
            location.parent.mkdir(parents=True, exist_ok=True)
            location.write_bytes(self.files[name])
        self.profile = self.root / "Mac Distribution.provisionprofile"
        self.profile.write_bytes(b"approved profile")
        self.grants = dict(RIGHTS, **{"keychain-access-groups": [f"{TEAM}.*"]})
        self.cms = dict(Platform=["OSX"], DeveloperCertificates=[b"leaf"], TeamIdentifier=[TEAM],
                        ApplicationIdentifierPrefix=[TEAM], ProvisionsAllDevices=True, UUID=UUID,
                        Entitlements=self.grants, ExpirationDate=datetime(2100, 1, 1))
        self.write_archive(self.files)
        self.scenario = None
        self.calls = []

    def write_archive(self, files, binary_mode=0o100755):
        with zipfile.ZipFile(self.archive, "w") as z:
            for name, data in files.items():
                member = zipfile.ZipInfo(name, DATE)
                member.external_attr = (binary_mode if name == BINARY else 0o100644) << 16
                z.writestr(member, data, zipfile.ZIP_DEFLATED)
        self.sha = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.archive.with_suffix(".zip.sha256").write_bytes(f"{self.sha}  {self.archive.name}\n".encode())
        self.archive.with_suffix(".zip.commit").write_bytes(f"{COMMIT}\n".encode())

    def fake(self, tool, *args):
        if args == ("--check-touch-id",):
            self.calls.append("device")
            self.assertEqual(tool.parent.name, "MacOS")
            self.assertEqual(tool.read_bytes(), b"signed")
            self.assertIn("--verify", self.calls)
            if self.scenario == "wrong diagnostic":
                return b"Not verified", b""
            if self.scenario == "device failure":
                raise ValueError("storage unavailable")
            return self.module["DEVICE_OK"] + b"\n", b""
        action = args[1] if tool == "/usr/bin/xcrun" else Path(tool).name
        if action == "codesign":
            action = args[0]
        self.calls.append(action)
        if action == "git":
            if "rev-parse" in args:
                return (b"b" * 40 if self.scenario == "revision" else COMMIT.encode()), b""
            self.assertIn("status", args)
            dirty = self.scenario == "dirty" or self.scenario == "changed" and "--force" in self.calls
            return b"changes" if dirty else b"", b""
        if action == "security":
            self.assertEqual(args[:3], ("cms", "-D", "-i"))
            self.assertEqual(args[-1].read_bytes(), self.profile.read_bytes())
            return plistlib.dumps(self.cms), b""
        if action == "xcodebuild":
            archive = args[args.index("-archivePath") + 1]
            source = archive / "Products/Applications" / "Anon Desktop Signer.app"
            meta = plistlib.loads((archive / "Info.plist").read_bytes())
            self.assertEqual(meta["ApplicationProperties"]["SigningIdentity"], IDENTITY)
            self.assertEqual(meta["ApplicationProperties"]["Team"], TEAM)
            destination = args[args.index("-exportPath") + 1]
            retrieving = args[0] == "-exportNotarizedApp"
            self.assertNotIn("-allowProvisioningDeviceRegistration", args)
            if retrieving:
                self.assertIn("-allowProvisioningUpdates", args)
                self.calls.append("retrieve")
                if self.scenario == "pending":
                    raise ValueError("pending")
            else:
                self.assertEqual(args[0], "-exportArchive")
                options = plistlib.loads(args[args.index("-exportOptionsPlist") + 1].read_bytes())
                self.assertEqual(options["method"], "developer-id")
                self.assertEqual(options["teamID"], TEAM)
                if self.cms.get("IsXcodeManaged"):
                    self.assertEqual(options["signingStyle"], "automatic")
                    self.assertNotIn("signingCertificate", options)
                    self.assertNotIn("provisioningProfiles", options)
                else:
                    self.assertEqual(options["provisioningProfiles"], {BUNDLE: UUID})
                    self.assertEqual(options["signingCertificate"], IDENTITY)
                    self.assertEqual(options["signingStyle"], "manual")
                self.assertFalse(options["manageAppVersionAndBuildNumber"])
                self.assertEqual("-allowProvisioningUpdates" in args, options["destination"] == "upload")
                if options["destination"] == "upload":
                    self.calls.append("upload")
                    if self.scenario == "uncertain upload":
                        raise ValueError("interrupted")
                    return b"", b""
                self.assertEqual(options["destination"], "export")
            shutil.copytree(source, destination / source.name)
            if retrieving and self.scenario != "missing ticket":
                (destination / TICKET).write_bytes(b"ticket")
            if self.scenario == "new file":
                (destination / source.name / "other").touch()
            elif self.scenario == "changed profile":
                (destination / EMBEDDED).write_bytes(b"different")
            elif self.scenario == "changed icon":
                (destination / ICON).write_bytes(b"other")
            elif self.scenario == "changed code":
                (destination / BINARY).write_bytes(b"different")
            return b"", b""
        if action == "lipo" and args[0] == "-thin":
            if args[-1].name in ("arm64", "x86_64"):
                code = self.module["DEVICE_OK"] + b"inc.anon.signer.device-unlock.check."
                if args[1] == "x86_64" and self.scenario == "no provider":
                    code = b"Mac without provisioned-macos"
                args[-1].write_bytes(code)
            else:
                shutil.copyfile(args[2], args[-1])
            return b"", b""
        if action == "--force" and args[args.index("--sign") + 1] == "-":
            self.assertIn("--identifier", args)
            return b"", b""
        if action == "--remove-signature":
            if args[-1].read_bytes() == b"signed":
                args[-1].write_bytes(b"adhoc")
            return b"", b""
        if action == "lipo":
            self.assertEqual(args[0], "-archs")
            return b"arm64" if self.scenario == "thin" else b"x86_64 arm64", b""
        if action == "submit":
            self.assertEqual(args[:2], ("notarytool", "submit"))
            self.assertIn("--wait", args)
            self.assertEqual(args[args.index("--keychain-profile") + 1], PROFILE)
            with zipfile.ZipFile(args[2]) as z:
                self.assertEqual(z.namelist(), [BINARY, INFO, ICON, SEAL, EMBEDDED])
                self.assertEqual(z.read(BINARY), b"signed")
            if self.scenario == "rejected":
                return b'{"status":"Invalid"}', b""
            return (b"bad JSON" if self.scenario == "malformed" else b'{"status":"Accepted"}'), b""
        app = args[-1]
        binary = app.parent / BINARY
        signed = binary.read_bytes() in (b"signed", b"different")
        if self.scenario == action:
            raise ValueError("Simulated failure")
        if action == "--verify":
            self.assertIn("--strict", args)
            self.assertIn("--all-architectures", args)
            if signed:
                requirement = args[args.index("-R") + 1]
                self.assertIn("anchor apple generic", requirement)
                self.assertIn("1.2.840.113635.100.6.1.13", requirement)
                self.assertIn("1.2.840.113635.100.6.2.6", requirement)
                self.assertIn("certificate leaf[subject.OU]", requirement)
        elif action == "--display":
            self.assertIn("--entitlements", args)
            self.assertIn("--xml", args)
            arch = args[args.index("--architecture") + 1]
            self.assertIn(arch, ("arm64", "x86_64"))
            scenario = self.scenario if arch == "x86_64" else None
            lines = "Identifier=inc.anon.signer.dev\n"
            if not signed:
                lines += "Signature=adhoc\n" if scenario != "already signed" else ""
            else:
                prefix, = [x.split("=", 1)[1] for x in args if str(x).startswith("--extract-certificates=")]
                Path(f"{prefix}0").write_bytes(b"wrong" if scenario == "wrong leaf" else b"leaf")
                lines += f"Authority={IDENTITY}\nTeamIdentifier={TEAM}\n"
                if scenario == "identity":
                    lines = lines.replace("Example Org", "Different Org")
                if scenario != "no timestamp":
                    lines += "Timestamp=Dec 15, 2026\n"
                if scenario != "no runtime":
                    lines += "CodeDirectory v=20500 flags=0x10000(runtime) hashes=1000+3\n"
            if signed and "xcodebuild" in self.calls:
                if scenario == "entitlement key":
                    return plistlib.dumps({"com.apple.security.get-task-allow": False}), lines.encode()
                if scenario == "bad entitlement type":
                    return plistlib.dumps([]), lines.encode()
                if scenario == "shared group":
                    return plistlib.dumps({**RIGHTS, "keychain-access-groups": [APP_ID, TEAM + ".extra"]}), lines.encode()
                if scenario == "empty rights":
                    return plistlib.dumps({}), lines.encode()
            entitlements = scenario == ("signed rights" if signed else "CI rights")
            if entitlements:
                return b"entitlements", lines.encode()
            return (plistlib.dumps(RIGHTS) if signed else b""), lines.encode()
        elif action == "--force":
            self.signing_path = app
            self.assertFalse(signed)
            self.assertEqual(args[args.index("--sign") + 1], IDENTITY)
            self.assertEqual(args[args.index("--options") + 1], "runtime")
            self.assertIn("--timestamp", args)
            self.assertEqual(plistlib.loads(args[args.index("--entitlements") + 1].read_bytes()), RIGHTS)
            self.assertEqual((app.parent / EMBEDDED).read_bytes(), self.profile.read_bytes())
            binary.write_bytes(b"signed")
        elif action == "staple":
            self.assertTrue(signed)
            if self.scenario != "missing ticket":
                (app.parent / TICKET).write_bytes(b"ticket")
        elif action in ("validate", "spctl"):
            self.assertTrue(signed)
            self.assertNotEqual(app, self.signing_path)
            self.assertEqual((app.parent / TICKET).read_bytes(), b"ticket")
            if self.scenario == "concurrent" and action == "spctl":
                self.dest.mkdir()
                (self.dest / "existing").write_bytes(b"preserve")
        else:
            self.fail("Unexpected command")
        return b"", b""

    def prepare(self, *extra, platform="darwin", with_profile=True):
        if with_profile and "--identity" in extra:
            extra = [*extra, "--provisioning-profile", str(self.profile)]
        return self.module["prepare"]([TAG, "--commit", COMMIT, "--sha256", self.sha, *extra],
                                      run=self.fake, platform=platform)

    def execute(self):
        return self.prepare("--execute", *SIGN)

    def xcode(self, step, *, execute=True):
        return self.prepare(*SIGN[:4], "--xcode", step, *(["--execute"] if execute else []))

    def test_xcode_managed_profile(self):
        self.cms["IsXcodeManaged"] = True
        for step in ("stage", "submit", "finish"):
            self.xcode(step)
        self.assertLess(self.calls.index("device"), self.calls.index("upload"))
        self.assertEqual(self.calls[-1], "git")
        self.assertEqual(self.calls.count("device"), 2)

    def test_xcode_submission_and_retrieval(self):
        for step in ("stage", "submit", "finish"):
            self.assertIn("Plan only.", self.xcode(step, execute=False))
        self.assertEqual(set(self.calls), {"git"})
        for step in ("submit", "finish"):
            with self.assertRaisesRegex(ValueError, "No matching"):
                self.xcode(step)
        with self.assertRaises(ValueError):
            self.prepare("--execute", *SIGN, "--xcode", "submit")
        self.assertIn("Nothing submitted", self.xcode("stage"))
        self.assertNotIn("upload", self.calls)
        with self.assertRaisesRegex(ValueError, "No successful"):
            self.xcode("finish")
        self.assertIn("Submitted to Apple", self.xcode("submit"))
        for step in ("stage", "submit"):
            with self.assertRaises(ValueError):
                self.xcode(step)
        self.scenario = "pending"
        with self.assertRaisesRegex(ValueError, "pending"):
            self.xcode("finish")
        self.assertFalse(self.dest.exists())
        self.scenario = None
        self.assertIn("Verified", self.xcode("finish"))
        self.assertEqual(self.calls.count("upload"), 1)
        self.assertEqual(self.calls.count("retrieve"), 2)
        self.assertNotIn("submit", self.calls)
        self.assertNotIn("staple", self.calls)
        self.assertIn("spctl", self.calls)
        with zipfile.ZipFile(self.dest / self.archive.name) as archive:
            self.assertEqual(archive.namelist(), [BINARY, INFO, ICON, SEAL, EMBEDDED, TICKET, *NOTICES])
            self.assertEqual(archive.read(TICKET), b"ticket")

    def test_xcode_checks_approved_input_and_avoids_duplicate_uploads(self):
        self.xcode("stage")
        state = self.root / "target/xcode-notary" / TAG
        record = state / "input.json"
        saved = record.read_bytes()
        record.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "No matching"):
            self.xcode("submit")
        record.write_bytes(saved)
        self.profile.write_bytes(b"replaced profile")
        with self.assertRaisesRegex(ValueError, "No matching"):
            self.xcode("submit")
        self.profile.write_bytes(b"approved profile")
        archive = state / "Signer.xcarchive"
        extra = archive / "other.txt"
        extra.write_bytes(b"not part of the release")
        with self.assertRaisesRegex(ValueError, "Unexpected archive"):
            self.xcode("submit")
        extra.unlink()
        metadata = archive / "Info.plist"
        original = metadata.read_bytes()
        metadata.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "metadata changed"):
            self.xcode("submit")
        metadata.write_bytes(original)
        self.assertNotIn("upload", self.calls)
        self.scenario = "uncertain upload"
        with self.assertRaisesRegex(ValueError, "interrupted"):
            self.xcode("submit")
        self.scenario = None
        with self.assertRaisesRegex(ValueError, "Prior upload"):
            self.xcode("submit")
        self.assertEqual(self.calls.count("upload"), 1)
        self.assertFalse(self.dest.exists())

    def test_xcode_rejects_changed_exports(self):
        self.xcode("stage")
        self.xcode("submit")
        for scenario in ("new file", "changed icon", "changed code", "entitlement key",
                         "changed profile", "shared group", "empty rights", "bad entitlement type",
                         "missing ticket", "validate", "spctl"):
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                self.scenario = scenario
                self.xcode("finish")
            self.assertFalse(self.dest.exists())
        self.assertEqual(self.calls.count("upload"), 1)

    def test_separate_operator_checkout(self):
        with tempfile.TemporaryDirectory() as other:
            source = Path(other) / "release source"
            shutil.copytree(self.root, source)
            self.assertIn("Verified", self.prepare("--execute", *SIGN, "--source-root", str(source)))
            self.assertFalse(self.dest.exists())
            self.assertTrue((source / "target/notarized" / TAG / self.archive.name).is_file())
            (source / "macos/Info.plist").write_bytes(b"unexpected plist")
            self.calls.clear()
            with self.assertRaisesRegex(ValueError, "metadata or notices"):
                self.prepare("--execute", *SIGN, "--source-root", str(source))
            self.assertNotIn("--force", self.calls)

    def test_plan(self):
        for flags in ([], SIGN):
            plan = self.prepare(*flags, platform="linux")
            self.assertIn("Plan only", plan)
            self.assertNotIn(PROFILE, plan)
            self.assertNotIn(IDENTITY, plan)
        self.assertEqual(set(self.calls), {"git"})
        self.assertFalse(self.dest.parent.exists())

    def test_gates(self):
        for flags in (["--execute"], ["--exec", *SIGN], ["--execute", *SIGN[:-2]],
                      ["--execute", *SIGN, "--team-id", "Z" * 10],
                      ["--execute", *SIGN, "--identity", "Apple Development: Test"]):
            with self.assertRaises(ValueError):
                self.prepare(*flags)
        with self.assertRaisesRegex(ValueError, "provisioning profile"):
            self.prepare("--execute", *SIGN, with_profile=False)
        with self.assertRaises(ValueError):
            self.prepare("--execute", *SIGN, platform="linux")
        self.assertEqual(self.calls, [])

    def test_profile_before_signing(self):
        for override in (dict(Platform=["iOS"]), dict(TeamIdentifier=["Z" * 10]),
                         dict(ProvisionsAllDevices=False), dict(ProvisionedDevices=["development Mac"]),
                         dict(ApplicationIdentifierPrefix=["another"]), dict(UUID="unknown"),
                         dict(ExpirationDate=datetime(2000, 1, 1)), dict(DeveloperCertificates=[])):
            with self.subTest(field=next(iter(override))), patch.dict(self.cms, override), self.assertRaises(ValueError):
                self.execute()
        for permission, value in (("com.apple.application-identifier", TEAM + ".*"),
                                  ("com.apple.developer.team-identifier", "Z" * 10),
                                  ("com.apple.security.get-task-allow", True), ("get-task-allow", True),
                                  ("keychain-access-groups", [APP_ID, TEAM + ".shared"]),
                                  ("keychain-access-groups", [TEAM + ".other"])):
            with self.subTest(permission=permission), patch.dict(self.grants, {permission: value}), self.assertRaises(ValueError):
                self.execute()
        self.profile.unlink()
        with self.assertRaises(ValueError):
            self.execute()
        self.profile.symlink_to(self.archive)
        with self.assertRaises(ValueError):
            self.execute()
        self.assertNotIn("--force", self.calls)
        self.assertNotIn("submit", self.calls)

    def test_inputs(self):
        for suffix, bad in ((".zip.commit", b"preview-" + COMMIT.encode() + b"\n"),
                            (".zip.sha256", b"changed"), (".zip", b"changed")):
            path = self.archive.with_suffix(suffix)
            data = path.read_bytes()
            path.write_bytes(bad)
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                self.execute()
            path.write_bytes(data)
            regular = path.rename(self.root / "regular")
            path.symlink_to(regular)
            with self.assertRaises(ValueError):
                self.execute()
            path.unlink()
            regular.rename(path)
        # A replaced archive and matching sidecars cannot override the approved hash.
        original_sha = self.sha
        self.write_archive({**self.files, BINARY: b"replaced executable"})
        self.sha = original_sha
        self.archive.with_suffix(".zip.sha256").write_bytes(f"{original_sha}  {self.archive.name}\n".encode())
        with self.assertRaisesRegex(ValueError, "approved CI hash"):
            self.execute()
        self.assertEqual(set(self.calls), {"git"})

    def test_allowlist(self):
        for name in (INFO, ICON, TICKET, *NOTICES, "../../outside", APP + "embedded.provisionprofile"):
            self.write_archive({**self.files, name: b"unexpected"})
            with self.assertRaises(ValueError):
                self.execute()
        self.write_archive(self.files, binary_mode=0o120755)
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(set(self.calls), {"git"})

    def test_failures_do_not_publish(self):
        before_signing = ("dirty", "revision", "thin", "already signed", "CI rights", "--verify")
        before_submission = ("changed", "signed rights", "wrong leaf", "no timestamp", "no runtime",
                             "identity", "wrong diagnostic", "device failure", "no provider")
        after_submission = ("rejected", "malformed", "staple", "missing ticket", "validate", "spctl")
        for case in (*before_signing, *before_submission, *after_submission):
            with self.subTest(case=case):
                self.scenario = case
                self.calls.clear()
                with self.assertRaises(ValueError):
                    self.execute()
                self.assertEqual("--force" in self.calls, case not in before_signing)
                self.assertEqual("submit" in self.calls, case in after_submission)
                self.assertFalse(self.dest.exists())
                self.assertFalse(list(self.dest.parent.glob("*")))
                self.assertEqual(hashlib.sha256(self.archive.read_bytes()).hexdigest(), self.sha)

    def test_result_and_assembly(self):
        result = self.execute()
        self.assertNotIn(PROFILE, result)
        self.assertNotIn(IDENTITY, result)
        self.assertEqual([x for x in self.calls if x in ("submit", "staple", "validate", "spctl")],
                         ["submit", "staple", "validate", "spctl"])
        self.assertEqual(self.calls.count("--display"), 6)
        archive = self.dest / self.archive.name
        self.assertEqual(len(list(self.dest.iterdir())), 3)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(archive.with_suffix(".zip.sha256").read_bytes(),
                         f"{digest}  {archive.name}\n".encode())
        self.assertEqual(archive.with_suffix(".zip.commit").read_bytes(), f"{COMMIT}\n".encode())
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(z.namelist(), [BINARY, INFO, ICON, SEAL, EMBEDDED, TICKET, *NOTICES])
            for member in z.infolist():
                self.assertEqual(member.date_time, DATE)
                self.assertEqual(member.external_attr >> 16,
                                 0o100755 if member.filename == BINARY else 0o100644)
        verify = self.module["verify_notarized"]
        self.calls.clear()
        verify(archive, TEAM, run=self.fake, platform="darwin")
        self.assertEqual(self.calls, ["lipo", "security", "--verify", "--display", "--display", "validate",
                                      "spctl", "lipo", "lipo", "device"])
        with self.assertRaises(ValueError):
            verify(archive, "Z" * 10, run=self.fake, platform="darwin")
        with self.assertRaises(ValueError):
            verify(archive, TEAM, run=self.fake, platform="linux")
        with self.assertRaises(ValueError):
            verify(self.archive, TEAM, run=self.fake, platform="darwin")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)
        self.assertNotIn("--force", self.calls)

    def test_preserve_concurrent_output(self):
        self.scenario = "concurrent"
        with self.assertRaisesRegex(ValueError, "destination now exists"):
            self.execute()
        self.assertEqual([p.name for p in self.dest.iterdir()], ["existing"])
        self.assertEqual((self.dest / "existing").read_bytes(), b"preserve")

    def test_xcode_status_does_not_include_account_data(self):
        for action, text, expected in (
            ("-exportArchive", b"No accounts", "account"),
            ("-exportArchive", b"other", "Xcode export failed"),
            ("-exportNotarizedApp", b"in progress", "Retry only"),
            ("-exportNotarizedApp", b"rejected", "archive status"),
        ):
            error = subprocess.CompletedProcess([], 1, text, IDENTITY.encode())
            with patch("subprocess.run", return_value=error), self.assertRaisesRegex(ValueError, expected) as failure:
                self.module["command"]("/usr/bin/xcodebuild", action)
            self.assertNotIn(IDENTITY, str(failure.exception))

    def test_bounded_device_probe(self):
        error = subprocess.TimeoutExpired(["private"], 20)
        with patch("subprocess.run", side_effect=error) as called, self.assertRaisesRegex(ValueError, "timed out"):
            self.module["command"]("private", "--check-touch-id")
        self.assertEqual(called.call_args.kwargs["timeout"], 20)

    def test_tool_errors_are_private(self):
        error = subprocess.CompletedProcess([], 1, b"private output", b"private error")
        with patch("subprocess.run", return_value=error):
            with self.assertRaises(ValueError) as failure:
                self.module["command"]("/usr/bin/xcrun", "notarytool", PROFILE, IDENTITY)
            for label in ("private", PROFILE, IDENTITY):
                self.assertNotIn(label, str(failure.exception))


if __name__ == "__main__":
    unittest.main()
