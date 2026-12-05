#!/usr/bin/env python3
"""scripts/release/macos-sign-staged against stand-ins for Apple's tools [D321, #580].

The signing step runs only on a Mac with a real certificate, so no gate could run it.
These tests run the same script on Linux: a copy of it calls stand-ins where it calls
Apple's tools. They check what the script promises: what it publishes, what it removes
however it ends, that the keychain search list comes back, and that no secret reaches an
argument list or the output.
"""
import base64
import datetime
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/release/macos-sign-staged"
PASSWORD = "stand-in-certificate-password"
CERTIFICATE = b"stand-in-p12-bytes"
NOTARY_KEY = "stand-in-notary-key-bytes"
TEAM = "FAKETEAM01"
APP_ID = "FAKETEAM01.kayg.infraternal.mac"
SIGNER = "Stand-in Signer Name"
LOGIN = "/Users/someone/Library/Keychains/login.keychain-db"
# Tools the script calls by absolute path that the stand-ins replace.
FAKED = (
    "/usr/bin/security", "/usr/bin/codesign", "/usr/bin/xcrun", "/usr/bin/ditto",
    "/usr/bin/hdiutil", "/usr/bin/stat", "/usr/bin/shasum", "/usr/bin/lockf",
    "/usr/sbin/spctl", "/usr/bin/file", "/usr/bin/lipo",
)
# Tools it calls by absolute path that any system has; the test points at this one's.
REAL = ("/usr/bin/tr", "/usr/bin/grep", "/usr/bin/sed", "/usr/bin/env", "/bin/cat")

# One program standing in for every Apple tool, told which one by its first argument.
STAND_IN = r'''
import hashlib, json, os, plistlib, shutil, signal, sys
from pathlib import Path

state = Path(os.environ["STAND_IN_STATE"])
tool, arguments = sys.argv[1], sys.argv[2:]
with (state / "calls").open("a") as calls:
    calls.write(json.dumps([tool, *arguments]) + "\n")
fail = os.environ.get("STAND_IN_FAIL", "")
listed = state / "search-list"

def keychains():
    return listed.read_text().splitlines()

if tool == "security":
    if arguments == ["-i"]:
        for line in sys.stdin.read().splitlines():
            words = line.split()
            if words[0] == "create-keychain":
                path = Path(words[-1])
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("keychain")
            if words[0] == "import" and not Path(words[1]).is_file():
                sys.exit("no p12")
    elif arguments[0] == "find-identity":
        print(f'  1) {"A" * 40} "Developer ID Application: ' + os.environ["SIGNER"] + '"')
    elif arguments == ["list-keychains", "-d", "user"]:
        for entry in keychains():
            print(f'    "{entry}"')
    elif arguments[:4] == ["list-keychains", "-d", "user", "-s"]:
        listed.write_text("\n".join(arguments[4:]))
    elif arguments[0] == "delete-keychain":
        Path(arguments[1]).unlink()
    elif arguments[:3] == ["cms", "-D", "-i"]:
        sys.stdout.buffer.write(Path(arguments[3]).read_bytes())
elif tool == "codesign":
    target = Path(arguments[-1])
    if "--display" in arguments:
        if target.name == "infraternal-power-events":
            signed = state / "power-events-signed"
            if not signed.exists():
                sys.exit("only the outer app was signed")
            no_runtime = fail == "runtime" and arguments[arguments.index("--arch") + 1] == "x86_64"
            print("CodeDirectory v=20500 flags=0x" + ("0(none)" if no_runtime else "10000(runtime)"), file=sys.stderr)
            if fail == "timestamp":
                print("Signed Time=Dec 4, 2026", file=sys.stderr)
                sys.exit(0)
        else:
            print("CodeDirectory v=20500 flags=0x10000(runtime)", file=sys.stderr)
        print("Timestamp=Dec 4, 2026", file=sys.stderr)
    elif "--verify" in arguments and "--all-architectures" in arguments:
        if target.name == "infraternal-power-events" and fail == "strict":
            sys.exit("invalid nested signature")
    elif "-dv" in arguments:
        print("TeamIdentifier=" + os.environ["TEAM"], file=sys.stderr)
    elif "--sign" in arguments:
        # As on macOS 26: the keychain must be on the search list while it signs.
        if arguments[arguments.index("--keychain") + 1] not in keychains():
            sys.exit("no identity found")
        if Path(arguments[-1]).name == "Infraternal.app":
            entitlement = Path(arguments[arguments.index("--entitlements") + 1])
            if plistlib.loads(entitlement.read_bytes()) != {"com.apple.application-identifier": os.environ["APP_ID"]}:
                sys.exit("wrong Console entitlements")
            if not (Path(arguments[-1]) / "Contents/embedded.provisionprofile").is_file():
                sys.exit("missing Console profile")
        if target.name == "infraternal-power-events":
            if "--timestamp" not in arguments or arguments[arguments.index("--options") + 1] != "runtime":
                sys.exit("wrong power helper signing options")
            (state / "power-events-signed").touch()
        if fail == "sign":
            sys.exit("signing failed: " + os.environ["SIGNER"])
        if fail == "terminate":
            os.kill(os.getppid(), signal.SIGTERM)
elif tool == "file":
    path = Path(arguments[-1])
    print("Mach-O 64-bit executable" if path.parent.name in {"MacOS", "Helpers"} else "data")
elif tool == "lipo":
    print("arm64 x86_64" if Path(arguments[-1]).name == "infraternal-power-events" else "arm64")
elif tool == "xcrun":
    if arguments[:2] == ["notarytool", "submit"]:
        print(json.dumps({"status": "Invalid" if fail == "notarize" else "Accepted"}))
elif tool == "ditto":
    source, target = Path(arguments[-2]), Path(arguments[-1])
    if "-c" in arguments:
        target.write_text("archive of " + source.name)
    elif source.is_dir():
        shutil.copytree(source, target, symlinks=True, dirs_exist_ok=True)
    else:
        shutil.copy2(source, target)
elif tool == "hdiutil":
    Path(arguments[-1]).write_text("disk image")
elif tool == "stat":
    print(format(os.stat(arguments[-1]).st_mode & 0o7777, "o"))
elif tool == "shasum":
    for name in arguments[2:]:
        print(hashlib.sha256(Path(name).read_bytes()).hexdigest() + "  " + name)
'''


class SignStaged(unittest.TestCase):
    """One signing run per test, each in a folder of its own."""

    def setUp(self):
        """A stage, a notary key folder, stand-ins and the script that calls them."""
        self.folder = Path(tempfile.mkdtemp(prefix="sign-staged-"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.state = self.folder / "state"
        self.temporary = self.folder / "tmp"
        self.home = self.folder / "home"
        tools = self.folder / "tools"
        for directory in (self.state, self.temporary, self.home, tools):
            directory.mkdir()
        (self.state / "search-list").write_text(LOGIN)
        (self.folder / "stand_in.py").write_text(STAND_IN)
        for tool in FAKED:
            name = Path(tool).name
            wrapper = tools / name
            wrapper.write_text(
                f'#!/bin/sh\nexec "{sys.executable}" "{self.folder}/stand_in.py" {name} "$@"\n')
            wrapper.chmod(0o755)
        uname = tools / "uname"
        uname.write_text('#!/bin/sh\n[ "$1" = -s ] && echo Darwin || echo arm64\n')
        uname.chmod(0o755)
        self.path = f"{tools}{os.pathsep}{os.environ['PATH']}"
        text = SCRIPT.read_text()
        for tool in FAKED:
            text = text.replace(tool, str(tools / Path(tool).name))
        text = text.replace("/usr/bin/python3", sys.executable)
        for tool in REAL:
            text = text.replace(tool, shutil.which(Path(tool).name))
        body = text.split("\n", 1)[1]
        # A tool added to the script must get a stand-in here before it is run.
        for tool in FAKED + ("/usr/bin/python3",):
            self.assertNotIn(tool + " ", body)
        self.script = self.folder / "macos-sign-staged"
        self.script.write_text(text)
        helpers = self.folder / "macos-console-entitlements"
        helpers.write_text(
            SCRIPT.with_name(helpers.name).read_text()
            .replace("/usr/bin/security", str(tools / "security"))
            .replace("/usr/bin/python3", sys.executable)
            .replace("/usr/bin/install", shutil.which("install"))
        )
        helpers.chmod(0o755)
        signing = self.folder / "macos-capture-signing"
        shutil.copyfile(SCRIPT.with_name(signing.name), signing)
        verifier = self.folder / "macos-verify-bundle.py"
        verifier_text = SCRIPT.with_name(verifier.name).read_text()
        for tool in FAKED:
            verifier_text = verifier_text.replace(tool, str(tools / Path(tool).name))
        verifier.write_text(verifier_text)
        self.stage = self.folder / "stage"
        helper = self.stage / "components/InfraternalCaptureHelper.app/Contents/MacOS"
        helper.mkdir(parents=True)
        (helper / "InfraternalCaptureHelper").write_text("capture app")
        (helper / "infraternal-power-events").write_text("power events helper")
        for name in ("infraternal", "infraternal-desktop-helper"):
            (self.stage / "components" / name).write_text(name)
        contents = self.stage / "image/Infraternal.app/Contents"
        (contents / "Helpers").mkdir(parents=True)
        (contents / "MacOS").mkdir()
        (contents / "MacOS/Infraternal").write_text("console app")
        (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "kayg.infraternal.mac"}))
        def fake_cert(cn):
            raw = cn.encode("utf-8")
            return b"\x30\x00\x06\x03\x55\x04\x03\x0c" + bytes([len(raw)]) + raw
        self.fake_cert = fake_cert
        self.profile = self.folder / "app.provisionprofile"
        self.profile.write_bytes(plistlib.dumps({
            "TeamIdentifier": [TEAM],
            "Platform": ["OSX"],
            "DeveloperCertificates": [fake_cert("Developer ID Application: Stand-in (FAKETEAM01)")],
            "ExpirationDate": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30),
            "Entitlements": {
                "com.apple.application-identifier": APP_ID,
                "com.apple.developer.team-identifier": TEAM,
            },
        }))
        (self.stage / "BUILD").write_text("1.2.3\nabcdef123456\n")
        self.asc = self.folder / "asc"
        self.asc.mkdir()
        (self.asc / "key-id.txt").write_text("KEYID\n")
        (self.asc / "issuer-id.txt").write_text("ISSUER\n")
        self.key = self.asc / "AuthKey_KEYID.p8"
        self.key.write_text(NOTARY_KEY)
        self.key.chmod(0o600)
        self.output = self.folder / "signed"

    def sign(self, fail="", **certificate):
        """Run the script; `certificate` replaces fields of the standard input."""
        payload = {"p12_b64": base64.b64encode(CERTIFICATE).decode(), "p12_pass": PASSWORD}
        payload.update(certificate)
        environment = {
            "PATH": self.path, "HOME": str(self.home), "TMPDIR": str(self.temporary),
            "INFRATERNAL_MAC_LOCK_HELD": "1", "STAND_IN_STATE": str(self.state),
            "STAND_IN_FAIL": fail, "TEAM": TEAM, "SIGNER": SIGNER,
            "APP_ID": APP_ID, "INFRATERNAL_MAC_APP_PROFILE": str(self.profile),
        }
        return subprocess.run(
            ["bash", str(self.script), str(self.stage), str(self.output),
             "--asc-dir", str(self.asc)],
            input=json.dumps(payload), env=environment, capture_output=True, text=True,
            timeout=60,
        )

    def calls(self):
        """Every tool call so far, as argument lists."""
        log = self.state / "calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def assert_left_nothing(self):
        """No keychain, no private folder, and the search list as it was."""
        self.assertEqual((self.state / "search-list").read_text(), LOGIN)
        self.assertEqual(list(self.home.rglob("*.keychain-db")), [])
        self.assertEqual(list(self.temporary.iterdir()), [])

    def assert_no_secret_shown(self, run):
        """Secrets reach no argument list; they and the signer reach no output."""
        arguments = json.dumps(self.calls())
        encoded = base64.b64encode(CERTIFICATE).decode()
        for secret in (PASSWORD, encoded, NOTARY_KEY):
            self.assertNotIn(secret, arguments)
        for secret in (PASSWORD, encoded, NOTARY_KEY, TEAM, SIGNER):
            self.assertNotIn(secret, run.stdout + run.stderr)

    def test_a_signed_build_is_published_and_nothing_else_stays(self):
        """The command set, the disk image and their checksums; no trace of the run."""
        run = self.sign()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(
            sorted(path.name for path in self.output.iterdir()),
            ["Infraternal-1.2.3-abcdef123456-arm64.dmg", "SHA256SUMS",
             "infraternal-macos-arm64-1.2.3-abcdef123456.zip"])
        self.assertEqual(run.stdout.count("notarytool status: Accepted"), 3)
        signed = [Path(call[-1]).name for call in self.calls() if call[0] == "codesign" and "--sign" in call]
        self.assertLess(signed.index("infraternal-power-events"), signed.index("InfraternalCaptureHelper.app"))
        self.assertLess(signed.index("InfraternalCaptureHelper.app"), signed.index("Infraternal.app"))
        self.assert_left_nothing()
        self.assert_no_secret_shown(run)

    def test_the_gate_rejects_bad_nested_signatures_before_notarization(self):
        """A bad signature, absent timestamp or missing runtime on any slice stops submission."""
        for fail, message in (
            ("strict", "codesign --verify failed"),
            ("timestamp", "arm64: missing secure timestamp"),
            ("runtime", "x86_64: missing hardened runtime flag"),
        ):
            with self.subTest(fail=fail):
                (self.state / "calls").unlink(missing_ok=True)
                (self.state / "power-events-signed").unlink(missing_ok=True)
                run = self.sign(fail=fail)
                self.assertEqual(run.returncode, 1, run.stderr)
                self.assertIn(f"Contents/MacOS/infraternal-power-events: {message}", run.stderr)
                self.assertFalse(any(call[:3] == ["xcrun", "notarytool", "submit"] for call in self.calls()))
                self.assertFalse(self.output.exists())
                self.assert_left_nothing()
                self.assert_no_secret_shown(run)

    def test_a_failed_signature_publishes_nothing_and_restores_the_search_list(self):
        """The step is named, Apple's message with the signer is not repeated."""
        run = self.sign(fail="sign")
        self.assertEqual(run.returncode, 1)
        self.assertIn("failed: sign infraternal", run.stderr)
        self.assertFalse(self.output.exists())
        self.assert_left_nothing()
        self.assert_no_secret_shown(run)

    def test_a_profile_for_another_app_cannot_sign_the_console(self):
        """Do not publish an app whose default Keychain group comes from the wrong profile."""
        profile = plistlib.loads(self.profile.read_bytes())
        profile["Entitlements"]["com.apple.application-identifier"] = "FAKETEAM01.kayg.unrelated"
        self.profile.write_bytes(plistlib.dumps(profile))
        run = self.sign()
        self.assertEqual(run.returncode, 1)
        self.assertIn("matching Developer ID app provisioning profile", run.stderr)
        self.assertFalse(self.output.exists())
        self.assert_left_nothing()

    def test_development_debuggable_expired_and_mismatched_profiles_are_refused(self):
        """Reject Development, Ad-Hoc, debuggable, expired, and team-mismatched profiles."""
        base = plistlib.loads(self.profile.read_bytes())
        cases = [
            ("ProvisionedDevices", {**base, "ProvisionedDevices": ["00008103-0000000000000001"]}),
            ("get-task-allow", {**base, "Entitlements": {**base["Entitlements"], "get-task-allow": True}}),
            (
                "security-get-task-allow",
                {**base, "Entitlements": {**base["Entitlements"], "com.apple.security.get-task-allow": True}},
            ),
            (
                "expired",
                {
                    **base,
                    "ExpirationDate": datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5),
                },
            ),
            (
                "mismatched-entitlement-team",
                {**base, "Entitlements": {**base["Entitlements"], "com.apple.developer.team-identifier": "OTHERTEAM1"}},
            ),
            (
                "mismatched-app-id-prefix",
                {**base, "Entitlements": {**base["Entitlements"], "com.apple.application-identifier": "OTHERTEAM1.kayg.infraternal.mac"}},
            ),
            (
                "mac-app-store-cert",
                {**base, "DeveloperCertificates": [self.fake_cert("3rd Party Mac Developer Application: Stand-in (FAKETEAM01)")]},
            ),
            (
                "apple-distribution-cert",
                {**base, "DeveloperCertificates": [self.fake_cert("Apple Distribution: Stand-in (FAKETEAM01)")]},
            ),
            (
                "wrong-platform",
                {**base, "Platform": ["iOS"]},
            ),
        ]
        for label, bad in cases:
            with self.subTest(case=label):
                self.profile.write_bytes(plistlib.dumps(bad))
                run = self.sign()
                self.assertEqual(run.returncode, 1, f"{label}: {run.stdout} {run.stderr}")
                self.assertIn("matching Developer ID app provisioning profile", run.stderr)
                self.assertFalse(self.output.exists())
                self.assert_left_nothing()

    def test_a_refused_notarization_publishes_nothing(self):
        """A status other than Accepted ends the run."""
        run = self.sign(fail="notarize")
        self.assertEqual(run.returncode, 1)
        self.assertIn("not accepted (Invalid)", run.stderr)
        self.assertFalse(self.output.exists())
        self.assert_left_nothing()

    def test_a_signal_while_signing_still_restores_the_search_list(self):
        """TERM arrives while the keychain is on the list."""
        run = self.sign(fail="terminate")
        self.assertEqual(run.returncode, 143, run.stderr)
        self.assertFalse(self.output.exists())
        self.assert_left_nothing()

    def test_an_empty_or_unquotable_password_is_refused_before_any_keychain(self):
        """`security -i` reads words, so such a password would change the command."""
        for password in ("", "two words", "line\nbreak"):
            run = self.sign(p12_pass=password)
            self.assertNotEqual(run.returncode, 0, repr(password))
            self.assertIn("certificate password", run.stderr)
            self.assertEqual([call for call in self.calls() if call[0] == "security"], [])
            self.assert_left_nothing()

    def test_a_readable_notary_key_is_refused(self):
        """The key must be private to its account, and nothing starts without that."""
        self.key.chmod(0o644)
        run = self.sign()
        self.assertEqual(run.returncode, 1)
        self.assertIn("mode 0600", run.stderr)
        self.assertEqual([call for call in self.calls() if call[0] == "security"], [])

    def test_an_existing_output_or_an_incomplete_stage_is_refused(self):
        """Nothing is overwritten, and a half stage is not signed."""
        self.output.mkdir()
        self.assertIn("already exists", self.sign().stderr)
        self.output.rmdir()
        (self.stage / "BUILD").unlink()
        self.assertIn("the stage lacks BUILD", self.sign().stderr)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
