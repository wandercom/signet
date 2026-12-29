"""Unprivileged plans, static checks, and installation in disposable trees."""

import os
import tempfile
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
# Temporary-tree fixtures call BSD stat and ls options that exist only on macOS.
MACOS = sys.platform == "darwin"
SCRIPTS = [HERE / "install.sh", HERE / "uninstall.sh", HERE / "fixture.sh"]


def plan(*extra):
    return subprocess.run(
        [SCRIPTS[0], "--dry-run", "--hostname", "Approve.Example.com",
         "--display-name", "Phone approvals", "--binary", "/missing/signet",
         "--agent-user", "alice", *extra],
        text=True, capture_output=True, timeout=10,
    )


class InstallerTest(unittest.TestCase):
    def test_plan(self):
        result = plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        output = result.stdout
        self.assertEqual(re.findall(r"^([a-h1-4])\. ", output, re.M), list("abcdefgh123"))
        self.assertIn("Cloudflare Access", output.splitlines()[0])
        self.assertIn("15 minutes", output.splitlines()[1])
        self.assertIn("without following redirects", output)
        self.assertNotRegex(output, r"(?i)[a-f0-9]{64}|[a-z0-9+/]{43}=|private enrollment invitation|(?:seed|invitation)\s*[:=]")
        code = "/usr/local/libexec/signet-owner"
        data = "/usr/local/var/signet-owner"
        identity = "~alice/.config/signet-agent"
        for value in [
            "dscl", "400..499", "/usr/bin/false", "/var/empty",
            f"{code}/signet in {code} (root:wheel 0755", "SHA-256",
            f"{data} (_signetowner:_signetowner 0700)",
            f"owner-bootstrap --dir {data}/service --rp-id approve.example.com "
            "--origin https://approve.example.com --display-name Phone approvals --agent-label Local agent",
            f"{identity} (alice 0700), move agent.seed and copy trust.json (alice 0600 each)",
            "can PROPOSE", "/Library/LaunchDaemons/tools.signet.owner.plist (root:wheel 0644)",
            "/private/var/log/tools.signet.owner.log (_signetowner 0600)", "launchctl bootstrap system",
            f"alice cannot open {data}/service/owner.seed, {data}/service/authority.sqlite or {data}",
            "only the daemon listens on 127.0.0.1:4322", "Cloudflare Access", "Tunnel",
            "on your phone", "backup passkey",
        ]:
            self.assertIn(value, output)
        config = json.loads("{" + output[output.index('"signet": {'):] + "}")
        self.assertEqual(config["signet"], {
            "bin": f"{code}/signet", "endpoint": "http://127.0.0.1:4322/api/agent",
            "host": "approve.example.com", "trust_config": f"{identity}/trust.json",
            "agent_key_file": f"{identity}/agent.seed", "issuer": "local-agent",
            "inbox_url": "https://approve.example.com/",
        })

    def test_custom_plist(self):
        result = plan("--service-user", "_custom", "--port", "5499", "--agent-label", "Second")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--agent-label Second", result.stdout)
        xml = re.search(r"<\?xml.*?</plist>", result.stdout, re.S).group()
        job = plistlib.loads(xml.encode())
        code = "/usr/local/libexec/signet-owner"
        service = "/usr/local/var/signet-owner/service"
        self.assertEqual(job, {
            "Label": "tools.signet.owner", "UserName": "_custom", "GroupName": "_custom",
            "KeepAlive": True, "Umask": 0o077,
            "StandardOutPath": "/private/var/log/tools.signet.owner.log", "StandardErrorPath": "/private/var/log/tools.signet.owner.log",
            "ProgramArguments": [
                f"{code}/signet", "owner-serve", "--database", f"{service}/authority.sqlite",
                "--trust-config", f"{service}/trust.json", "--owner-config", f"{service}/owner.json",
                "--owner-key-file", f"{service}/owner.seed", "--port", "5499",
            ],
        })

    def test_issuer(self):
        # signet's command line reads a leading hyphen as an option, not a value.
        result = plan("--issuer", "-agent")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not starting with a hyphen", result.stderr)
        for issuer in ("agent-1", "a", "9" + "x" * 63):
            with self.subTest(issuer=issuer):
                result = plan("--issuer", issuer)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'"issuer": "{issuer}"', result.stdout)

    def test_help_and_missing_values(self):
        self.assertIn("Usage", plan("--help").stdout)
        for args in [("--unknown",), ("--port",), ("--display-name", "  ")]:
            self.assertNotEqual(plan(*args).returncode, 0)
        missing = subprocess.run([SCRIPTS[0], "--dry-run"], capture_output=True)
        self.assertNotEqual(missing.returncode, 0)

    def test_reject_bad_arguments(self):
        for flag, value in [("--hostname", name) for name in (
            "https://example.com", "example.com:4322", "a..example", "-x.example", "127.0.0.1",
        )] + [("--port", "65536"), ("--port", "0"), ("--service-user", "../x"),
              ("--service-user", "alice"), ("--agent-user", "x\nz"),
              ("--issuer", "-agent"), ("--issuer", "-"), ("--issuer", "Agent"), ("--issuer", "a" * 65)]:
            with self.subTest(flag=flag, value=value):
                self.assertNotEqual(plan(flag, value).returncode, 0)

    def test_names_follow_signet_label_rule(self):
        # signet rejects these labels: bidirectional override, whitespace only after
        # Unicode trim, C1 control, invalid UTF-8, code point above U+10FFFF, over 60 bytes.
        rejected = [b"Ev\xe2\x80\xaeil", b"\xc2\xa0", b"x\xc2\x85y", b"bad\xffutf",
                    b"a\xe2\x81\xa6b", b"\xe2\x80\x83 \xe3\x80\x80", b"x\xf4\x90\x80\x80",
                    b"\xed\xa0\x80", b"\xc3\xa9" * 30 + b"a", b"-name"]
        for flag in ("--display-name", "--agent-label"):
            for value in rejected:
                with self.subTest(flag=flag, value=value):
                    result = plan(flag, value)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Names must be valid UTF-8", result.stderr)
            for value in ("T\u00e9l\u00e9phone", "\u00e9" * 30, "a\u2003b", "x" * 60, "\U0001f600"):
                with self.subTest(flag=flag, value=value):
                    result = plan(flag, value)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"{flag} {value}", result.stdout)

    @unittest.skipIf(os.geteuid() == 0, "temporary tree tests must run unprivileged")
    @unittest.skipUnless(MACOS, "temporary tree tests use macOS BSD utilities")
    def test_delete_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            service = data / "service"
            service.mkdir(parents=True)
            for name in ("owner.seed", "agent.seed", "executor.seed", "trust.json",
                         "owner.json", "authority.sqlite", "authority.sqlite-wal",
                         "authority.sqlite-shm", "authority.sqlite-journal"):
                (service / name).touch()
            cmd = ["/bin/bash", "-p", "-c", 'source "$1"; data=$2; delete_tree',
                   "test", SCRIPTS[1], data]
            for extra in (data / ".unexpected", service / "extra"):
                extra.touch()
                self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
                self.assertTrue((service / "owner.seed").is_file())
                extra.unlink()
            (service / "agent.seed").unlink()
            (service / "agent.seed").mkdir()
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            (service / "agent.seed").rmdir()
            subprocess.run(cmd, check=True)
            self.assertFalse(data.exists())

    @unittest.skipIf(os.geteuid() == 0, "install.sh refuses to be sourced as root")
    def test_login_home_path(self):
        def accepted(home):
            cmd = ["/bin/bash", "-p", "-c", 'source "$1"; valid_home "$2"',
                   "test", SCRIPTS[0], home]
            return subprocess.run(cmd, capture_output=True).returncode == 0
        for home in ("/a\\b", '/a"b', "/", "", "Users/example", "/a\x01b", "/a\nb", "/a\x7fb"):
            with self.subTest(home=home):
                self.assertFalse(accepted(home))
        for home in ("/Users/example", "/Users/Jos\u00e9 Example", "/var/home/x"):
            with self.subTest(home=home):
                self.assertTrue(accepted(home))

    def test_syntax(self):
        for script in SCRIPTS:
            subprocess.run(["/bin/bash", "-n", script], check=True)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck unavailable")
    def test_shellcheck(self):
        # Each script on its own, so none depends on its siblings being given as input.
        for script in SCRIPTS:
            with self.subTest(script=script.name):
                subprocess.run(["shellcheck", script], check=True)


@unittest.skipIf(os.geteuid() == 0, "fixtures must run unprivileged")
@unittest.skipUnless(MACOS, "fixtures use macOS BSD utilities")
class Lifecycle(unittest.TestCase):
    def run_fixture(self, root, *args, success=True):
        result = subprocess.run(["/bin/bash", "-p", HERE / "fixture.sh", root, *args],
                                capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertNotIn("0" * 64, result.stdout + result.stderr)
        return result

    def tree(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / ".fixture").touch()
        return root

    def assert_removed(self, root):
        for path in ("usr/local/libexec/signet-owner", "usr/local/var/signet-owner",
                     "home/.config/signet-agent", "Users/_signetowner", "Groups/_signetowner",
                     "Library/LaunchDaemons/tools.signet.owner.plist",
                     "private/var/log/tools.signet.owner.log", "loaded"):
            self.assertFalse((root / path).exists(), path)

    def test_confirmation_and_public_route(self):
        root = self.tree()
        self.run_fixture(root, "confirm", "approve.example.com")
        self.run_fixture(root, "confirm", "wrong.example.com", success=False)
        anonymous = self.run_fixture(root, "route", "page", success=False)
        self.assertIn("Anonymous request reached the Signet owner page", anonymous.stderr)
        self.assertNotIn("private-sentinel", anonymous.stdout + anonymous.stderr)
        gate = self.run_fixture(root, "route", "access").stdout
        self.assertIn("login redirect (expected)", gate)
        self.assertNotIn("Waiting", gate)
        # Anything but the Access gate is inconclusive: wait, then stop at expiry.
        for case, expected in [("other", "returned HTTP 302 instead of the Cloudflare Access login redirect"),
                               ("broken", "returned HTTP 502"),
                               ("dns", "DNS for approve.example.com does not resolve yet"),
                               ("connect", "Could not connect to https://approve.example.com/ yet."),
                               ("timeout", "https://approve.example.com/ did not answer within 10 seconds."),
                               ("large", "https://approve.example.com/ sent an answer larger than 524288 bytes."),
                               ("tls", "Could not establish a trusted TLS connection to https://approve.example.com/ yet (curl exit 60)."),
                               ("reset", "The check of https://approve.example.com/ failed with curl exit 56.")]:
            with self.subTest(case=case):
                (root / "clock").unlink(missing_ok=True)
                (root / "route-checks").unlink(missing_ok=True)
                result = self.run_fixture(root, "route", case, success=False)
                output = result.stdout + result.stderr
                self.assertIn("Waiting for the Cloudflare Access login gate: ", result.stdout)
                self.assertIn(expected, result.stdout)
                self.assertIn("expires at deadline", result.stdout)
                self.assertIn("The invitation expired at deadline", result.stderr)
                self.assertNotIn("private-sentinel", output)
                self.assertNotIn("outside.invalid", output)

    def test_route_waits_for_access_gate(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "complete", "dns", "dns", "connect", "broken", "access")
        out = result.stdout
        self.assertEqual(out.count("Waiting for the Cloudflare Access login gate: "), 4)
        self.assertEqual(out.count("DNS for approve.example.com does not resolve yet."), 2)
        self.assertIn("Could not connect to https://approve.example.com/ yet.", out)
        self.assertIn("returned HTTP 502 instead of the Cloudflare Access login redirect", out)
        self.assertIn("Checking again in 60 seconds", out)
        self.assertEqual((root / "route-checks").read_text().strip(), "5")
        # The invitation follows the confirmed gate, never a waiting message.
        self.assertLess(out.rindex("Waiting for"), out.index("login redirect (expected)"))
        self.assertLess(out.index("login redirect (expected)"), out.index("Fixture invitation shown"))
        self.assertEqual(out.count("Fixture invitation shown"), 1)
        self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assert_removed(root)

    def test_route_never_ready_expires_without_invitation(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "complete", "dns", success=False)
        output = result.stdout + result.stderr
        # 900 seconds of fake time at 60-second intervals.
        self.assertEqual(result.stdout.count("DNS for approve.example.com does not resolve yet."), 15)
        self.assertIn("before Cloudflare Access was confirmed for https://approve.example.com/. It was never shown.", result.stderr)
        self.assertIn("uninstall.sh --delete-data approve.example.com", result.stderr)
        for withheld in ("Fixture invitation shown", "on your phone", "backup passkey", '"signet"'):
            self.assertNotIn(withheld, output)
        self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assert_removed(root)

    def test_enrollment_endpoint_must_be_gated_too(self):
        root = self.tree()
        (root / "enroll-open").touch()
        result = self.run_fixture(root, "route", "access", success=False)
        self.assertIn("https://approve.example.com/api/enroll/begin returned HTTP 415 instead of the Cloudflare Access login redirect.", result.stdout)
        self.assertIn("Require it for the whole hostname.", result.stdout)
        self.assertIn("The invitation expired at deadline", result.stderr)
        self.assertNotIn("login redirect (expected)", result.stdout)
        self.assertNotIn("private-sentinel", result.stdout + result.stderr)

    def test_managed_oauth_answer_names_the_setting(self):
        root = self.tree()
        result = self.run_fixture(root, "route", "managed-oauth", success=False)
        self.assertIn("https://approve.example.com/ returned HTTP 401 instead of the Cloudflare Access login redirect.", result.stdout)
        self.assertIn("turn it off in the Access application for approve.example.com.", result.stdout)
        self.assertIn("The invitation expired at deadline", result.stderr)
        self.assertNotIn("login redirect (expected)", result.stdout)
        self.assertNotIn("private-sentinel", result.stdout + result.stderr)

    def test_route_checks_never_outlast_the_invitation(self):
        root = self.tree()
        (root / "clock").write_text("1000\n")
        self.run_fixture(root, "route", "timeout", success=False)
        # 300 seconds: four rounds of a 10-second check and a 60-second pause, then
        # a last check and a pause cut to the 10 seconds that remain.
        self.assertEqual((root / "clock").read_text().strip(), "1300")
        (root / "clock").write_text("1000\n")
        (root / "route-limits").unlink()
        self.run_fixture(root, "route-ending", "timeout", success=False)
        self.assertEqual((root / "route-limits").read_text().split(), ["10", "4"])
        self.assertEqual((root / "clock").read_text().strip(), "1074")
        # A page check that takes 6 of the last 9 seconds leaves 3 for enrollment.
        (root / "clock").write_text("1000\n")
        (root / "route-limits").unlink()
        self.run_fixture(root, "route-short", "slow")
        self.assertEqual((root / "route-limits").read_text().split(), ["9", "3"])

    def test_route_opens_after_retry_stops_at_once(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "complete", "dns", "connect", "page", "access", success=False)
        output = result.stdout + result.stderr
        self.assertEqual(result.stdout.count("Waiting for the Cloudflare Access login gate: "), 2)
        self.assertIn("Anonymous request reached the Signet owner page", result.stderr)
        self.assertIn("uninstall.sh --delete-data approve.example.com", result.stderr)
        self.assertEqual((root / "route-checks").read_text().strip(), "3")
        for withheld in ("Fixture invitation shown", "login redirect (expected)", "on your phone", '"signet"'):
            self.assertNotIn(withheld, output)
        self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assert_removed(root)

    def test_anonymous_access_withholds_invitation(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "anonymous", success=False)
        output = result.stdout + result.stderr
        self.assertIn("Anonymous request reached the Signet owner page", result.stderr)
        self.assertIn("uninstall.sh --delete-data approve.example.com", result.stderr)
        for withheld in ("Fixture invitation shown", "on your phone", "backup passkey", '"signet"'):
            self.assertNotIn(withheld, output)
        self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assert_removed(root)

    def test_bootstrap_error_is_reported(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "bootstrap-error", success=False)
        self.assertIn("Installation failed: Bootstrap failed: owner state already exists\n", result.stderr)
        self.assertNotIn("private-sentinel", result.stdout + result.stderr)
        self.assertNotIn('"ok"', result.stdout + result.stderr)
        self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assert_removed(root)

    def test_prefixes(self):
        for stop in ["/Groups/_signetowner/GeneratedUID", "/Groups/_signetowner/PrimaryGroupID",
                     "/Users/_signetowner/GeneratedUID", "/Users/_signetowner/IsHidden",
                     "/Users/_signetowner/UniqueID", "binary", "data", "bootstrap", "state",
                     "trust.json", "agent.seed", "log", "plist", "load", "timeout", "isolation", "listener", "complete"]:
            with self.subTest(stop=stop):
                root = self.tree()
                result = self.run_fixture(root, "install", stop, success=stop == "complete")
                if stop != "complete":
                    self.assertIn("Created " + str(root / "usr/local/libexec/signet-owner"), result.stderr)
                    self.assertIn("uninstall.sh --delete-data approve.example.com", result.stderr)
                else:
                    self.assertEqual((root / "home/.config/signet-agent/agent.seed").stat().st_size, 32)
                    self.assertFalse((root / "usr/local/var/signet-owner/service/agent.seed").exists())
                self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
                self.assert_removed(root)

    def test_missing_files_and_busy_account(self):
        root = self.tree()
        self.run_fixture(root, "install", "complete")
        for name in ("Library/LaunchDaemons/tools.signet.owner.plist",
                     "private/var/log/tools.signet.owner.log", "usr/local/libexec/signet-owner/signet"):
            (root / name).unlink()
        for marker in ("busy", "unknown"):
            (root / marker).touch()
            self.run_fixture(root, "uninstall", success=False)
            self.assertTrue((root / "Users/_signetowner").exists())
            (root / marker).unlink()
        self.assertFalse((root / "loaded").exists())
        result = self.run_fixture(root, "uninstall", "--delete-data", "approve.example.com")
        self.assertIn("Absent, skipping", result.stdout)
        self.assert_removed(root)

    def test_pre_receipt_rollback(self):
        root = self.tree()
        result = self.run_fixture(root, "install", "receipt", success=False)
        self.assertIn("Rolled back", result.stderr)
        self.assert_removed(root)
        self.run_fixture(root, "uninstall")

    def test_refusal_and_retention(self):
        root = self.tree()
        self.run_fixture(root, "install", "complete")
        delete = ["uninstall", "--delete-data", "approve.example.com"]
        self.run_fixture(root, "uninstall", "--delete-data", "other.example.com", success=False)
        for path in ["Users/_signetowner", "Groups/_signetowner", "usr/local/libexec/signet-owner/installation"]:
            record = root / path
            saved = record.read_text()
            record.write_text("invalid")
            self.run_fixture(root, *delete, success=False)
            record.write_text(saved)
            self.assertTrue((root / "loaded").exists())
        for name in ("Library/LaunchDaemons/tools.signet.owner.plist",
                     "private/var/log/tools.signet.owner.log", "usr/local/libexec/signet-owner/signet"):
            path = root / name
            backup = path.rename(root / "original")
            path.touch()
            self.run_fixture(root, *delete, success=False)
            self.assertTrue((root / "loaded").exists())
            backup.replace(path)
        self.run_fixture(root, "uninstall")
        self.assertFalse((root / "loaded").exists())
        self.assertTrue((root / "usr/local/var/signet-owner/service/owner.seed").exists())
        self.run_fixture(root, *delete)
        self.assert_removed(root)


if __name__ == "__main__":
    unittest.main()
