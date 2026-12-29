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
SCRIPTS = [HERE / "install.sh", HERE / "uninstall.sh"]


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
              ("--service-user", "alice"), ("--agent-user", "x\nz")]:
            with self.subTest(flag=flag, value=value):
                self.assertNotEqual(plan(flag, value).returncode, 0)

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

    def test_syntax(self):
        for script in SCRIPTS:
            subprocess.run(["/bin/bash", "-n", script], check=True)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck unavailable")
    def test_shellcheck(self):
        subprocess.run(["shellcheck", *SCRIPTS], check=True)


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
        for case, expected in [("access", "login redirect (expected)"),
                               ("other", "HTTP 302"), ("broken", "HTTP 502"),
                               ("dns", "Could not resolve"), ("connect", "Could not connect")]:
            with self.subTest(case=case):
                out = self.run_fixture(root, "route", case).stdout
                self.assertIn(expected, out)
                self.assertNotIn("private-sentinel", out)
                self.assertNotIn("outside.invalid", out)
                if case != "access":
                    self.assertIn("Enrollment cannot work", out)
                    self.assertIn("deadline", out)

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
