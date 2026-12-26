"""Exercise only the unprivileged plan and static checks."""

import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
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
        self.assertEqual(re.findall(r"^([a-h1-4])\. ", output, re.M), list("abcdefgh1234"))
        self.assertNotRegex(output, r"(?i)[a-f0-9]{64}|[a-z0-9+/]{43}=|private enrollment invitation|(?:seed|invitation)\s*[:=]")
        code = "/usr/local/libexec/signet-owner"
        data = "/usr/local/var/signet-owner"
        identity = "~alice/.config/signet-agent"
        for value in [
            "dscl", "400..499", "/usr/bin/false", "/var/empty",
            f"{code}/signet in {code} (root:wheel 0755", "SHA-256",
            f"{data} (_signetowner:_signetowner 0700)",
            f"owner-bootstrap --dir {data}/service --rp-id approve.example.com "
            "--origin https://approve.example.com --display-name Phone approvals --agent-label nessus",
            f"{identity} (alice 0700), move agent.seed and copy trust.json (alice 0600 each)",
            "can PROPOSE", "/Library/LaunchDaemons/tools.signet.owner.plist (root:wheel 0644)",
            f"{code}/owner.log (_signetowner 0600)", "launchctl bootstrap system",
            f"alice cannot open {data}/service/owner.seed, {data}/service/authority.sqlite or {data}",
            "only the daemon listens on 127.0.0.1:4322", "Cloudflare Access", "Tunnel",
            "on your phone", "backup passkey",
        ]:
            self.assertIn(value, output)
        config = json.loads("{" + output.split("owner configuration\n")[1] + "}")
        self.assertEqual(config["signet"], {
            "bin": f"{code}/signet", "endpoint": "http://127.0.0.1:4322/api/agent",
            "host": "approve.example.com", "trust_config": f"{identity}/trust.json",
            "agent_key_file": f"{identity}/agent.seed", "issuer": "nessus",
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
            "StandardOutPath": f"{code}/owner.log", "StandardErrorPath": f"{code}/owner.log",
            "ProgramArguments": [
                f"{code}/signet", "owner-serve", "--database", f"{service}/authority.sqlite",
                "--trust-config", f"{service}/trust.json", "--owner-config", f"{service}/owner.json",
                "--owner-key-file", f"{service}/owner.seed", "--port", "5499",
            ],
        })

    def test_reject_bad_arguments(self):
        for flag, value in [("--hostname", name) for name in (
            "https://example.com", "example.com:4322", "a..example", "-x.example", "127.0.0.1",
        )] + [("--port", "65536"), ("--port", "0"), ("--service-user", "../x"),
              ("--service-user", "alice"), ("--agent-user", "x\nz")]:
            with self.subTest(flag=flag, value=value):
                self.assertNotEqual(plan(flag, value).returncode, 0)

    def test_syntax(self):
        for script in SCRIPTS:
            subprocess.run(["/bin/bash", "-n", script], check=True)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck unavailable")
    def test_shellcheck(self):
        subprocess.run(["shellcheck", *SCRIPTS], check=True)


if __name__ == "__main__":
    unittest.main()
