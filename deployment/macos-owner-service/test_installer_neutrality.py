"""The macOS installer's dry run names no particular consuming project.

Authority: normative. Every expectation below comes from the stated dry-run
contract (flags, defaults, the issuer rule shared with the `signet` commands,
and the shape of the trailing `"signet"` configuration member), never from a
recorded run of the script. All company, host and user values are made up.

Only `--dry-run` is ever invoked: nothing is installed, no account, key or
launchd job is created, and no network is used. Each run gets an empty
temporary HOME and a minimal environment so nothing from the contributor's
machine can leak into, or be needed by, the preview.
"""

import json
import pathlib
import re
import subprocess
import tempfile
import unittest

INSTALL = pathlib.Path(__file__).resolve().parent / "install.sh"

# Stated shape of the configuration a consuming system copies.
SIGNET_KEYS = {
    "bin",
    "endpoint",
    "host",
    "trust_config",
    "agent_key_file",
    "issuer",
    "inbox_url",
}

# Stated defaults when the operator supplies no project-specific value.
DEFAULT_ISSUER = "local-agent"
DEFAULT_AGENT_LABEL = "Local agent"

# A made-up company. `.example` is reserved and resolves nowhere.
MADE_UP_HOST = "approve.zephyrquill.example"
MADE_UP_DISPLAY_NAME = "Zephyrquill approvals"
MADE_UP_ISSUER = "zephyrquill-dispatch"
MADE_UP_AGENT_LABEL = "Zephyrquill dispatcher"
FIXTURE_AGENT_USER = "fixtureagent"


class DryRun:
    def __init__(self, completed):
        self.returncode = completed.returncode
        self.stdout = completed.stdout
        self.stderr = completed.stderr

    def describe(self):
        return (
            f"exit {self.returncode}\n--- stdout ---\n{self.stdout}"
            f"\n--- stderr ---\n{self.stderr}"
        )

    def signet_block(self):
        """The trailing `"signet": {...}` member, parsed as stated.

        From the last line that starts with `"signet"` after leading spaces
        to the end of output, wrapped in braces, the text must be JSON.
        """
        lines = self.stdout.splitlines(keepends=True)
        starts = [
            index
            for index, line in enumerate(lines)
            if line.lstrip(" ").startswith('"signet"')
        ]
        if not starts:
            raise AssertionError(
                'no line starts with "signet"\n' + self.describe()
            )
        text = "".join(lines[starts[-1]:])
        try:
            document = json.loads("{" + text + "}")
        except json.JSONDecodeError as error:
            raise AssertionError(
                f"trailing signet member is not JSON: {error}\n"
                + self.describe()
            ) from error
        return document["signet"]

    def flag_values(self, flag):
        """Every value that follows `flag` anywhere in the printed plan.

        The plan is shell text, so a value may be bare, backslash-escaped,
        or single- or double-quoted. All of those spell the same argument.
        """
        pattern = re.compile(
            re.escape(flag)
            + r"""[ =](?:'([^']*)'|"([^"]*)"|((?:\\.|[^\s\\'"])+))"""
        )
        values = []
        for single, double, bare in pattern.findall(self.stdout):
            if bare:
                values.append(re.sub(r"\\(.)", r"\1", bare))
            else:
                values.append(single or double)
        return values


def dry_run(*options):
    with tempfile.TemporaryDirectory() as home:
        completed = subprocess.run(
            [
                "/bin/bash",
                str(INSTALL),
                "--dry-run",
                "--hostname",
                MADE_UP_HOST,
                "--display-name",
                MADE_UP_DISPLAY_NAME,
                # Need not exist in a dry run.
                "--binary",
                str(pathlib.Path(home) / "absent" / "signet"),
                "--agent-user",
                FIXTURE_AGENT_USER,
                *options,
            ],
            cwd=home,
            env={
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": home,
                "LC_ALL": "C",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    return DryRun(completed)


class InstallerNeutralityTest(unittest.TestCase):
    def successful(self, *options):
        run = dry_run(*options)
        self.assertEqual(run.returncode, 0, run.describe())
        return run

    def assert_label_passed_to_bootstrap(self, run, label):
        # Falsifier: the plan bootstraps the service with a label other than
        # the operator's, so the owner's inbox attributes requests to a
        # project the operator never named.
        self.assertIn("owner-bootstrap", run.stdout, run.describe())
        values = run.flag_values("--agent-label")
        self.assertTrue(values, "no --agent-label in the plan\n" + run.describe())
        if " " in label:
            # A bare, unescaped rendering of a two-word label is read here as
            # its first word; accept it only when the full label follows.
            first = label.split(" ")[0]
            bare = f"--agent-label {label}"
            values = [
                label if value == first and bare in run.stdout else value
                for value in values
            ]
        self.assertEqual(set(values), {label}, run.describe())

    def test_default_configuration_block_has_the_stated_keys(self):
        # Falsifier: a consuming system cannot copy the block because a
        # stated key is missing, or it is not the JSON member promised.
        block = self.successful().signet_block()
        self.assertEqual(set(block), SIGNET_KEYS)

    def test_default_issuer_and_label_are_project_neutral(self):
        # Falsifier: an operator who names no project still gets a specific
        # consumer's issuer or label baked into their installation.
        run = self.successful()
        self.assertEqual(run.signet_block()["issuer"], DEFAULT_ISSUER)
        self.assertEqual(set(run.flag_values("--issuer")) - {DEFAULT_ISSUER}, set())
        self.assert_label_passed_to_bootstrap(run, DEFAULT_AGENT_LABEL)

    def test_supplied_issuer_and_label_are_used_everywhere(self):
        # Falsifier: the flags are accepted but ignored somewhere, so the
        # printed configuration and the bootstrapped service disagree about
        # who the requesting system is.
        run = self.successful(
            "--issuer", MADE_UP_ISSUER, "--agent-label", MADE_UP_AGENT_LABEL
        )
        block = run.signet_block()
        self.assertEqual(set(block), SIGNET_KEYS)
        self.assertEqual(block["issuer"], MADE_UP_ISSUER)
        self.assertEqual(set(run.flag_values("--issuer")) - {MADE_UP_ISSUER}, set())
        self.assert_label_passed_to_bootstrap(run, MADE_UP_AGENT_LABEL)

    def test_issuer_and_label_are_independent(self):
        # Falsifier: one flag is derived from the other, so an operator
        # cannot choose a readable label separately from the issuer name.
        only_issuer = self.successful("--issuer", MADE_UP_ISSUER)
        self.assertEqual(only_issuer.signet_block()["issuer"], MADE_UP_ISSUER)
        self.assert_label_passed_to_bootstrap(only_issuer, DEFAULT_AGENT_LABEL)

        only_label = self.successful("--agent-label", MADE_UP_AGENT_LABEL)
        self.assertEqual(only_label.signet_block()["issuer"], DEFAULT_ISSUER)
        self.assert_label_passed_to_bootstrap(only_label, MADE_UP_AGENT_LABEL)

    def test_issuers_at_the_limits_of_the_rule_are_accepted(self):
        # Derived from the stated rule: 1 to 64 characters of lowercase
        # ASCII letters, digits and hyphen.
        for issuer in ("z", "7", "z" * 64, "zephyr-9-quill", "0" * 63 + "z"):
            with self.subTest(issuer=issuer):
                run = self.successful("--issuer", issuer)
                self.assertEqual(run.signet_block()["issuer"], issuer)

    def test_issuers_the_signet_commands_would_refuse_fail_the_dry_run(self):
        # Falsifier: the installer prints a configuration whose issuer every
        # later `signet` command refuses, and the operator finds out only
        # after the one-time invitation has been spent.
        refused = {
            "empty": "",
            "65 characters": "z" * 65,
            "uppercase": "Zephyrquill",
            "underscore": "zephyr_quill",
            "dot": "zephyr.quill",
            "space": "zephyr quill",
            "slash": "zephyr/quill",
            "non-ASCII letter": "z\u00e9phyr",
            "trailing newline": "zephyrquill\n",
        }
        for name, issuer in refused.items():
            with self.subTest(case=name):
                run = dry_run("--issuer", issuer)
                self.assertNotEqual(run.returncode, 0, run.describe())


if __name__ == "__main__":
    unittest.main()
