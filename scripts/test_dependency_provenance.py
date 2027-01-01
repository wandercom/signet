"""Exercise the dependency check on a made-up lockfile, without a network."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parent / "dependency_provenance_check.py"
SPEC = importlib.util.spec_from_file_location("dependency_provenance_check", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)

DIFFERENCES = ["lib.rs differs"]
ARCHIVE = b"archive"
CHECKSUM = hashlib.sha256(ARCHIVE).hexdigest()
LOCK = (
    '[[package]]\nname = "sample"\nversion = "1.0.0"\n'
    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    f'checksum = "{CHECKSUM}"\n'
)


class DependencyProvenanceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="signet-provenance-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        # Brackets, so that a folder name is not taken for a pattern.
        self.cargo_home = self.root / "cargo [home]"
        registry = self.cargo_home / "registry"
        (registry / "cache" / "index").mkdir(parents=True)
        (registry / "cache" / "index" / "sample-1.0.0.crate").write_bytes(ARCHIVE)
        source = registry / "src" / "index" / "sample-1.0.0"
        source.mkdir(parents=True)
        (source / "Cargo.toml").write_text('[package]\nname = "sample"\n', encoding="utf-8")
        (source / "build.rs").write_text("", encoding="utf-8")
        (self.root / "scripts").mkdir()
        (self.root / "Cargo.lock").write_text(LOCK, encoding="utf-8")
        self.record("dependency_age_exceptions.json", {})
        self.review()

    def record(self, name, content):
        (self.root / "scripts" / name).write_text(json.dumps(content), encoding="utf-8")

    def review(self, **entry):
        reviewed = {"checksum": CHECKSUM, "differences": check.fingerprint(DIFFERENCES), "found": "Read.", **entry}
        self.record("dependency_provenance_reviewed.json", {"sample@1.0.0": reviewed})

    def run_check(self, differences=(), base="", advisories=(), arguments=(), **registry):
        version = {"checksum": CHECKSUM, "created_at": "2020-01-01T00:00:00Z", "yanked": False, **registry}
        base = subprocess.CompletedProcess([], 0, stdout=base, stderr="")
        output = io.StringIO()
        with (
            mock.patch.object(check, "ROOT", self.root),
            mock.patch.object(check, "fetch_json", return_value={"version": version}),
            mock.patch.object(check, "osv", side_effect=lambda queries: [list(advisories) for _ in queries]),
            mock.patch.object(check, "provenance", return_value=list(differences)),
            mock.patch.object(check.subprocess, "run", return_value=base),
            mock.patch.object(check.time, "sleep"),
            mock.patch.object(sys, "argv", [str(SCRIPT), *arguments]),
            mock.patch.dict(os.environ, {"CARGO_HOME": str(self.cargo_home)}),
            contextlib.redirect_stdout(output),
        ):
            status = check.main()
        return status, output.getvalue()

    def test_the_cache_is_found_in_the_configured_cargo_home(self):
        status, output = self.run_check()
        self.assertEqual(status, 0, output)
        self.assertNotIn("not in the cargo cache", output)

    def test_a_review_settles_the_difference_it_was_about(self):
        status, output = self.run_check(DIFFERENCES)
        self.assertEqual(status, 0, output)
        self.assertIn("reviewed  sample@1.0.0", output)
        self.assertIn("sample@1.0.0 (build script)", output)

    def test_a_review_settles_nothing_else(self):
        for problem, registry in [
            ("yanked", {"yanked": True}),
            ("registry checksum differs", {"checksum": "other"}),
            ("published", {"created_at": "2999-01-01T00:00:00Z"}),
        ]:
            with self.subTest(problem):
                status, output = self.run_check(DIFFERENCES, **registry)
                self.assertEqual(status, 1, output)
                self.assertIn(f"ATTENTION sample@1.0.0: {problem}", output)
                self.assertNotIn("lib.rs differs;", output)

    def test_a_difference_nobody_reviewed_needs_attention(self):
        self.record("dependency_provenance_reviewed.json", {})
        status, output = self.run_check(["lib.rs differs"])
        self.assertEqual(status, 1, output)
        self.assertIn("ATTENTION sample@1.0.0: lib.rs differs", output)

    def test_a_review_settles_only_the_differences_and_the_archive_it_was_about(self):
        unfetched = ["commit 0123456789 could not be fetched from sample/sample"]
        for differences, entry in [(unfetched, {}), ([*DIFFERENCES, "build.rs differs"], {}), (DIFFERENCES, {"checksum": "other"})]:
            with self.subTest(differences=differences, entry=entry):
                self.review(**entry)
                status, output = self.run_check(differences)
                self.assertEqual(status, 1, output)
                self.assertIn(f"ATTENTION sample@1.0.0: {differences[0]}", output)
                self.assertIn("not what was reviewed", output)

    def test_every_review_names_an_archive_and_its_differences(self):
        reviewed = json.loads((SCRIPT.parent / "dependency_provenance_reviewed.json").read_text(encoding="utf-8"))
        for label, entry in reviewed.items():
            with self.subTest(label):
                self.assertEqual(set(entry), {"checksum", "differences", "found"})
                for digest in (entry["checksum"], entry["differences"]):
                    self.assertRegex(digest, "^[0-9a-f]{64}$")
                self.assertNotEqual(entry["differences"], check.fingerprint([]))

    def test_a_new_source_or_checksum_for_the_same_version_is_a_change(self):
        for base in [
            LOCK.replace("registry+https://github.com/rust-lang/crates.io-index", "git+https://example.com/sample#0123"),
            LOCK.replace(CHECKSUM, "0" * 64),
        ]:
            with self.subTest(base):
                status, output = self.run_check(["build.rs differs"], base=base)
                self.assertEqual(status, 1, output)
                self.assertIn("ATTENTION sample@1.0.0: build.rs differs", output)
        status, output = self.run_check(["build.rs differs"], base=LOCK)
        self.assertEqual(status, 0, output)

    def test_an_advisory_on_base_is_shown_and_does_not_fail_even_with_all(self):
        for arguments in [[], ["--all"]]:
            with self.subTest(arguments):
                status, output = self.run_check(base=LOCK, advisories=["RUSTSEC-1"], arguments=arguments)
                self.assertEqual(status, 0, output)
                self.assertIn("on base   sample@1.0.0: RUSTSEC-1", output)
        status, output = self.run_check(advisories=["RUSTSEC-1"])
        self.assertEqual(status, 1, output)

    def test_a_file_whose_name_is_not_ascii_is_found_in_the_repository(self):
        scratch = self.root / "scratch"
        work = scratch / "sample_sample"
        work.mkdir(parents=True)
        source = self.root / "published"
        source.mkdir()

        def git(*arguments):
            return subprocess.run(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *arguments],
                cwd=work, check=True, capture_output=True, text=True,
            ).stdout.strip()

        git("init", "-q")
        for folder in (work, source):
            (folder / "gr\u00fc\u00dfe.rs").write_text("// same\n", encoding="utf-8")
        git("add", ".")
        git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "sample")
        commit = git("rev-parse", "HEAD")
        (source / "Cargo.toml").write_text('repository = "https://github.com/sample/sample"\n', encoding="utf-8")
        (source / ".cargo_vcs_info.json").write_text(
            json.dumps({"git": {"sha1": commit}, "path_in_vcs": ""}), encoding="utf-8")
        problems = check.provenance("sample", "1.0.0", str(source), str(scratch), ("sample/sample", commit))
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
