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
        self.record("dependency_provenance_reviewed.json", {"sample@1.0.0": "Read."})

    def record(self, name, content):
        (self.root / "scripts" / name).write_text(json.dumps(content), encoding="utf-8")

    def run_check(self, differences=(), **registry):
        version = {"checksum": CHECKSUM, "created_at": "2020-01-01T00:00:00Z", "yanked": False, **registry}
        base = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        output = io.StringIO()
        with (
            mock.patch.object(check, "ROOT", self.root),
            mock.patch.object(check, "fetch_json", return_value={"version": version}),
            mock.patch.object(check, "osv", side_effect=lambda queries: [[] for _ in queries]),
            mock.patch.object(check, "provenance", return_value=list(differences)),
            mock.patch.object(check.subprocess, "run", return_value=base),
            mock.patch.object(check.time, "sleep"),
            mock.patch.object(sys, "argv", [str(SCRIPT)]),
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
        status, output = self.run_check(["lib.rs differs"])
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
                status, output = self.run_check(["lib.rs differs"], **registry)
                self.assertEqual(status, 1, output)
                self.assertIn(f"ATTENTION sample@1.0.0: {problem}", output)
                self.assertNotIn("lib.rs differs;", output)

    def test_a_difference_nobody_reviewed_needs_attention(self):
        self.record("dependency_provenance_reviewed.json", {})
        status, output = self.run_check(["lib.rs differs"])
        self.assertEqual(status, 1, output)
        self.assertIn("ATTENTION sample@1.0.0: lib.rs differs", output)


if __name__ == "__main__":
    unittest.main()
