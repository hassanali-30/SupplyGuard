from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from supplyguard.cli import main
from supplyguard.model import Policy, report, sbom
from supplyguard.npm import scan_npm


class CliTests(unittest.TestCase):
    def test_unknown_policy_key(self):
        with self.assertRaises(ValueError):
            Policy.load({"typo": 1})

    def test_policy_type(self):
        with self.assertRaises(ValueError):
            Policy.load({"allowed_licenses": "MIT"})

    def test_default_policy(self):
        self.assertEqual(Policy.load({}), Policy())

    def test_invalid_registry_pattern(self):
        with self.assertRaises(ValueError):
            Policy.load({"allowed_registry_hosts": ["*.example.test"]})

    def test_invalid_hash_strength(self):
        with self.assertRaises(ValueError):
            Policy.load({"minimum_hash": "md5"})

    def test_report_and_sbom(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            out = Path(tmp) / "report.json"
            inventory = Path(tmp) / "inventory.json"
            rc = main(["npm", "examples/package-lock.json", "--policy", "examples/policy.json",
                       "--report", str(out), "--sbom", str(inventory)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text())["summary"]["components"], 1)
            self.assertEqual(json.loads(inventory.read_text())["bomFormat"], "CycloneDX")

    def test_failed_policy_exit_code(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
            lock = Path(tmp) / "bad.lock"
            lock.write_text("package>=1.0\n")
            self.assertEqual(main(["pip", str(lock)]), 1)
            self.assertEqual(json.loads(output.getvalue())["summary"]["findings"]["high"], 1)

    def test_output_not_input(self):
        with TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            lock = Path(tmp) / "input.lock"
            lock.write_text("package==1.0")
            self.assertEqual(main(["pip", str(lock), "--report", str(lock)]), 2)
            self.assertEqual(lock.read_text(), "package==1.0")

    def test_output_files_distinct(self):
        with TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            out = Path(tmp) / "output.json"
            self.assertEqual(main(["npm", "examples/package-lock.json", "--report", str(out), "--sbom", str(out)]), 2)

    def test_deterministic(self):
        doc = json.loads(Path("examples/package-lock.json").read_text())
        a, findings_a = scan_npm(doc, Policy())
        b, findings_b = scan_npm(doc, Policy())
        self.assertEqual(report(a, findings_a), report(b, findings_b))
        self.assertEqual(sbom(a), sbom(b))
