import unittest

from supplyguard.model import Policy, sbom
from supplyguard.piplock import scan_pip

HASH = "a" * 64


class PipTests(unittest.TestCase):
    def rules(self, text, policy=Policy()):
        return {f.rule for f in scan_pip(text, policy)[1]}

    def test_clean_pin_and_normalization(self):
        components, findings = scan_pip("My_Package==1.2.3 --hash=sha256:" + HASH, Policy())
        self.assertEqual(findings, [])
        self.assertEqual(components[0].name, "my-package")
        self.assertEqual(components[0].purl, "pkg:pypi/my-package@1.2.3")

    def test_line_continuation(self):
        text = "my-package==1.2.3 " + chr(92) + "\n  --hash=sha256:" + HASH + " # fixture"
        components, findings = scan_pip(text, Policy())
        self.assertEqual(len(components), 1)
        self.assertEqual(findings, [])

    def test_unterminated_continuation(self):
        with self.assertRaises(ValueError):
            scan_pip("pkg==1.2.3 " + chr(92), Policy())

    def test_missing_hash(self):
        self.assertIn("HASH_POLICY", self.rules("pkg==1.2.3"))

    def test_unpinned(self):
        self.assertIn("UNPINNED_VERSION", self.rules("pkg>=1.2"))

    def test_wildcard_pin(self):
        self.assertIn("UNPINNED_VERSION", self.rules("pkg==1.*"))

    def test_nonversion_pin(self):
        self.assertIn("UNPINNED_VERSION", self.rules("pkg==future"))

    def test_direct_url(self):
        self.assertIn("UNPINNED_VERSION", self.rules("pkg @ https://example.test/a.whl"))

    def test_index_directive(self):
        self.assertIn("UNSUPPORTED_DIRECTIVE", self.rules("--index-url https://example.test/simple"))

    def test_marker_not_silently_ignored(self):
        _, findings = scan_pip("pkg==1.2; python_version > '3.10'", Policy())
        self.assertTrue(any(f.rule == "UNSUPPORTED_MARKER" and f.severity == "high" for f in findings))

    def test_conflicting_pin(self):
        self.assertIn("CONFLICTING_PIN", self.rules("foo-bar==1.0\nfoo_bar==2.0"))

    def test_invalid_hash_length(self):
        self.assertIn("INVALID_INTEGRITY", self.rules("pkg==1.2 --hash=sha256:aa"))

    def test_block_list_uses_normalized_name(self):
        self.assertIn("BLOCKED_PACKAGE", self.rules("Foo_Bar==1.2 --hash=sha256:" + HASH,
                                                   Policy(blocked_packages=frozenset({"pypi:foo-bar"}))))

    def test_license_metadata_limitation(self):
        self.assertIn("LICENSE_METADATA_UNAVAILABLE",
                      self.rules("pkg==1.2 --hash=sha256:" + HASH, Policy(allowed_licenses=frozenset({"MIT"}))))

    def test_multiple_hashes(self):
        components, findings = scan_pip("pkg==1.0 --hash=sha256:" + HASH + " --hash=sha512:" + "b"*128, Policy())
        self.assertEqual(findings, [])
        self.assertEqual(len(sbom(components)["components"][0]["hashes"]), 2)
