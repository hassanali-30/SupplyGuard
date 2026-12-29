import base64
import hashlib
import unittest

from supplyguard.model import Policy, report, sbom
from supplyguard.npm import parse_sri, scan_npm


def sri(algorithm="sha512"):
    return algorithm + "-" + base64.b64encode(hashlib.new(algorithm, b"fixture").digest()).decode()


class NpmTests(unittest.TestCase):
    def fixture(self, **overrides):
        entry = {"version": "1.2.3", "resolved": "https://registry.npmjs.org/test-lib/-/test-lib-1.2.3.tgz",
                 "integrity": sri(), "license": "MIT", **overrides}
        return {"lockfileVersion": 3, "packages": {"": {"name": "root"}, "node_modules/test-lib": entry}}

    def rules(self, document, policy=Policy()):
        return {finding.rule for finding in scan_npm(document, policy)[1]}

    def test_clean_fixture(self):
        components, findings = scan_npm(self.fixture(), Policy())
        self.assertEqual(len(components), 1)
        self.assertEqual(components[0].name, "test-lib")
        self.assertEqual(findings, [])

    def test_lockfile_version(self):
        with self.assertRaises(ValueError):
            scan_npm({"lockfileVersion": 1}, Policy())

    def test_malformed_package_map(self):
        with self.assertRaises(ValueError):
            scan_npm({"lockfileVersion": 3, "packages": []}, Policy())

    def test_missing_pin(self):
        self.assertIn("UNPINNED_VERSION", self.rules(self.fixture(version="^1.2.0")))

    def test_missing_digest(self):
        self.assertIn("HASH_POLICY", self.rules(self.fixture(integrity=None)))

    def test_invalid_base64(self):
        self.assertIn("INVALID_INTEGRITY", self.rules(self.fixture(integrity="sha512-%%%")))

    def test_wrong_digest_length(self):
        self.assertIn("HASH_POLICY", self.rules(self.fixture(integrity="sha512-YQ==")))

    def test_direct_policy_rejects_unknown_hash_algorithm(self):
        with self.assertRaisesRegex(ValueError, "minimum_hash must be sha256, sha384 or sha512"):
            Policy(minimum_hash="sha1")

    def test_hash_strength_policy(self):
        policy = Policy(minimum_hash="sha512")
        self.assertIn("HASH_POLICY", self.rules(self.fixture(integrity=sri("sha256")), policy))

    def test_mixed_valid_and_invalid_sri(self):
        hashes, invalid = parse_sri(sri() + " sha1-bogus")
        self.assertTrue(invalid)
        self.assertEqual(len(hashes), 1)

    def test_untrusted_registry(self):
        self.assertIn("UNTRUSTED_SOURCE", self.rules(self.fixture(resolved="https://registry.npmjs.org.invalid/a.tgz")))

    def test_http_registry(self):
        self.assertIn("UNTRUSTED_SOURCE", self.rules(self.fixture(resolved="http://registry.npmjs.org/a.tgz")))

    def test_credential_url_not_exposed(self):
        components, findings = scan_npm(self.fixture(resolved="https://user:synthetic-token@registry.npmjs.org/x"), Policy())
        self.assertIn("UNTRUSTED_SOURCE", {f.rule for f in findings})
        self.assertNotIn("synthetic-token", str(report(components, findings)))

    def test_registry_port_rejected(self):
        self.assertIn("UNTRUSTED_SOURCE", self.rules(self.fixture(resolved="https://registry.npmjs.org:8443/a.tgz")))

    def test_custom_registry_allowlist(self):
        policy = Policy(allowed_registry_hosts=frozenset({"packages.example.test"}))
        self.assertNotIn("UNTRUSTED_SOURCE", self.rules(self.fixture(resolved="https://packages.example.test/a.tgz"), policy))

    def test_unknown_source(self):
        self.assertIn("SOURCE_UNKNOWN", self.rules(self.fixture(resolved=None)))

    def test_license_allowlist(self):
        self.assertIn("LICENSE_POLICY", self.rules(self.fixture(license="GPL-3.0-only"),
                                                  Policy(allowed_licenses=frozenset({"MIT"}))))

    def test_unknown_license(self):
        self.assertIn("LICENSE_UNKNOWN", self.rules(self.fixture(license=None),
                                                   Policy(allowed_licenses=frozenset({"MIT"}))))

    def test_blocked_package(self):
        self.assertIn("BLOCKED_PACKAGE", self.rules(self.fixture(), Policy(blocked_packages=frozenset({"npm:test-lib"}))))

    def test_local_link_requires_review(self):
        self.assertIn("LOCAL_LINK", self.rules(self.fixture(link=True)))

    def test_nested_scoped_name(self):
        doc = self.fixture()
        doc["packages"]["node_modules/test-lib/node_modules/@scope/pkg"] = doc["packages"]["node_modules/test-lib"].copy()
        components, _ = scan_npm(doc, Policy())
        self.assertIn("@scope/pkg", [c.name for c in components])
        self.assertEqual(len({entry["bom-ref"] for entry in sbom(components)["components"]}), 2)

    def test_sbom_hash_bytes(self):
        components, _ = scan_npm(self.fixture(), Policy())
        self.assertEqual(sbom(components)["components"][0]["hashes"],
                         [{"alg": "SHA-512", "content": hashlib.sha512(b"fixture").hexdigest()}])
