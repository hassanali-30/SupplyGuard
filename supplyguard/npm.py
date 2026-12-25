"""Read npm lockfiles (v2/v3 packages map) without installing dependencies."""
import base64
import binascii
import re
from urllib.parse import urlsplit

from .model import Component, Finding, HASH_ALGORITHMS, Policy, apply_policy

VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
NAME = re.compile(r"^(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+$")


def parse_sri(value):
    hashes, invalid = set(), False
    if not isinstance(value, str) or not value.strip():
        return (), True
    for item in value.split():
        algorithm, separator, encoded = item.partition("-")
        if not separator or algorithm not in HASH_ALGORITHMS:
            # An unsupported digest does not count toward the minimum.
            invalid = True
            continue
        try:
            digest = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            invalid = True
            continue
        label, length = HASH_ALGORITHMS[algorithm]
        if len(digest) != length:
            invalid = True
            continue
        hashes.add((label, digest.hex()))
    return tuple(sorted(hashes)), invalid


def scan_npm(document, policy: Policy):
    if not isinstance(document, dict) or type(document.get("lockfileVersion")) is not int or document["lockfileVersion"] not in (2, 3):
        raise ValueError("Expected npm package-lock.json version 2 or 3")
    packages = document.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("Lockfile packages must be an object")
    components, findings = [], []
    for location, record in sorted(packages.items()):
        if location == "":
            continue  # root project, not a dependency
        if not isinstance(record, dict):
            raise ValueError(f"{location}: package record must be an object")
        if record.get("link"):
            findings.append(Finding("LOCAL_LINK", "high", location, "Linked package requires separate workspace review."))
            continue
        # Nested and scoped packages use the segment after the final node_modules/.
        inferred = location.rsplit("node_modules/", 1)[-1]
        name = record.get("name", inferred)
        version = record.get("version")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            findings.append(Finding("INVALID_NAME", "high", location, "Cannot establish an unambiguous npm package name."))
            continue
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            findings.append(Finding("UNPINNED_VERSION", "high", location, "Dependency has no supported exact semantic version."))
            continue

        resolved = record.get("resolved")
        if not isinstance(resolved, str):
            findings.append(Finding("SOURCE_UNKNOWN", "medium", location, "No tarball source is declared."))
        else:
            try:
                parsed = urlsplit(resolved)
                allowed = (parsed.scheme == "https" and parsed.hostname in policy.allowed_registry_hosts
                           and parsed.username is None and parsed.password is None
                           and parsed.port in (None, 443) and not parsed.query and not parsed.fragment)
            except ValueError:
                allowed = False
            if not allowed:
                findings.append(Finding("UNTRUSTED_SOURCE", "high", location,
                                        "Resolved source is not a credential-free HTTPS URL on an allowlisted registry."))

        hashes, invalid = parse_sri(record.get("integrity"))
        if invalid:
            findings.append(Finding("INVALID_INTEGRITY", "medium", location,
                                    "Integrity declaration is missing, malformed or contains unsupported digests."))
        license_value = record.get("license")
        license_name = license_value.strip() if isinstance(license_value, str) and license_value.strip() else None
        component = Component("npm", name, version, location, hashes, license_name)
        components.append(component)
        apply_policy(component, policy, findings, has_license_metadata=True)
    return components, findings
