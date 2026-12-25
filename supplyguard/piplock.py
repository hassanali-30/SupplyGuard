"""Conservative parser for exact-pinned, hash-locked Python requirements."""
import re
from .model import Component, Finding, HASH_ALGORITHMS, Policy, apply_policy

NAME_VERSION = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*(?P<version>(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?)$")
HASH_TOKEN = re.compile(r"^--hash=(sha256|sha384|sha512):([A-Fa-f0-9]+)$")


def logical_lines(text):
    pending = ""
    start = 1
    for num, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = num
        line = re.split(r"\s+#", line.strip(), maxsplit=1)[0].strip()
        if line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1].strip() + " "
            continue
        if not line:
            continue
        yield start, (pending + line).strip()
        pending = ""
    if pending:
        raise ValueError(f"Line {start}: unterminated continuation")


def scan_pip(text, policy: Policy):
    components, findings = [], []
    seen = {}
    for lineno, line in logical_lines(text):
        location = f"line:{lineno}"
        if line.startswith("--") or line.startswith("-"):
            findings.append(Finding("UNSUPPORTED_DIRECTIVE", "high", location,
                                    "Includes, index overrides, editables and global options require manual review."))
            continue
        if ";" in line:
            findings.append(Finding("UNSUPPORTED_MARKER", "high", location,
                                    "Environment marker was not evaluated; pin the platform-specific lock separately."))
            continue
        requirement, *hash_tokens = re.split(r"\s+(?=--hash)", line)
        match = NAME_VERSION.fullmatch(requirement.strip())
        if not match:
            findings.append(Finding("UNPINNED_VERSION", "high", location,
                                    "Dependency must use a supported exact == version; direct URLs and ranges are not accepted."))
            continue
        name = re.sub(r"[-_.]+", "-", match.group("name")).lower()
        version = match.group("version")
        if name in seen and seen[name] != version:
            findings.append(Finding("CONFLICTING_PIN", "high", location,
                                    "Multiple exact versions are declared for the same normalized name."))
        seen[name] = version
        hashes = set()
        for item in hash_tokens:
            digest_match = HASH_TOKEN.fullmatch(item.strip())
            if not digest_match:
                findings.append(Finding("INVALID_INTEGRITY", "medium", location, "Malformed or unsupported hash token."))
                continue
            algorithm, hex_digest = digest_match.groups()
            label, length = HASH_ALGORITHMS[algorithm]
            if len(hex_digest) != 2 * length:
                findings.append(Finding("INVALID_INTEGRITY", "medium", location, "Declared digest has incorrect length."))
                continue
            hashes.add((label, hex_digest.lower()))
        component = Component("pypi", name, version, location, tuple(sorted(hashes)))
        components.append(component)
        apply_policy(component, policy, findings, has_license_metadata=False)
    if policy.allowed_licenses and components:
        findings.append(Finding("LICENSE_METADATA_UNAVAILABLE", "info", "requirements",
                                "Requirements text does not contain license metadata; review separately."))
    return components, findings
