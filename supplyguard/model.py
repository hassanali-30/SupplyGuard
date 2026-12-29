"""Shared policy, inventory and report primitives."""
from dataclasses import asdict, dataclass, field
from urllib.parse import quote

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}
HASH_ALGORITHMS = {"sha256": ("SHA-256", 32), "sha384": ("SHA-384", 48),
                   "sha512": ("SHA-512", 64)}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    location: str
    message: str


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str
    version: str
    location: str
    hashes: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    license: str | None = None

    @property
    def purl(self) -> str:
        name = quote(self.name, safe="/")
        return f"pkg:{self.ecosystem}/{name}@{quote(self.version, safe='')}"

    @property
    def bom_ref(self) -> str:
        return self.purl + "#" + quote(self.location, safe="")


@dataclass(frozen=True)
class Policy:
    allowed_registry_hosts: frozenset[str] = frozenset({"registry.npmjs.org"})
    allowed_licenses: frozenset[str] = frozenset()
    blocked_packages: frozenset[str] = frozenset()
    minimum_hash: str = "sha256"

    def __post_init__(self) -> None:
        if not isinstance(self.minimum_hash, str) or self.minimum_hash not in HASH_ALGORITHMS:
            raise ValueError("minimum_hash must be sha256, sha384 or sha512")

    @classmethod
    def load(cls, value: dict) -> "Policy":
        if not isinstance(value, dict):
            raise ValueError("Policy must be a JSON object")
        keys = {"allowed_registry_hosts", "allowed_licenses", "blocked_packages", "minimum_hash"}
        if unknown := set(value) - keys:
            raise ValueError(f"Unknown policy field(s): {', '.join(sorted(unknown))}")

        def strings(key, default):
            items = value.get(key, list(default))
            if not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() for x in items):
                raise ValueError(f"{key} must be an array of nonempty strings")
            return frozenset(items)

        minimum = value.get("minimum_hash", "sha256")
        if not isinstance(minimum, str) or minimum not in HASH_ALGORITHMS:
            raise ValueError("minimum_hash must be sha256, sha384 or sha512")
        hosts = strings("allowed_registry_hosts", cls.allowed_registry_hosts)
        if any(host != host.lower() or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in host)
               for host in hosts):
            raise ValueError("Registry hosts must be lowercase exact DNS hostnames")
        return cls(hosts, strings("allowed_licenses", ()), strings("blocked_packages", ()), minimum)


def apply_policy(component: Component, policy: Policy, findings: list[Finding], *, has_license_metadata: bool):
    location = component.location
    qualified = f"{component.ecosystem}:{component.name}"
    if qualified in policy.blocked_packages:
        findings.append(Finding("BLOCKED_PACKAGE", "high", location,
                                f"Dependency {qualified} is blocked by policy."))
    minimum_bytes = HASH_ALGORITHMS[policy.minimum_hash][1]
    if not any(len(digest) // 2 >= minimum_bytes for _, digest in component.hashes):
        findings.append(Finding("HASH_POLICY", "high", location,
                                f"No declared digest meets {policy.minimum_hash} minimum."))
    if policy.allowed_licenses and has_license_metadata:
        if not component.license:
            findings.append(Finding("LICENSE_UNKNOWN", "medium", location, "No license metadata is declared."))
        elif component.license not in policy.allowed_licenses:
            findings.append(Finding("LICENSE_POLICY", "high", location,
                                    "Declared license string is not in the exact-match allowlist."))


def report(components, findings):
    ordered = sorted(set(findings), key=lambda f: (-SEVERITY[f.severity], f.location, f.rule, f.message))
    return {"summary": {"components": len(components),
                        "findings": {level: sum(f.severity == level for f in ordered) for level in SEVERITY}},
            "findings": [asdict(f) for f in ordered]}


def sbom(components):
    """Emit a minimal CycloneDX 1.5 inventory with declared hashes, not verified artifacts."""
    inventory = []
    for component in sorted(components, key=lambda c: c.bom_ref):
        entry = {"type": "library", "bom-ref": component.bom_ref,
                 "name": component.name, "version": component.version, "purl": component.purl,
                 "properties": [{"name": "supplyguard:source-location", "value": component.location}]}
        if component.hashes:
            entry["hashes"] = [{"alg": alg, "content": digest} for alg, digest in component.hashes]
        if component.license:
            entry["licenses"] = [{"license": {"name": component.license}}]
        inventory.append(entry)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": inventory}
