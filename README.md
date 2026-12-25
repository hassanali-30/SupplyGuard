# SupplyGuard

**Offline software supply-chain dependency auditing and SBOM generation.** Inspect declared dependencies before an installation or deployment and enforce policy in CI.

SupplyGuard is a Python CLI with no third-party runtime dependencies. It does not install packages or contact registries.

## Supported inputs

| Control | npm package-lock v2/v3 | Python hash-locked requirements |
|---|---|---|
| Dependency inventory | Packages map, including nested packages | Exact normalized package names |
| Version pinning | Semantic version check | Conservative numeric version syntax |
| Digest declarations | SHA-256/384/512 SRI | SHA-256/384/512 hex hashes |
| Registry policy | Exact HTTPS host allowlist | Index and URL directives flagged |
| Package blocklist | `npm:name` | `pypi:normalized-name` |
| License allowlist | Exact declared strings | Metadata unavailable |
| SBOM | CycloneDX 1.5 inventory | CycloneDX 1.5 inventory |

The scanner evaluates declarations, not actual downloaded artifacts. A well-formed digest is **not** proof of artifact provenance or absence of malware.

## Architecture

```mermaid
flowchart LR
    N[npm package-lock.json] --> P[NPM parser]
    R[Python requirements lock] --> Q[Requirements parser]
    P --> C[Component inventory]
    Q --> C
    C --> S[SBOM builder]
    C --> G[Policy evaluator]
    J[Policy JSON] --> G
    S --> B[CycloneDX JSON]
    G --> F[Findings report]
    F --> E[CI exit code]
```

## Quick start

Python 3.10 or later:

```bash
git clone https://github.com/hassanali-30/SupplyGuard.git
cd SupplyGuard
python -m supplyguard --help
python -m supplyguard npm examples/package-lock.json --policy examples/policy.json --report npm.report.json --sbom npm.sbom.json
python -m supplyguard pip examples/requirements.lock --policy examples/policy.json --report pip.report.json --sbom pip.sbom.json
```

The files in `examples/` use synthetic package entries and synthetic hashes; they are test data, not installable dependency specifications.

### Policy configuration

```json
{
  "allowed_registry_hosts": ["registry.npmjs.org"],
  "allowed_licenses": ["MIT", "Apache-2.0", "BSD-3-Clause"],
  "blocked_packages": ["npm:fixture-blocked", "pypi:fixture-blocked"],
  "minimum_hash": "sha256"
}
```

- Registry entries are exact lowercase hostnames (not wildcards). npm sources must be credential-free HTTPS URLs on the allowed hosts.
- An empty license allowlist disables the npm license gate. Nonempty policies compare the complete declared string exactly; they do not interpret legal license obligations.
- Blocked package identifiers are ecosystem-qualified; Python names follow lowercase separator normalization.
- SHA-256 is the default minimum. Raising the floor to SHA-384 or SHA-512 requires suitable declared digests.

### CI gates

```bash
python -m supplyguard npm package-lock.json --policy policy.json --fail-on high --report scan.report.json --sbom dependencies.sbom.json
```

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above the selected threshold |
| 1 | Policy gate failed |
| 2 | Invalid input, policy or file error |

Use `--fail-on medium` for stricter environments or `--fail-on none` for an inventory-only run. SupplyGuard emits findings and an SBOM even when the gate fails. The SBOM contains only successfully interpreted components; review skipped entries in the findings.

## Testing and security

```bash
python -m unittest discover -s tests -v
python -m compileall -q supplyguard tests
```

GitHub Actions runs the test suite and both sample CLI scans on Python 3.10, 3.12 and 3.13.

Security test cases include registry hostname spoofing, non-HTTPS sources, credential-bearing URLs, invalid digest lengths, version ranges, license mismatches, blocked packages, conflicting Python pins and input/output path collisions. Credentials in source URLs are not echoed by the scanner.

## Limitations

- Offline policy audit only: no CVE database, malware detection, signing verification, network downloads or artifact hash verification.
- npm workspace links and unsupported package records are flagged rather than expanded; no dependency graph is reconstructed.
- Python requirements support exact numeric pins with optional conventional pre/post/dev/local version suffixes, extras, continuation lines and explicit `--hash=algorithm:digest` values. Environment markers, direct URLs, includes, editables and options require manual review.
- Python requirements contain no license metadata, so Python license findings cannot be established from this input.
- SBOM describes the declared dependency inventory, including declared digests; it does not certify the installed environment. The minimal CycloneDX output has not been validated against an external schema in this environment.
