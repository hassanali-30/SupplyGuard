"""Command-line policy gate and SBOM writer."""
import argparse
import json
from pathlib import Path
import sys

from .model import Policy, SEVERITY, report, sbom
from .npm import scan_npm
from .piplock import scan_pip


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(payload, path=None):
    data = json.dumps(payload, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
    if path:
        Path(path).write_text(data, encoding="utf-8")
    else:
        sys.stdout.write(data)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="supplyguard")
    parser.add_argument("ecosystem", choices=("npm", "pip"))
    parser.add_argument("lockfile")
    parser.add_argument("--policy", help="JSON policy file")
    parser.add_argument("--report", help="Write the policy report to a file")
    parser.add_argument("--sbom", help="Write a CycloneDX inventory to a file")
    parser.add_argument("--fail-on", choices=(*SEVERITY, "none"), default="high")
    args = parser.parse_args(argv)
    try:
        source = Path(args.lockfile).resolve()
        inputs = {source}
        if args.policy:
            inputs.add(Path(args.policy).resolve())
        outputs = [Path(p).resolve() for p in (args.report, args.sbom) if p]
        if any(p in inputs for p in outputs) or len(set(outputs)) != len(outputs):
            raise ValueError("Report and SBOM must be distinct files, not inputs")
        policy = Policy.load(read_json(args.policy)) if args.policy else Policy()
        components, findings = (scan_npm(read_json(source), policy) if args.ecosystem == "npm"
                                else scan_pip(source.read_text(encoding="utf-8"), policy))
        write_json(report(components, findings), args.report)
        if args.sbom:
            write_json(sbom(components), args.sbom)
        return int(args.fail_on != "none" and any(
            SEVERITY[f.severity] >= SEVERITY[args.fail_on] for f in findings))
    except (ValueError, OSError) as error:
        print(f"supplyguard: {error}", file=sys.stderr)
        return 2
