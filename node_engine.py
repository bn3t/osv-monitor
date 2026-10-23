#!/usr/bin/env python3
"""
Extract the pinned Node.js runtime version (engines.node) from npm lockfiles and
write it as a CycloneDX SBOM, so OSV-Scanner checks the runtime itself against
OSV's Bitnami `node` advisories alongside the npm dependencies.

Usage:
  node_engine.py --sbom-out=/opt/osv-monitor/reports/my-app.node.cdx.json \
      repos/my-app/package-lock.json [more lockfiles...]

Prints each pinned version on its own line (nothing if none). The SBOM is only
written when at least one exact version is found; otherwise any stale SBOM at
--sbom-out is removed. Only exact versions (e.g. 24.22.1) are checked — ranges
such as ">=20" are logged to stderr and skipped.
"""
import argparse
import json
import re
import sys
from pathlib import Path

EXACT_VERSION = re.compile(r"^[v=]?(\d+\.\d+\.\d+)$")


def read_engine_node(lockfile: Path) -> str | None:
    """Return the root package's engines.node from a package-lock.json, if set."""
    try:
        with lockfile.open() as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"WARNING: could not read {lockfile}: {e}", file=sys.stderr)
        return None
    # lockfileVersion 2/3 copy the root package.json's engines under packages[""]
    engines = data.get("packages", {}).get("", {}).get("engines", {})
    node = engines.get("node") if isinstance(engines, dict) else None
    return node.strip() if isinstance(node, str) else None


def build_sbom(versions: list[str]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "platform",
                "name": "node",
                "version": v,
                "purl": f"pkg:bitnami/node@{v}",
                "bom-ref": f"node@{v}",
            }
            for v in versions
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract engines.node into a CycloneDX SBOM")
    parser.add_argument("--sbom-out", required=True,
                        help="Where to write the SBOM (name must end in .cdx.json)")
    parser.add_argument("lockfiles", nargs="+", type=Path)
    args = parser.parse_args()

    versions: list[str] = []
    for lockfile in args.lockfiles:
        spec = read_engine_node(lockfile)
        if spec is None:
            continue
        match = EXACT_VERSION.match(spec)
        if not match:
            print(f"NOTE: {lockfile}: engines.node is \"{spec}\", not an exact version — "
                  f"Node runtime check skipped", file=sys.stderr)
            continue
        if match.group(1) not in versions:
            versions.append(match.group(1))

    sbom_out = Path(args.sbom_out)
    if not versions:
        sbom_out.unlink(missing_ok=True)
        return 0

    sbom_out.parent.mkdir(parents=True, exist_ok=True)
    sbom_out.write_text(json.dumps(build_sbom(versions), indent=2))
    for v in versions:
        print(v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
