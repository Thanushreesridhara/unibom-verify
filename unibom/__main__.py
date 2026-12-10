"""Command line: ``python -m unibom verify <bundle> [--advisories FILE] [--format json|md|sarif] [--fail-on confirmed|review]``.

Exit codes: 0 no finding at or above --fail-on, 1 at least one, 2 the check did not run.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .verify import load_advisories, verify


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="unibom", description="Verify SBOM, CBOM and AI-BOM claims against device evidence")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify one unpacked device bundle (<bundle>/rootfs and <bundle>/bom/*.cdx.json)")
    v.add_argument("bundle")
    v.add_argument("--advisories", help="JSON advisory list (see bench/advisories.json for the format)")
    v.add_argument("--format", choices=["json", "md", "sarif"], default="md")
    v.add_argument("--fail-on", choices=["confirmed", "review"], default="confirmed",
                   help="lowest status that gives exit code 1 (informational C15 never does)")
    v.add_argument("--ref-date", help="reference date for certificate expiry, YYYY-MM-DD (default: today)")
    v.add_argument("--no-normalize", action="store_true", help="ablation: exact string comparison")
    v.add_argument("--no-cross", action="store_true", help="ablation: disable cross-BOM rules")
    v.add_argument("--emit-vex", metavar="FILE", help="write the C04 findings as a CycloneDX 1.6 VEX document")
    args = ap.parse_args(argv)
    try:
        bundle = Path(args.bundle)
        if not (bundle / "rootfs").is_dir():
            raise ValueError(f"{bundle} is not a bundle: no rootfs/ directory")
        if not any((bundle / "bom" / f"{n}.cdx.json").is_file() for n in ("sbom", "cbom", "aibom")):
            raise ValueError(f"{bundle} has no BOM in bom/ (sbom.cdx.json, cbom.cdx.json or aibom.cdx.json)")
        if args.advisories and not Path(args.advisories).is_file():
            raise ValueError(f"advisory list {args.advisories} not found")
        ref = datetime.strptime(args.ref_date, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.ref_date else None
        rep = verify(bundle, load_advisories(args.advisories), ref, not args.no_normalize, not args.no_cross)
        if args.emit_vex:
            from .vex import dumps
            with open(args.emit_vex, "w") as fh:
                fh.write(dumps(rep))
    except Exception as e:   # exit code 2 = the check did not run; a CI gate must not read it as clean
        print(f"unibom: error: {e}", file=sys.stderr)
        return 2
    if args.format == "sarif":
        from .sarif import dumps as to_sarif
        print(to_sarif(rep))
    else:
        print(rep.to_json() if args.format == "json" else rep.to_markdown())
    return 1 if rep.failed(args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
