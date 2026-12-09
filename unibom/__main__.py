"""Command line: ``python -m unibom verify <bundle> [--advisories FILE] [--format json|md]``."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from .verify import load_advisories, verify


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="unibom", description="Verify SBOM, CBOM and AI-BOM claims against device evidence")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify one unpacked device bundle (<bundle>/rootfs and <bundle>/bom/*.cdx.json)")
    v.add_argument("bundle")
    v.add_argument("--advisories", help="JSON advisory list (see bench/advisories.json for the format)")
    v.add_argument("--format", choices=["json", "md"], default="md")
    v.add_argument("--ref-date", help="reference date for certificate expiry, YYYY-MM-DD (default: today)")
    v.add_argument("--no-normalize", action="store_true", help="ablation: exact string comparison")
    v.add_argument("--no-cross", action="store_true", help="ablation: disable cross-BOM rules")
    v.add_argument("--emit-vex", metavar="FILE", help="write the C04 findings as a CycloneDX 1.6 VEX document")
    args = ap.parse_args(argv)
    ref = datetime.strptime(args.ref_date, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.ref_date else None
    rep = verify(args.bundle, load_advisories(args.advisories), ref, not args.no_normalize, not args.no_cross)
    if args.emit_vex:
        from .vex import dumps
        with open(args.emit_vex, "w") as fh:
            fh.write(dumps(rep))
    print(rep.to_json() if args.format == "json" else rep.to_markdown())
    return 0 if not rep.summary()["CONFIRMED"] else 1


if __name__ == "__main__":
    sys.exit(main())
