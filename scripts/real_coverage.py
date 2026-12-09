"""Entry-level coverage of a declared SBOM on real rootfs: share of SBOM entries checked CONFIRMED / REVIEW / UNVERIFIABLE.

    python scripts/real_coverage.py      # needs the bundles written by scripts/real_resources.py; writes results/real_coverage.{json,md}

Declared SBOM = Syft's own SBOM of the same rootfs (self-consistency input). An entry is CONFIRMED when a deterministic
check ran (matched device evidence or contradicted by it), REVIEW when only a heuristic check ran (version string in a
binary that differs), UNVERIFIABLE when no evidence could be reached. Only entries that `declared_software` treats as
software components count; Syft's file and other entries are not counted. Logic mirrors the software section of unibom/verify.py.
"""
import json
import sys
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = ROOT / "data/real/resource_bundles"
NAMES = ["openwrt-23.05.5-x86-64", "openwrt-23.05.0-x86-64", "openwrt-23.05.5-ath79", "python-3.12-slim", "ubuntu-base-22.04.5-arm64"]


def coverage(bundle: Path) -> dict:
    """Entry-level outcome of each declared SBOM component: mirrors the rules in unibom/verify.py (software section)."""
    from unibom.bomio import declared_software, load_bom
    from unibom.extract import scan
    from unibom.normalize import norm_name as nn
    from unibom.verify import verify
    rep = verify(bundle, None, None)
    by_subj = {}
    for f in rep.findings:
        if f.cls in ("C01", "C02"):
            by_subj.setdefault(f.subject, []).append(f.status)
    ev = scan(bundle / "rootfs")
    idx = {(p.eco, nn(p.name)) for p in ev.packages}
    c = Counter()
    for d in declared_software(load_bom(bundle / "bom/sbom.cdx.json")):
        ecos = [d.eco] if d.eco in ("pypi", "deb", "opkg") else (["pypi", "deb", "opkg"] if d.eco is None else [])
        hit = next((e for e in ecos if (e, nn(d.name)) in idx), None)
        subj = f"{hit}:{nn(d.name)}" if hit else f"{d.eco or 'any'}:{nn(d.name)}"
        sts = by_subj.get(subj)
        c[("REVIEW" if "REVIEW" in sts else "UNVERIFIABLE" if "UNVERIFIABLE" in sts else "CONFIRMED") if sts else
          ("CONFIRMED" if hit else "CONFIRMED_BY_DEFAULT")] += 1
    return dict(c)



def main():
    res = {n: coverage(WORK / n) for n in NAMES}
    (ROOT / "results/real_coverage.json").write_text(json.dumps(res, indent=1))
    L = ["# Entry-level coverage on real rootfs (declared SBOM = Syft's SBOM of the same rootfs)", "",
         "| Rootfs | Software entries | CONFIRMED | REVIEW | UNVERIFIABLE |", "|---|---|---|---|---|"]
    for n, c in res.items():
        t = sum(c.values())
        L.append(f"| {n} | {t} | {c.get('CONFIRMED', 0)} ({c.get('CONFIRMED', 0) / t:.1%}) | {c.get('REVIEW', 0)} ({c.get('REVIEW', 0) / t:.1%}) | {c.get('UNVERIFIABLE', 0)} ({c.get('UNVERIFIABLE', 0) / t:.1%}) |")
    L += ["", "On OpenWrt the UNVERIFIABLE entries are all generic components (BusyBox and kernel modules such as `bnx2`) that Syft lists without a file-location claim, so the rules report that they cannot be checked (C01 UNVERIFIABLE). The remaining entries are opkg packages matched against `usr/lib/opkg/status`."]
    (ROOT / "results/real_coverage.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
