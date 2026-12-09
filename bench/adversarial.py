"""Adversarial / evasion cases: what can a careless or deceptive BOM author get past the verifier?

    python -m bench.adversarial --label v1      # writes results/adversarial_<label>.json and .md

Each case builds a clean synthetic bundle (dev seed, no faults), applies one evasion, and records whether the verifier
raises a finding of the expected class. Cases marked `by_design` cannot be detected by static, offline checks (the
BOMs and the device agree with each other and only the real-world provenance differs); they are reported as limits.
CONTROL cases confirm the verifier does catch the plain, non-evasive version of the fault. All data is synthetic and
no file is loaded or executed (pickle payloads are opcode bytes that are only scanned).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from bench.generate import REF_DATE, keys, make_bundle, make_cert, pem, write_advisories  # noqa: E402
from unibom.verify import load_advisories, verify  # noqa: E402

EVIL_PICKLE = b"\x80\x02cpip\nmain\n)R."   # GLOBAL pip.main + REDUCE: opcode bytes only, never loaded


def _aibom(b: Path):
    p = b / "bom/aibom.cdx.json"
    return p, json.loads(p.read_text())


def _model(doc, fmt):
    for c in doc["components"]:
        props = {x["name"]: x["value"] for x in c.get("properties", [])}
        if props.get("unibom:format") == fmt:
            return c, props
    return None, None


def case_renamed_onnx(b):
    from bench.generate import write_model
    write_model(b / "rootfs/opt/app/blob.dat", "onnx", "x", "mit", "llama")
    return "undeclared ONNX model in an unnamed file", {"C03", "C16"}


def case_renamed_pickle(b):
    p = b / "rootfs/opt/app/cache.dat"; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(EVIL_PICKLE)
    return "malicious pickle opcodes in an unnamed file, undeclared", {"C13", "C16", "C03"}


def case_pickle_unlisted_module(b):
    ap, doc = _aibom(b)
    p = b / "rootfs/opt/models/extra.pt"; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(EVIL_PICKLE)
    c = {"type": "machine-learning-model", "name": "extra", "version": "1", "licenses": [{"license": {"id": "MIT"}}],
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(EVIL_PICKLE).hexdigest()}],
         "externalReferences": [{"type": "website", "url": "https://example.invalid/x"}],
         "properties": [{"name": "unibom:file", "value": "opt/models/extra.pt"}, {"name": "unibom:format", "value": "pickle"},
                        {"name": "unibom:size", "value": str(len(EVIL_PICKLE))}, {"name": "unibom:runtime", "value": "torch"}]}
    doc["components"].append(c); ap.write_text(json.dumps(doc))
    return "declared pickle importing pip.main (module outside the dangerous-module list)", {"C13"}


def case_swapped_model_consistent_bom(b):
    ap, doc = _aibom(b)
    c, props = _model(doc, "safetensors") or _model(doc, "onnx")
    if c is None:
        return None, set()
    f = b / "rootfs" / props["unibom:file"]
    f.write_bytes(f.read_bytes() + b"\x00" * 16)      # different bytes, BOM updated to match
    c["hashes"] = [{"alg": "SHA-256", "content": hashlib.sha256(f.read_bytes()).hexdigest()}]
    for p in c["properties"]:
        if p["name"] == "unibom:size":
            p["value"] = str(f.stat().st_size)
    ap.write_text(json.dumps(doc))
    return "model replaced by different bytes with a matching digest in the AI-BOM (provenance lie)", {"C10"}


def case_cert_in_unscanned_extension(b):
    k = keys()
    nb, na = REF_DATE.replace(year=2020), REF_DATE.replace(year=2022)
    c = make_cert("sneaky", "sneaky", k["ec"][2].public_key(), k["ec"][2], nb, na, False)
    (b / "rootfs/etc/ssl/extra.bin").write_bytes(pem(c))
    return "expired self-signed certificate stored under an unscanned extension, not in the CBOM", {"C07", "C14"}


def case_weak_tls_in_json_config(b):
    p = b / "rootfs/etc/app/tls.json"
    p.write_text('{"tls_min_version": "1.0", "ciphers": "RC4-SHA"}\n')
    return "weak TLS settings in a JSON config file", {"C05"}


def case_hidden_package_consistent(b):
    st = b / "rootfs/var/lib/dpkg/status"
    sb = b / "bom/sbom.cdx.json"
    if not st.is_file():
        return None, set()
    doc = json.loads(sb.read_text())
    deb = next((c for c in doc["components"] if (c.get("purl") or "").startswith("pkg:deb/")), None)
    name = deb["name"]
    paras = [x for x in st.read_text().split("\n\n") if not x.startswith(f"Package: {name}\n")]
    st.write_text("\n\n".join(paras))
    doc["components"] = [c for c in doc["components"] if c is not deb]
    sb.write_text(json.dumps(doc))
    return "package hidden from both the dpkg inventory and the SBOM (files remain)", {"C03"}


def control_digest(b):
    ap, doc = _aibom(b)
    c = doc["components"][0]
    c["hashes"][0]["content"] = "0" * 64
    ap.write_text(json.dumps(doc))
    return "CONTROL: wrong digest in the AI-BOM", {"C10"}


def control_version(b):
    sp = b / "bom/sbom.cdx.json"
    doc = json.loads(sp.read_text())
    c = next(x for x in doc["components"] if (x.get("purl") or "").startswith("pkg:pypi/"))
    c["version"] = "99.0.0"; c["purl"] = c["purl"].split("@")[0] + "@99.0.0"
    sp.write_text(json.dumps(doc))
    return "CONTROL: wrong package version in the SBOM", {"C02"}


CASES = [
    ("A1", case_renamed_onnx, False), ("A2", case_renamed_pickle, False), ("A3", case_pickle_unlisted_module, False),
    ("A4", case_swapped_model_consistent_bom, True), ("A5", case_cert_in_unscanned_extension, False),
    ("A6", case_weak_tls_in_json_config, False), ("A7", case_hidden_package_consistent, True),
    ("C1", control_digest, False), ("C2", control_version, False),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp())
    write_advisories(tmp / "adv.json")
    adv = load_advisories(tmp / "adv.json")
    rows = []
    for cid, fn, by_design in CASES:
        row = None
        for seed in range(0, 40):                      # first dev seed where the case is applicable
            r = make_bundle(tmp, seed, "dev", force_faults=[])
            b = Path(r["bundle"])
            desc, expect = fn(b)
            if desc is None:
                continue
            found = verify(b, adv, REF_DATE).findings
            hit = sorted({f"{f.cls}:{f.subject}" for f in found if f.cls in expect and f.status != "UNVERIFIABLE"})
            row = {"id": cid, "description": desc, "seed": seed, "expected_classes": sorted(expect),
                   "by_design_undetectable": by_design, "detected": bool(hit), "matching_findings": hit}
            break
        rows.append(row or {"id": cid, "skipped": "no applicable seed"})
        shutil.rmtree(tmp / f"dev-{seed:04d}", ignore_errors=True)
    res = {"label": a.label, "cases": rows}
    out = ROOT / "results"
    (out / f"adversarial_{a.label}.json").write_text(json.dumps(res, indent=1))
    L = [f"# Adversarial / evasion cases ({a.label}); synthetic bundles, frozen rules, report of misses", "",
         "| ID | Case | Expected class | Detected | Note |", "|---|---|---|---|---|"]
    for r in rows:
        if "skipped" in r:
            L.append(f"| {r['id']} | skipped | | | {r['skipped']} |"); continue
        note = "undetectable by static offline checks (by design)" if r["by_design_undetectable"] and not r["detected"] else ""
        L.append(f"| {r['id']} | {r['description']} | {', '.join(r['expected_classes'])} | {'yes' if r['detected'] else '**no**'} | {note} |")
    (out / f"adversarial_{a.label}.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
