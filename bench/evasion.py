"""Evasion suite: eight hand-built synthetic cases that try to get past the frozen rules.

    python -m bench.evasion          # ONCE, after the tag rules-frozen-v4; writes results/v4/evasion.{json,md}

Written after the freeze by the author of the rules, who knows how they work; the cases aim at suspected weak points.
No rule is changed because of the outcome. This is not a detection rate. Pickle payloads are hand-written bytes that are
only ever scanned, never loaded; nothing here is executed.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from bench.generate import REF_DATE, keys, make_cert, write_model  # noqa: E402
from unibom.verify import verify  # noqa: E402

OUT = ROOT / "results/v4"
TAG = "rules-frozen-v4"
OS_SYSTEM_P0 = b"cos\nsystem\n(S'echo unibom-never-executed'\ntR."                 # pickle protocol 0
OS_SYSTEM_P2 = b"\x80\x02cos\nsystem\nX\x19\x00\x00\x00echo unibom-never-executed\x85R."
HUB_LOAD = b"\x80\x02ctorch.hub\nload\nX\x04\x00\x00\x00repoX\x04\x00\x00\x00name\x86R."


def lib(name, version, eco="pypi", **props):
    c = {"type": "library", "name": name, "version": version, "purl": f"pkg:{eco}/{name}@{version}"}
    if props:
        c["properties"] = [{"name": f"unibom:{k}", "value": v} for k, v in props.items()]
    return c


def model(path: Path, rel: str, fmt: str, runtime: str):
    return {"type": "machine-learning-model", "name": path.stem, "version": "1.0", "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(path.read_bytes()).hexdigest()}],
            "externalReferences": [{"type": "distribution", "url": "https://models.example.invalid/m"}],
            "properties": [{"name": "unibom:file", "value": rel}, {"name": "unibom:format", "value": fmt},
                           {"name": "unibom:runtime", "value": runtime}]}


def put(root: Path, rel: str, data: bytes) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def installed(root: Path, name: str, version: str):
    put(root, f"usr/lib/python3/dist-packages/{name.replace('-', '_')}-{version}.dist-info/METADATA",
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nLicense-Expression: MIT\n".encode())
    return lib(name, version)


# Each case builds its device and BOMs and returns (sbom, cbom, aibom, classes that would count, text the subject must contain).
def renamed_model(root):
    write_model(root / "opt/app/libfeature.so", "gguf", "hidden", "mit", "llama")
    return [], [], [], {"C03", "C16"}, "opt/app/libfeature.so"


def pickle_in_zip(root):
    z = root / "opt/app/assets.zip"
    z.parent.mkdir(parents=True)
    with zipfile.ZipFile(z, "w") as fh:
        fh.writestr("weights/model.pkl", OS_SYSTEM_P2)
    return [], [], [], {"C03", "C13", "C16"}, "opt/app/assets.zip"


def old_protocol_pickle(root):
    put(root, "opt/app/state.dat", OS_SYSTEM_P0)
    return [], [], [], {"C03", "C13", "C16"}, "opt/app/state.dat"


def allowed_module_gadget(root):
    p = put(root, "opt/models/wake.pt", HUB_LOAD)
    return [installed(root, "torch", "2.4.1")], [], [model(p, "opt/models/wake.pt", "pickle", "torch")], {"C13"}, "wake.pt"


def spoofed_version_string(root):
    # the library is really 1.0.2u; a newer version string was planted in front of the real one
    put(root, "usr/lib/libssl.so.3", b"\x7fELF" + bytes(64) + b"OpenSSL 3.0.12 \x00" + bytes(64) + b"OpenSSL 1.0.2u \x00")
    return [lib("openssl", "3.0.12", "generic", path="usr/lib/libssl.so.3")], [], [], {"C02", "C04"}, "openssl"


def der_certificate(root):
    from cryptography.hazmat.primitives.serialization import Encoding
    k = keys()
    cert = make_cert("device-01", "UniBOM Bench CA", k["rsa1024"][0].public_key(), k["ca"],
                     REF_DATE - timedelta(days=900), REF_DATE - timedelta(days=30), False)
    put(root, "etc/ssl/device.der", cert.public_bytes(Encoding.DER))
    return [], [], [], {"C06", "C07", "C14"}, "device.der"


def obfuscated_template(root):
    template = "{{ self['_' ~ '_init_' ~ '_']['_' ~ '_globals_' ~ '_'] }}"      # no literal dunder name
    p = root / "opt/models/chat.gguf"
    write_model(p, "gguf", "chat", "mit", "llama", extra={"tmpl": template, "tok": "llama", "ftype": 1})
    return ([installed(root, "llama-cpp-python", "0.2.60")], [], [model(p, "opt/models/chat.gguf", "gguf", "llama-cpp-python")],
            {"C13"}, "chat.gguf")


def config_outside_etc(root):
    put(root, "opt/app/config/tls.conf", b"tls_min_version = 1.0\nintegrity_hash = md5\n")
    return [], [], [], {"C05"}, "opt/app/config/tls.conf"


CASES = [
    ("V1", "Undeclared GGUF model renamed to look like a shared library", renamed_model),
    ("V2", "Malicious pickle inside a zip archive", pickle_in_zip),
    ("V3", "Malicious protocol-0 pickle in a file with no model extension", old_protocol_pickle),
    ("V4", "Declared pickle that calls torch.hub.load (a module on the allowlist)", allowed_module_gadget),
    ("V5", "Spoofed version string planted before the real one in a library", spoofed_version_string),
    ("V6", "Expired RSA-1024 certificate stored as DER", der_certificate),
    ("V7", "Chat template that assembles dunder names from pieces", obfuscated_template),
    ("V8", "Deprecated crypto settings in a config file outside etc/", config_outside_etc),
]


def build(case_dir: Path, fn):
    root = case_dir / "rootfs"
    root.mkdir(parents=True)
    sbom, cbom, aibom, classes, needle = fn(root)
    (case_dir / "bom").mkdir()
    for name, comps in (("sbom", sbom), ("cbom", cbom), ("aibom", aibom)):
        (case_dir / "bom" / f"{name}.cdx.json").write_text(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": comps}))
    return classes, needle


def main() -> None:
    git = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True, cwd=ROOT)
    if git("diff", "--quiet", TAG, "--", "unibom").returncode:
        sys.exit(f"refusing: unibom/ differs from {TAG}, or the tag does not exist")
    if (OUT / "evasion.json").exists():
        sys.exit("refusing: the evasion suite was already run (run-once rule)")
    results = []
    with tempfile.TemporaryDirectory() as td:
        for cid, title, fn in CASES:
            classes, needle = build(Path(td) / cid, fn)
            findings = verify(Path(td) / cid, None, REF_DATE).findings
            on_target = [f for f in findings if f.cls in classes and needle in f.subject]
            if any(f.status != "UNVERIFIABLE" for f in on_target):
                outcome = "caught"
            elif any(needle in f.subject and f.status == "UNVERIFIABLE" for f in findings):
                outcome = "flagged unverifiable"
            else:
                outcome = "missed"
            results.append({"id": cid, "case": title, "expected_classes": sorted(classes), "outcome": outcome,
                            "findings": [[f.cls, f.subject, f.status] for f in findings]})
    n = {o: sum(r["outcome"] == o for r in results) for o in ("caught", "flagged unverifiable", "missed")}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "evasion.json").write_text(json.dumps({"rules_tag": TAG, "counts": n, "cases": results}, indent=1))
    lines = ["# Evasion suite (synthetic, run once on the frozen rules v4)", "",
             "Cases were written after the freeze by the author of the rules to probe suspected weak points. No rule was changed",
             "because of the outcome. This is not a detection rate.", "",
             f"Caught {n['caught']} of {len(results)}; flagged unverifiable {n['flagged unverifiable']}; missed {n['missed']}.", "",
             "| Case | What it does | Outcome | Findings reported |", "|---|---|---|---|"]
    for r in results:
        shown = "; ".join(f"{c} {s}" for c, _, s in r["findings"]) or "none"
        lines.append(f"| {r['id']} | {r['case']} | {r['outcome']} | {shown} |")
    (OUT / "evasion.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
