"""Baselines B0-B5 (see docs/SPEC.md). Every baseline returns a set of (class, subject, status) findings.

B0 CycloneDX schema validation (structure only, no taxonomy findings)
B1 Syft on rootfs/ + diff with the declared SBOM -> C01, C02, C03 (``normalized`` and ``raw`` variants)
B2 Grype on the Syft SBOM -> C04 (REAL vulnerability data, not the synthetic SYN- advisories; report separately)
B3 picklescan on model files -> C13
B4 crypto STAND-IN (a plain script written for this benchmark, not an existing tool) -> C05, C06, C07
B5 union of B1 (normalized), B3 and B4 ("best single-domain tools combined")

B1/B2 need the `syft` / `grype` binaries; if missing they are skipped with install instructions.
Nothing here loads or executes a model file.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from unibom.bomio import declared_software, load_bom, parse_purl  # noqa: E402
from unibom.normalize import norm_name, versions_equal  # noqa: E402

INSTALL_HINT = {
    "syft": "install: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b ~/.local/bin",
    "grype": "install: curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b ~/.local/bin",
}
MODEL_EXT = {".pt", ".pth", ".pkl", ".ckpt", ".bin"}


def have(tool: str) -> bool:
    ok = shutil.which(tool) is not None
    if not ok:
        print(f"[skip] {tool} not found; {INSTALL_HINT.get(tool, '')}", file=sys.stderr)
    return ok


# ------------------------------------------------------------------ B0
def b0_schema(bundle: Path):
    """Return (set of findings, number of invalid BOM files). Structure only: it never emits taxonomy findings."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    v = JsonStrictValidator(SchemaVersion.V1_6)
    bad = 0
    for n in ("sbom", "cbom", "aibom"):
        p = bundle / "bom" / f"{n}.cdx.json"
        if p.is_file() and v.validate_str(p.read_text()) is not None:
            bad += 1
    return set(), bad


# ------------------------------------------------------------------ B1 / B2
def _syft_sbom(bundle: Path) -> dict | None:
    if not have("syft"):
        return None
    out = subprocess.run(["syft", f"dir:{bundle / 'rootfs'}", "-o", "cyclonedx-json", "-q"],
                         capture_output=True, text=True, timeout=300)
    return json.loads(out.stdout) if out.returncode == 0 and out.stdout else None


def _inventory(components, normalized: bool):
    inv = {}
    for c in components:
        pu = parse_purl(c.get("purl"))
        if pu is None:   # Syft omits the purl of dpkg packages when the rootfs has no /etc/os-release
            ptype = {p.get("name"): p.get("value") for p in c.get("properties", [])}.get("syft:package:type")
            pu = (ptype, c.get("name", ""), c.get("version", "")) if ptype else None
        if not pu or pu[0] not in ("pypi", "deb"):
            continue
        eco, name, ver = pu
        inv[(eco, norm_name(name) if normalized else name)] = ver
    return inv


def b1_syft_diff(bundle: Path, normalized: bool = True):
    detected = _syft_sbom(bundle)
    if detected is None:
        return None
    sbom = load_bom(bundle / "bom" / "sbom.cdx.json") or {}
    have_ = _inventory(detected.get("components", []), normalized)
    decl = {}
    for d in declared_software(sbom):
        if d.eco in ("pypi", "deb"):
            decl[(d.eco, norm_name(d.name) if normalized else d.name)] = d.version
    veq = versions_equal if normalized else (lambda a, b, eco=None: a == b)
    out = set()
    for (eco, name), ver in decl.items():
        if (eco, name) not in have_:
            out.add(("C01", f"{eco}:{name}", "CONFIRMED"))
        elif not veq(ver, have_[(eco, name)], eco):
            out.add(("C02", f"{eco}:{name}", "CONFIRMED"))
    for (eco, name) in have_:
        if (eco, name) not in decl:
            out.add(("C03", f"{eco}:{name}", "CONFIRMED"))
    return out


def b2_grype(bundle: Path):
    """C04 from Grype's real vulnerability DB (needs network on first run). Separate from synthetic advisories."""
    detected = _syft_sbom(bundle)
    if detected is None or not have("grype"):
        return None
    tmp = bundle / "bom" / "_syft.cdx.json"
    tmp.write_text(json.dumps(detected))
    out = subprocess.run(["grype", f"sbom:{tmp}", "-o", "json", "-q"], capture_output=True, text=True, timeout=600)
    tmp.unlink(missing_ok=True)
    if out.returncode != 0:
        return None
    res = set()
    for m in json.loads(out.stdout).get("matches", []):
        a = m["artifact"]
        eco = {"python": "pypi", "deb": "deb"}.get(a.get("type"), a.get("type"))
        res.add(("C04", f"{eco}:{norm_name(a['name'])}", "CONFIRMED"))
    return res


# ------------------------------------------------------------------ B3
def b3_picklescan(bundle: Path):
    """picklescan on candidate pickle files (static opcode scan; nothing is unpickled)."""
    from picklescan.scanner import scan_file_path
    root = bundle / "rootfs"
    out = set()
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in MODEL_EXT:
            if scan_file_path(str(p)).infected_files:
                out.add(("C13", str(p.relative_to(root)), "CONFIRMED"))
    return out


# ------------------------------------------------------------------ B4 (stand-in)
_DEPRECATED = re.compile(r"(?i)\b(md5|sha-?1|rc4|3des|des|ecb|tlsv1(\.[01])?|sslv[23]|tls ?1\.[01])\b")
_CFG = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.+?)\s*$")


def b4_crypto_standin(bundle: Path, ref: datetime):
    """STAND-IN: certificate expiry / self-signed / key size via `cryptography`, regex grep of etc/ configs.
    Written for this benchmark; it is not an existing scanner and is deliberately naive (no CA handling,
    no cipher-string exclusions, no TLS-version parsing beyond the regex)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    root = bundle / "rootfs"
    out = set()
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = str(p.relative_to(root))
        if p.suffix.lower() in {".pem", ".crt", ".cer"}:
            try:
                certs = x509.load_pem_x509_certificates(p.read_bytes())
            except Exception:
                continue
            for c in certs:
                if c.not_valid_after_utc < ref:
                    out.add(("C07", rel, "CONFIRMED"))
                if c.subject == c.issuer and not _is_ca(c):
                    out.add(("C07", rel, "CONFIRMED"))
                k = c.public_key()
                if (isinstance(k, rsa.RSAPublicKey) and k.key_size < 2048) or (
                        isinstance(k, ec.EllipticCurvePublicKey) and k.curve.key_size < 224):
                    out.add(("C06", rel, "CONFIRMED"))
        elif p.suffix.lower() in {".conf", ".cfg", ".ini", ".yaml", ".yml"} and rel.startswith("etc"):
            for line in p.read_text(errors="replace").splitlines():
                m = _CFG.match(line)
                if m and not line.lstrip().startswith("#") and _DEPRECATED.search(m.group(2)):
                    out.add(("C05", f"{rel}:{m.group(1).lower()}", "CONFIRMED"))
    return out


def _is_ca(c) -> bool:
    from cryptography import x509
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        return False


# ------------------------------------------------------------------ B5
def b5_union(bundle: Path, ref: datetime):
    parts = [b1_syft_diff(bundle, True), b3_picklescan(bundle), b4_crypto_standin(bundle, ref)]
    if parts[0] is None:
        parts = parts[1:]          # Syft missing: union of the available tools only (recorded by the caller)
    out = set()
    for s in parts:
        out |= s
    return out


COVERED = {  # taxonomy classes each baseline can emit at all (used for "coverage")
    "b1_normalized": ["C01", "C02", "C03"], "b1_raw": ["C01", "C02", "C03"], "b2": ["C04"],
    "b3": ["C13"], "b4": ["C05", "C06", "C07"], "b5": ["C01", "C02", "C03", "C05", "C06", "C07", "C13"],
}

if __name__ == "__main__":
    ref = datetime(2026, 12, 1, tzinfo=timezone.utc)
    for b in sorted(Path("bench/data").glob("dev-0000")):
        print("B0", b0_schema(b)[1], "invalid; B3", b3_picklescan(b), "B4", b4_crypto_standin(b, ref))
