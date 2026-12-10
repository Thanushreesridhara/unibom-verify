"""Verification rules: compare declared SBOM / CBOM / AI-BOM claims with device evidence.

Every finding is labelled CONFIRMED, REVIEW or UNVERIFIABLE. The two ablation switches
(``normalize``, ``cross``) exist so the paper can measure what normalisation and cross-BOM
checking contribute.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from .bomio import declared_crypto, declared_models, declared_software, load_bom
from .extract import Evidence, scan
from .model import CONFIRMED, REVIEW, UNVERIFIABLE, Finding, Report
from .normalize import norm_license, norm_name, vkey, versions_equal

RUNTIME_FOR_FORMAT = {
    "gguf": ["llama-cpp-python", "llama.cpp", "ollama"],
    "safetensors": ["safetensors", "transformers", "torch"],
    "onnx": ["onnxruntime"],
    "pickle": ["torch", "scikit-learn", "joblib"],
}
DEPRECATED = re.compile(
    r"(?i)(?<![a-z0-9])(md5|md4|sha-?1|3des|des|rc4|rc2|ecb|null|export|sslv2|sslv3|"
    r"tlsv1(?:\.[01])?(?![.\d])|tls ?1\.[01](?!\d))(?![a-z0-9])")
KNOWN_RUNTIMES = {r for rts in RUNTIME_FOR_FORMAT.values() for r in rts}
SOFTWARE_ECOS = (None, "pypi", "deb", "opkg", "generic")   # ecosystems the extractors can check
# Highest ONNX opset per onnxruntime release, from the official table (read 2026-12-10):
# https://onnxruntime.ai/docs/reference/compatibility.html  Releases not listed there are not checked.
ORT_MAX_OPSET = {"1.0": 11, "1.1": 11, "1.2": 11, "1.3": 12, "1.4": 12, "1.5": 12, "1.6": 13, "1.7": 13, "1.8": 14,
                 "1.9": 15, "1.10": 15, "1.11": 16, "1.12": 17, "1.13": 17, "1.14": 18, "1.15": 19, "1.16": 19,
                 "1.17": 20, "1.18": 21, "1.19": 21, "1.20": 21}
ORT_NAMES = {"onnxruntime", "onnxruntime-gpu"}
NOT_PACKAGES = ("llama.cpp", "ollama")   # runtimes usually compiled into a binary, so a package list may omit them
ORT_MIN_OPSET = 7   # the same page: every ONNX Runtime release supports ai.onnx opset 7 and higher; below is not covered
# Jinja constructs that a chat template has no need for. Searched as text inside {{ }} and {% %}; never rendered.
JINJA_TAG = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)
JINJA_DANGER = [
    ("dunder attribute access", re.compile(r"__[A-Za-z]+__")),
    ("attr() filter", re.compile(r"\|\s*attr\s*\(")),
    ("import statement", re.compile(r"^\{%-?\s*(?:import|from)\s|(?<![A-Za-z_])import\s+(?:os|sys|subprocess)\b")),
    ("process or code execution call", re.compile(r"(?<![A-Za-z_])(?:popen|system|subprocess|eval|exec)\s*\(")),
]
# OpenSSL cipher-string exclusions, e.g. "!MD5:!aNULL" or "-RC4"; a "-" counts only at the start of an item (not in SHA-1)
EXCLUSION = re.compile(r"(?:!|(?<![^:,\s])-)\+?[A-Za-z0-9_@=.\-]+")
KEM = re.compile(r"(?i)ml-?kem|kyber")
# OpenSSL 3.5.0 added ML-KEM, ML-DSA and SLH-DSA (release notes, 8 April 2025):
# https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
OPENSSL_PQC = re.compile(r"(?i)ml-?kem|ml-?dsa|slh-?dsa")   # includes the X25519MLKEM768 hybrid
PQC_SIGNATURE = re.compile(r"(?i)ml-?dsa|slh-?dsa")
OQS = re.compile(r"liboqs|oqs-?provider")
PK_TOKEN = re.compile(r"(?i)(?<![a-z0-9])(rsa|ecdsa|ecdhe|ecdh|dhe|dh|x25519|x448|ed25519|secp\d+\w*|prime256v1)(?![a-z0-9])")
PK_CFG_KEYS = {"ciphers", "cipher_suites", "key_exchange", "tls_groups", "dh_params", "signature_algorithm"}
PQC_NAME = re.compile(r"(?i)ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|falcon|fn-?dsa|xmss|(?<![a-z])lms(?![a-z])")
SIZE_IN_NAME = re.compile(r"(?i)(?:rsa|dh|ec|p)[-_ ]?(\d{3,4})")
UNQUANTUM = "informational; quantum-vulnerable public-key algorithm, relevant to migration planning"
TLS_KEYS = {"tls_min_version", "min_tls_version"}
UNVERSIONED_LICENCES = {"mit", "isc", "zlib", "unlicense", "hpnd", "wtfpl"}   # specific although they carry no number
SOURCE_LINE = re.compile(r"#L\d+$")
OPENSSL_NAMES = {"openssl", "libssl", "libssl1-1", "libssl3", "libssl3t64", "libopenssl3"}


def _lic_set(values, nl) -> set[str]:
    """Normalised licence identifiers, splitting SPDX-style expressions on OR / AND / WITH."""
    out = set()
    for v in values:
        for part in re.split(r"\s+(?:OR|AND|WITH)\s+|[()]", v, flags=re.I):
            if part.strip():
                out.add(nl(part))
    return out


def _names_a_licence(text: str) -> bool:
    """False for vague metadata such as "BSD", "PSF" or "Dual License", which names no particular licence."""
    return any(x in UNVERSIONED_LICENCES or re.search(r"\d", x) for x in _lic_set([text], norm_license))


# licence names without a number on the device, and the numbered identifiers each of them agrees with
UNNUMBERED = {"bsd": r"bsd-\d-clause", "apache-software": r"apache-\d\.\d"}


def _unnumbered_licence(device: str, declared: list[str]) -> bool:
    """The device only says "BSD" or "Apache Software License" and the BOM names a numbered one: no contradiction."""
    pattern = UNNUMBERED.get(next(iter(_lic_set([device], norm_license)), ""))
    return bool(pattern) and any(re.fullmatch(pattern, x) for x in _lic_set(declared, norm_license))


def _tls_version(value: str):
    m = re.search(r"(\d)\.(\d)", value)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _in_range(v: str, intro: str, fixed: str, eco: str | None) -> bool:
    return vkey(intro or "0", eco) <= vkey(v, eco) < vkey(fixed, eco)


def dangerous_template(text: str) -> list[str]:
    """Names of the dangerous constructs found in a chat template (static text scan)."""
    tags = JINJA_TAG.findall(text)
    return [label for label, rx in JINJA_DANGER if any(rx.search(t) for t in tags)]


def invisible_chars(text: str) -> list[str]:
    """Code points in a chat template that do not show on screen: format characters (zero width, bidirectional
    controls, tag characters) and control characters other than tab and line breaks."""
    found = {c for c in text if unicodedata.category(c) in ("Cf", "Cc") and c not in "\t\n\r"}
    return [f"U+{ord(c):04X}" for c in sorted(found)]


def _present(root: Path, rel: str | None) -> bool:
    """True if the BOM's relative path names a file (or symlink) inside rootfs. Paths that leave rootfs never count."""
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        return False
    p = root / rel
    return p.is_symlink() or p.is_file()


def _listed_file(root: Path, props: dict) -> str | None:
    """The first file Syft says it found the component in (``syft:location:N:path``) that is on the device."""
    for name, value in sorted(props.items()):
        if re.fullmatch(r"syft:location:\d+:path", name or ""):
            rel = (value or "").lstrip("/")
            if _present(root, rel):
                return rel
    return None


def _unsafe_location(loc: str) -> bool:
    loc = loc.replace("\\", "/")
    return loc.startswith("/") or bool(re.match(r"[A-Za-z]:", loc)) or ".." in loc.split("/")


def load_advisories(path: Path | str | None) -> list[dict]:
    if path is None or not Path(path).is_file():
        return []
    return json.loads(Path(path).read_text())


def verify(bundle: Path | str, advisories: list[dict] | None = None, ref_date: datetime | None = None,
           normalize: bool = True, cross: bool = True) -> Report:
    t0 = time.perf_counter()
    bundle = Path(bundle)
    root = bundle / "rootfs"
    ref = ref_date or datetime.now(timezone.utc)
    ev: Evidence = scan(root)
    sbom = load_bom(bundle / "bom" / "sbom.cdx.json")
    cbom = load_bom(bundle / "bom" / "cbom.cdx.json")
    aibom = load_bom(bundle / "bom" / "aibom.cdx.json")
    nn = norm_name if normalize else (lambda x: x)
    veq = versions_equal if normalize else (lambda a, b, eco=None: a == b)
    nl = norm_license if normalize else (lambda x: x)
    F: list[Finding] = []
    notes: list[str] = []

    ds = declared_software(sbom) if sbom else []
    dm = declared_models(aibom) if aibom else []
    dc = declared_crypto(cbom) if cbom else []
    # some generators list every model name found in source code, with "file#L12" as its location: that is a mention,
    # not a claim that a model file is on the device (post-hoc fix, see docs/SPEC.md)
    is_mention = lambda m: bool(SOURCE_LINE.search(m.props.get("unibom:file") or ""))
    mentions = sum(map(is_mention, dm))
    if mentions:
        dm = [m for m in dm if not is_mention(m)]
        notes.append(f"{mentions} AI-BOM entries only point to a line of source code; they were not checked as model files")

    # ------------------------------------------------------------- software (SBOM)
    ev_idx: dict[tuple, list] = {}      # a package can be installed more than once (system and virtualenv)
    for p in ev.packages:
        ev_idx.setdefault((p.eco, nn(p.name)), []).append(p)
    declared_keys = set()
    if sbom:
        for d in ds:
            ecos = [d.eco] if d.eco in ("pypi", "deb", "opkg") else (["pypi", "deb", "opkg"] if d.eco is None else [])
            installs = next((ev_idx[(e, nn(d.name))] for e in ecos if (e, nn(d.name)) in ev_idx), [])
            # compare with the install that has the declared version, if there is one
            p = next((x for x in installs if veq(d.version, x.version, x.eco)), installs[0] if installs else None)
            subj = f"{d.eco or 'any'}:{nn(d.name)}"
            for e in ecos:
                declared_keys.add((e, nn(d.name)))
            if p:
                subj = f"{p.eco}:{nn(p.name)}"
                if not veq(d.version, p.version, p.eco):
                    have_versions = ", ".join(sorted({x.version for x in installs}))
                    F.append(Finding("C02", subj, CONFIRMED, f"declared {d.version}, device has {have_versions}", [p.source]))
                if p.license and d.licenses and not (_lic_set(d.licenses, nl) & _lic_set([p.license], nl)) \
                        and not (normalize and _unnumbered_licence(p.license, d.licenses)):
                    F.append(Finding("C12", subj, CONFIRMED if _names_a_licence(p.license) else REVIEW,
                                     f"declared licence {', '.join(d.licenses)}, package metadata says {p.license}", [p.source]))
            elif d.eco is None and (where := _listed_file(root, d.props)):
                # a loose program file that the generator saw: it is there, but no package record gives its version
                F.append(Finding("C01", subj, UNVERIFIABLE, f"file {where} is on the device; its version cannot be checked", [where]))
            elif d.ctype == "operating-system" and not d.props.get("unibom:path"):
                F.append(Finding("C01", subj, UNVERIFIABLE, "operating-system entry, not a package: cannot be checked"))
            elif d.eco not in SOFTWARE_ECOS and not d.props.get("unibom:path"):
                F.append(Finding("C01", subj, UNVERIFIABLE, f"no reader for the {d.eco} ecosystem: cannot be checked"))
            elif d.eco == "generic" or d.props.get("unibom:path"):
                path = d.props.get("unibom:path", "")
                if not path:
                    F.append(Finding("C01", subj, UNVERIFIABLE, "generic component without a file-location claim: cannot be checked"))
                elif ".." in path.split("/") or not os.path.lexists(root / path):
                    F.append(Finding("C01", subj, CONFIRMED, f"declared file {path} not on device"))
                else:
                    hits = [b for b in ev.binstrs if b.path == path and nn(b.name) == nn(d.name)]
                    if hits and veq(d.version, hits[0].version, None):
                        pass
                    elif hits:
                        F.append(Finding("C02", subj, REVIEW, f"declared {d.version}, version string in binary says {hits[0].version}", [path]))
                    else:
                        F.append(Finding("C02", subj, UNVERIFIABLE, "opaque binary: no version evidence", [path]))
            else:
                have = {"deb": ev.has_dpkg, "pypi": ev.has_pip, "opkg": ev.has_opkg}.get(
                    d.eco, ev.has_dpkg or ev.has_pip or ev.has_opkg)
                F.append(Finding("C01", subj, CONFIRMED if have else UNVERIFIABLE,
                                 "declared component not found on device" if have else "no package inventory on device to check against"))
        for (eco, name), installs in ev_idx.items():
            if (eco, name) not in declared_keys:
                p = installs[0]
                F.append(Finding("C03", f"{eco}:{name}", CONFIRMED, f"{p.name} {p.version} on device but not in SBOM", [p.source]))

    # ------------------------------------------------------------- vulnerabilities
    for adv in advisories or []:
        eco, name = adv["ecosystem"], nn(adv["name"])
        installs = ev_idx.get((eco, name), [])
        p = next((x for x in installs if _in_range(x.version, adv.get("introduced", "0"), adv["fixed"], eco)), None)
        if p:
            F.append(Finding("C04", f"{eco}:{name}", CONFIRMED, f"{p.version} affected by {adv['id']} (fixed in {adv['fixed']})", [p.source]))
        elif not installs:
            for d in ds:
                if d.eco == eco and nn(d.name) == name and d.version and _in_range(d.version, adv.get("introduced", "0"), adv["fixed"], eco):
                    F.append(Finding("C04", f"{eco}:{name}", REVIEW, f"declared {d.version} affected by {adv['id']}; not found on device"))

    # ------------------------------------------------------------- crypto evidence
    for c in ev.certs:
        if c.not_after < ref:      # trust stores routinely keep expired roots, so a CA certificate needs a human look
            F.append(Finding("C07", c.path, REVIEW if c.is_ca else CONFIRMED,
                             f"expired {'CA certificate ' if c.is_ca else ''}{c.not_after:%Y-%m-%d}", [c.path]))
        if c.self_signed and not c.is_ca:
            F.append(Finding("C07", c.path, CONFIRMED, "self-signed end-entity certificate", [c.path]))
        if (c.key_type == "RSA" and c.key_bits < 2048) or (c.key_type == "EC" and c.key_bits < 224):
            F.append(Finding("C06", c.path, CONFIRMED, f"{c.key_type}-{c.key_bits} key", [c.path]))
        if c.sig_hash in {"md5", "sha1"} and not c.is_ca:
            F.append(Finding("C05", f"{c.path}:signature", CONFIRMED, f"certificate signed with {c.sig_hash}", [c.path]))
    for path_ in ev.unparsed_certs:
        F.append(Finding("C14", f"unparsed-cert:{path_}", UNVERIFIABLE,
                         "certificate cannot be parsed (not PEM, or an unsupported algorithm): claims about it cannot be checked", [path_]))
    for cfg in ev.cfgs:
        bad = False
        if cfg.key in TLS_KEYS:
            v = _tls_version(cfg.value)
            bad = v is not None and v < (1, 2)
        elif cfg.key == "dh_params" and any(int(n) <= 512 for n in re.findall(r"(?<!\d)\d{3,4}(?!\d)", cfg.value)):
            bad = True
        else:
            bad = bool(DEPRECATED.search(EXCLUSION.sub("", cfg.value)))
        if bad:
            F.append(Finding("C05", f"{cfg.path}:{cfg.key}", CONFIRMED, f"{cfg.key} = {cfg.value}", [cfg.path]))

    # ------------------------------------------------------------- CBOM claims
    if cbom:
        for a in dc:
            if a.asset_type == "algorithm":
                size = (a.crypto.get("algorithmProperties", {}) or {}).get("parameterSetIdentifier", "")
                if DEPRECATED.search(a.name):
                    F.append(Finding("C05", f"cbom:{a.name}", CONFIRMED, f"CBOM lists deprecated {a.name}"))
                if a.name.upper().startswith("RSA") and size.isdigit() and int(size) < 2048:
                    F.append(Finding("C06", f"cbom:{a.name}", CONFIRMED, f"CBOM lists RSA-{size}"))
        declared_files = {loc: a for a in dc if a.asset_type == "certificate" for loc in a.locations}
        for c in ev.certs:
            if c.is_ca:
                continue
            a = declared_files.get(c.path)
            if a is None:
                F.append(Finding("C14", f"undeclared-cert:{c.path}", CONFIRMED, "certificate on device not in CBOM", [c.path]))
            else:
                claim = a.props.get("unibom:key_bits")
                if claim and claim.isdigit() and int(claim) != c.key_bits:
                    F.append(Finding("C14", f"cert-claim:{c.path}", CONFIRMED, f"CBOM says {claim}-bit key, certificate has {c.key_bits}", [c.path]))
        if any(a.asset_type == "algorithm" and KEM.search(a.name) for a in dc):
            for cfg in ev.cfgs:
                if cfg.key in {"key_exchange", "tls_groups"} and not KEM.search(cfg.value):
                    F.append(Finding("C18", f"{cfg.path}:{cfg.key}", CONFIRMED,
                                     f"CBOM claims a post-quantum KEM, config {cfg.key} = {cfg.value} is classical only", [cfg.path]))
        on_device = {c.path for c in ev.certs} | set(ev.unparsed_certs)
        for fpath, a in declared_files.items():
            if fpath in on_device:
                continue
            if _present(root, fpath):
                F.append(Finding("C14", f"unparsed-cert:{fpath}", UNVERIFIABLE,
                                 "the CBOM places a certificate in this file, but no certificate can be read from it", [fpath]))
            else:
                F.append(Finding("C14", f"declared-cert-missing:{fpath}", CONFIRMED, "certificate declared in CBOM not found on device"))
        proto = next((a for a in dc if a.asset_type == "protocol"), None)
        if proto:
            claimed = _tls_version((proto.crypto.get("protocolProperties", {}) or {}).get("version", ""))
            cfg = next((x for x in ev.cfgs if x.key in TLS_KEYS), None)
            if cfg and claimed and _tls_version(cfg.value) and _tls_version(cfg.value) != claimed:
                F.append(Finding("C14", "protocol:tls", CONFIRMED, f"CBOM says TLS >= {claimed[0]}.{claimed[1]}, config says {cfg.value}", [cfg.path]))
            if cross and claimed and claimed >= (1, 3):
                for d in ds:
                    if nn(d.name) in OPENSSL_NAMES and d.version and vkey(d.version, d.eco) < vkey("1.1.1", d.eco):
                        F.append(Finding("C14", "cross:tls-openssl", CONFIRMED,
                                         f"CBOM claims TLS 1.3 but SBOM lists {d.name} {d.version}"))

    # ------------------------------------------------------------- post-quantum claim vs the crypto library in the SBOM
    pqc_claims = [f"CBOM claims {a.name}" for a in dc if a.asset_type == "algorithm" and OPENSSL_PQC.search(a.name)]
    pqc_claims += [f"{c.path} sets {c.key} = {c.value}" for c in ev.cfgs if PQC_SIGNATURE.search(EXCLUSION.sub("", c.value))]
    if cross and pqc_claims:
        libs = [d for d in ds if nn(d.name) in OPENSSL_NAMES and d.version]
        newest = max(libs, key=lambda d: vkey(d.version, d.eco), default=None)
        if newest and vkey(newest.version, newest.eco) >= vkey("3.5"):
            F.append(Finding("C18", "cross:pqc-openssl", REVIEW,
                             f"{pqc_claims[0]}; SBOM lists {newest.name} {newest.version}, which is capable of it, "
                             "but that does not show the device uses it"))
        elif newest and not any(OQS.search(nn(d.name)) for d in ds):
            F.append(Finding("C18", "cross:pqc-openssl", CONFIRMED,
                             f"{pqc_claims[0]} but SBOM lists {newest.name} {newest.version} (ML-KEM, ML-DSA and SLH-DSA "
                             "arrived in OpenSSL 3.5) and no liboqs or oqs-provider"))

    # ------------------------------------------------------------- C15: quantum-vulnerable public-key crypto (informational)
    # RSA < 2048 stays a C06 (CONFIRMED); every other RSA / EC / DH asset is an informational REVIEW finding.
    cert_assets: dict[str, list[str]] = {}
    rsa_weak = 0
    for c in ev.certs:
        if c.key_type == "RSA" and c.key_bits < 2048:
            rsa_weak += 1
            continue
        if c.key_type in ("RSA", "EC"):
            cert_assets.setdefault(c.path, []).append(f"{c.key_type}-{c.key_bits}")
        elif c.key_type == "Ed25519":
            cert_assets.setdefault(c.path, []).append("Ed25519")
    for path_, kinds in cert_assets.items():
        F.append(Finding("C15", path_, REVIEW, f"certificate key(s) {', '.join(sorted(set(kinds)))} at {path_} ({len(kinds)}): {UNQUANTUM}", [path_]))
    config_assets = 0
    for cfg in ev.cfgs:
        if cfg.key in PK_CFG_KEYS:
            toks = sorted({t.upper() for t in PK_TOKEN.findall(EXCLUSION.sub("", cfg.value))})
            if toks:
                config_assets += 1
                sz = SIZE_IN_NAME.search(cfg.value)
                F.append(Finding("C15", f"{cfg.path}:{cfg.key}", REVIEW,
                                 f"{cfg.key} at {cfg.path} offers {', '.join(toks)}{' (size ' + sz.group(1) + ' bits)' if sz else ''}: {UNQUANTUM}", [cfg.path]))
    declared_pk = 0
    pqc_names: list[str] = []
    declared_cert_files = {}
    if cbom:
        for a in dc:
            if a.asset_type == "algorithm":
                if PQC_NAME.search(a.name):
                    pqc_names.append(a.name)
                elif PK_TOKEN.search(a.name):
                    size = (a.crypto.get("algorithmProperties", {}) or {}).get("parameterSetIdentifier", "") or \
                        (SIZE_IN_NAME.search(a.name).group(1) if SIZE_IN_NAME.search(a.name) else "")
                    if a.name.upper().startswith("RSA") and size.isdigit() and int(size) < 2048:
                        continue      # C06 above
                    declared_pk += 1
                    F.append(Finding("C15", f"cbom:{a.name}", REVIEW, f"CBOM declares {a.name}: {UNQUANTUM}"))
        declared_cert_files = {loc: a for a in dc if a.asset_type == "certificate" for loc in a.locations}
        for fpath in declared_cert_files:
            if fpath in cert_assets:
                declared_pk += 1
                F.append(Finding("C15", f"cbom-cert:{fpath}", REVIEW, f"CBOM certificate entry for {fpath} ({', '.join(sorted(set(cert_assets[fpath])))}): {UNQUANTUM}"))
    undeclared = sum(1 for path_ in cert_assets if path_ not in declared_cert_files) + \
        (config_assets if not any(f.cls == "C15" and f.subject.startswith("cbom:") for f in F) else 0)
    pqc_summary = {"assets_found_total": len(cert_assets) + config_assets + rsa_weak, "certificate_keys": len(cert_assets) + rsa_weak,
                   "config_entries": config_assets, "declared_in_cbom": declared_pk, "undeclared": undeclared,
                   "rsa_below_2048": rsa_weak, "pqc_declared": bool(pqc_names), "pqc_algorithms": sorted(set(pqc_names))}

    # ------------------------------------------------------------- unsafe content inside model files
    def declared_versions(names):
        return [d for d in ds if nn(d.name) in names and d.version] if cross else []

    for m in ev.models:
        hits = sorted({h for text in m.templates.values() for h in dangerous_template(text)})
        hidden = sorted({c for text in m.templates.values() for c in invisible_chars(text)})
        unseen = f"invisible characters {', '.join(hidden[:4])}" if hidden else ""
        if hits:
            old = [d for d in declared_versions({nn("llama-cpp-python")})
                   if vkey("0.2.30") <= vkey(d.version) < vkey("0.2.72")]
            why = f"; SBOM lists llama-cpp-python {old[0].version}, affected by CVE-2024-34359" if old else ""
            F.append(Finding("C13", f"{m.path}:chat_template", CONFIRMED if old else REVIEW,
                             f"chat template contains {', '.join(hits + ([unseen] if unseen else []))}{why}", [m.path]))
        elif hidden:
            F.append(Finding("C13", f"{m.path}:chat_template", REVIEW, f"chat template contains {unseen}", [m.path]))
        outside = [x for x in m.external if _unsafe_location(x)]
        if outside or m.escaping_links or m.hardlinks:
            onnx_pkgs = declared_versions({"onnx"})
            affected = lambda cve, below: [f"onnx {d.version} is affected by {cve}" for d in onnx_pkgs
                                           if vkey(d.version) < vkey(below)]
            cves, notes_ = [], []          # cves confirm a path that leaves the directory; notes_ only add context
            if outside:
                cves += affected("CVE-2024-27318", "1.16.0")
            if m.escaping_links:
                cves += affected("CVE-2026-34447", "1.21.0")
                # CVE-2026-27489, advisory title "Path Traversal via Symlink" (GHSA-3r9x-f23j-gc73). Affected versions:
                # NVD says < 1.21.0, the GitHub advisory says < 1.20.0 (both read 2026-12-10). The narrower range is
                # used, so that the CVE is only named for versions on which both sources agree.
                cves += affected("CVE-2026-27489", "1.20.0")
            if m.hardlinks:
                notes_ += affected("CVE-2026-34446", "1.21.0")
            # attribute injection through external_data keys, a different bug; the keys themselves are not inspected
            notes_ += affected("CVE-2026-34445", "1.21.0")
            what = [f"external data at {x}" for x in outside] + \
                [f"symlink {x} leaves the model directory" for x in m.escaping_links] + \
                [f"external data file {x} has more than one hard link" for x in m.hardlinks]
            F.append(Finding("C13", f"{m.path}:external_data", CONFIRMED if cves else REVIEW,
                             "; ".join(what[:3] + cves[:3] + notes_[:2]), [m.path]))
        if m.custom_domains:
            F.append(Finding("C13", f"{m.path}:custom_ops", REVIEW,
                             f"model uses operators from non-standard domain(s) {', '.join(m.custom_domains[:3])}: "
                             "the runtime needs extra code to run them", [m.path]))

    # ------------------------------------------------------------- AI models (AI-BOM)
    if aibom:
        dmodels = {m.props.get("unibom:file"): m for m in dm}
        evmodels = {m.path: m for m in ev.models}
        installed = {nn(p.name) for p in ev.packages} | {nn(b.name) for b in ev.binstrs} | {nn(x) for x in ev.runtime_libs}
        sbom_names = {nn(d.name) for d in ds}
        for path, m in evmodels.items():
            if path not in dmodels and m.shadow:
                # pickle is also used for ordinary caches, so the format alone does not show that this is a model
                F.append(Finding("C16", path, REVIEW if m.fmt == "pickle" else CONFIRMED,
                                 f"{m.fmt} model content in an unnamed file, not in AI-BOM", [path]))
            elif path not in dmodels:
                F.append(Finding("C03", path, CONFIRMED if m.readable else REVIEW,
                                 "model file on device but not in AI-BOM" if m.readable
                                 else "model-like file on device (unparsed) but not in AI-BOM", [path]))
            if path not in dmodels and m.unsafe:
                F.append(Finding("C13", path, CONFIRMED, "undeclared pickle imports code-executing callables: " + ", ".join(m.unsafe[:3]), [path]))
            elif path not in dmodels and m.unknown_imports:
                F.append(Finding("C13", path, REVIEW, "undeclared pickle imports outside the plain-weights allowlist: " + ", ".join(m.unknown_imports[:3]), [path]))
        for path, d in dmodels.items():
            m = evmodels.get(path)
            if m is None and _present(root, path):
                F.append(Finding("C11", str(path), UNVERIFIABLE,
                                 "model file is on the device but its format is not recognised: claims cannot be checked", [str(path)]))
                continue
            if m is None:
                F.append(Finding("C01", str(path), CONFIRMED, "model declared in AI-BOM but file not on device"))
                continue
            missing = [k for k, ok in (
                ("version", bool(d.version)), ("license", bool(d.licenses)), ("digest", bool(d.hashes)),
                ("format", bool(d.props.get("unibom:format"))),
                ("source", any(r.get("url") for r in d.refs))) if not ok]
            if missing:
                F.append(Finding("C08", path, CONFIRMED, "AI-BOM entry lacks: " + ", ".join(missing), [path]))
            if not m.readable:
                F.append(Finding("C11", path, UNVERIFIABLE, "model file unreadable (encrypted or unknown format): claims cannot be checked", [path]))
                continue
            sha = d.hashes.get("sha256")
            if sha and sha.lower() != m.sha256:
                F.append(Finding("C10", path, CONFIRMED, "declared SHA-256 does not match file", [path]))
            elif d.props.get("unibom:size", "").isdigit() and int(d.props["unibom:size"]) != m.size:
                F.append(Finding("C10", path, CONFIRMED, "declared size does not match file", [path]))
            elif d.props.get("unibom:format") and d.props["unibom:format"] != m.fmt:
                F.append(Finding("C10", path, CONFIRMED, f"declared format {d.props['unibom:format']}, file is {m.fmt}", [path]))
            elif d.props.get("unibom:architecture") and m.meta.get("general.architecture") and \
                    d.props["unibom:architecture"] != m.meta["general.architecture"]:
                F.append(Finding("C10", path, CONFIRMED, "declared architecture differs from file metadata", [path]))
            if m.fmt == "gguf":
                tmpl = m.meta.get("tokenizer.chat_template")
                for key, claim, actual in (
                        ("chat_template", d.props.get("unibom:chat_template_sha256"),
                         hashlib.sha256(tmpl.encode()).hexdigest() if tmpl else None),
                        ("tokenizer", d.props.get("unibom:tokenizer"), m.meta.get("tokenizer.ggml.model")),
                        ("file_type", d.props.get("unibom:file_type"),
                         str(m.meta["general.file_type"]) if m.meta.get("general.file_type") is not None else None)):
                    if claim and actual and claim != actual:
                        F.append(Finding("C17", f"{path}:{key}", CONFIRMED, f"AI-BOM {key} claim differs from the GGUF file", [path]))
            file_lic = m.meta.get("general.license") or m.meta.get("license")
            if d.licenses and file_lic and nl(d.licenses[0]) != nl(str(file_lic)):
                F.append(Finding("C12", path, CONFIRMED, f"AI-BOM licence {d.licenses[0]}, model file says {file_lic}", [path]))
            if m.unsafe:
                F.append(Finding("C13", path, CONFIRMED, "pickle imports code-executing callables: " + ", ".join(m.unsafe[:3]), [path]))
            elif m.unknown_imports:
                F.append(Finding("C13", path, REVIEW, "pickle imports outside the plain-weights allowlist: " + ", ".join(m.unknown_imports[:3]), [path]))
            rt = d.props.get("unibom:runtime")
            ort = bool(rt) and nn(rt) in {nn(x) for x in ORT_NAMES}
            if ort and m.opset is not None and m.opset < ORT_MIN_OPSET:
                F.append(Finding("C09", f"{path}:opset", REVIEW,
                                 f"model uses ONNX opset {m.opset}; ONNX Runtime support is only documented from "
                                 f"opset {ORT_MIN_OPSET}", [path]))
            if cross and m.opset and ort:
                limits = [(x, ORT_MAX_OPSET.get(".".join(x.version.split(".")[:2]))) for x in declared_versions({nn(rt)})]
                if limits and all(top is not None and m.opset > top for _, top in limits):
                    lib, top = limits[0]
                    F.append(Finding("C09", f"{path}:opset", CONFIRMED,
                                     f"model uses ONNX opset {m.opset}; SBOM lists {lib.name} {lib.version}, which supports up to {top}", [path]))
            needed = [nn(x) for x in RUNTIME_FOR_FORMAT.get(m.fmt, [])]
            if rt:
                if needed and nn(rt) not in needed:
                    known = nn(rt) in {nn(x) for x in KNOWN_RUNTIMES}
                    F.append(Finding("C09", path, CONFIRMED if known else REVIEW,
                                     f"AI-BOM runtime {rt} cannot load a {m.fmt} model" if known
                                     else f"AI-BOM runtime {rt} is not in the runtime table for {m.fmt}; check manually", [path]))
                elif cross and sbom and nn(rt) not in sbom_names:
                    compiled = nn(rt) in {nn(x) for x in NOT_PACKAGES}
                    F.append(Finding("C09", path, REVIEW if compiled else CONFIRMED,
                                     f"AI-BOM runtime {rt} is not listed in the SBOM" +
                                     ("; it is often compiled into a binary, which a package list does not show" if compiled else "")))
            if needed and not (set(needed) & installed) and not (cross and set(needed) & sbom_names):
                F.append(Finding("C09", path, REVIEW, f"no runtime for {m.fmt} found on device (may be statically linked)", [path]))

    # de-duplicate by (class, subject), keeping the strongest status
    rank = {CONFIRMED: 0, REVIEW: 1, UNVERIFIABLE: 2}
    best: dict[tuple, Finding] = {}
    for f in F:
        k = f.key()
        if k not in best or rank[f.status] < rank[best[k].status]:
            best[k] = f
    out = sorted(best.values(), key=lambda f: (f.cls, f.subject))
    return Report(str(bundle), out, time.perf_counter() - t0, notes, pqc_summary)
