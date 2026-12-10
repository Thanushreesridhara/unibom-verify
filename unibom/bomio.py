"""Read declared claims from CycloneDX 1.6 JSON (SBOM, CBOM and ML-BOM / AI-BOM).

Only a documented subset of fields is used; custom ``unibom:*`` properties carry the few claims
that CycloneDX has no standard field for (file path on the device, declared runtime, format).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

PURL_RE = re.compile(r"^pkg:([a-z0-9.+-]+)/(?:[^@/?#]+/)?([^@?#]+)(?:@([^?#]+))?")
SOFT_TYPES = {"library", "application", "framework", "operating-system", "firmware"}


def parse_purl(purl: str | None):
    m = PURL_RE.match(purl or "")
    if not m:
        return None
    return m.group(1), unquote(m.group(2)), unquote(m.group(3) or "")


PATH_PROPS = {"unibom:file", "unibom:path"}


def _props(comp: dict) -> dict:
    out = {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}
    for k in PATH_PROPS & out.keys():       # "/opt/x" means /opt/x on the device, never on the machine running the check
        out[k] = (out[k] or "").lstrip("/")
    return out


def _licenses(comp: dict) -> list[str]:
    out = []
    for item in comp.get("licenses", []) or []:
        if "license" in item:
            lic = item["license"]
            out.append(lic.get("id") or lic.get("name") or "")
        elif "expression" in item:
            out.append(item["expression"])
    return [x for x in out if x]


@dataclass
class DSoft:
    name: str
    version: str
    eco: str | None
    licenses: list[str]
    props: dict
    ctype: str = "library"


@dataclass
class DModel:
    name: str
    version: str
    hashes: dict
    licenses: list[str]
    props: dict
    refs: list[dict]


@dataclass
class DCrypto:
    name: str
    asset_type: str
    crypto: dict
    props: dict
    locations: list[str] = field(default_factory=list)   # file paths on the device (unibom:file and evidence.occurrences)


def load_bom(path: Path | str | None) -> dict | None:
    if path is None:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    return json.loads(p.read_text())


def declared_software(bom: dict) -> list[DSoft]:
    out = []
    for c in bom.get("components", []) or []:
        if c.get("type") not in SOFT_TYPES:
            continue
        pu = parse_purl(c.get("purl"))
        eco = pu[0] if pu else None
        name = pu[1] if pu else c.get("name", "")
        version = (pu[2] if pu and pu[2] else c.get("version", "")) or ""
        out.append(DSoft(name, version, eco, _licenses(c), _props(c), c.get("type")))
    return out


def declared_models(bom: dict) -> list[DModel]:
    out = []
    for c in bom.get("components", []) or []:
        if c.get("type") != "machine-learning-model":
            continue
        hashes = {h.get("alg", "").lower().replace("-", ""): h.get("content", "") for h in c.get("hashes", []) or []}
        out.append(DModel(c.get("name", ""), c.get("version", "") or "", hashes, _licenses(c), _props(c),
                          c.get("externalReferences", []) or []))
    return out


def declared_crypto(bom: dict) -> list[DCrypto]:
    out = []
    for c in bom.get("components", []) or []:
        if c.get("type") != "cryptographic-asset":
            continue
        cp = c.get("cryptoProperties", {}) or {}
        props = _props(c)
        occurrences = (c.get("evidence") or {}).get("occurrences") or []
        paths = [props.get("unibom:file")] + [o.get("location") for o in occurrences if isinstance(o, dict)]
        locations = list(dict.fromkeys(x.lstrip("/") for x in paths if x))
        out.append(DCrypto(c.get("name", ""), cp.get("assetType", ""), cp, props, locations))
    return out
