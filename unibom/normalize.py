"""Name, version and licence normalisation.

Real BOMs and real devices disagree in harmless ways (``PyYAML`` vs ``pyyaml``, Debian epochs and
revisions, ``Apache License 2.0`` vs ``Apache-2.0``). Without normalisation a verifier drowns in
false positives, so this module is part of the method, not a detail.
"""
from __future__ import annotations

import re

try:  # packaging is only used for PEP 440 comparison; fall back to a tolerant tuple compare
    from packaging.version import InvalidVersion, Version
except Exception:  # pragma: no cover
    Version = None  # type: ignore
    InvalidVersion = Exception  # type: ignore


def norm_name(name: str) -> str:
    """PEP 503 style normalisation; also lower-cases Debian package names."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def deb_upstream(v: str) -> str:
    """Strip Debian epoch and revision: ``1:1.2.11.dfsg-2+deb11u2`` -> ``1.2.11``."""
    v = re.sub(r"^\d+:", "", v.strip())
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    v = re.sub(r"\.dfsg\w*", "", v)
    v = re.sub(r"[+~](dfsg|ds|git|deb|b)\w*.*$", "", v)
    return v


def _clean(v: str, eco: str | None) -> str:
    v = v.strip().lstrip("vV")
    if eco == "deb":
        v = deb_upstream(v)
    return v


def versions_equal(a: str, b: str, eco: str | None = None) -> bool:
    a, b = _clean(a, eco), _clean(b, eco)
    if a == b:
        return True
    if Version is not None:
        try:
            return Version(a) == Version(b)
        except InvalidVersion:
            pass
    return a.lower() == b.lower()


def vkey(v: str, eco: str | None = None) -> tuple:
    """Sortable key for ordering versions such as ``1.1.1w`` or ``2022.83``."""
    parts = re.findall(r"\d+|[a-zA-Z]+", _clean(v, eco))
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in parts)


_LIC_RULES = [
    (re.compile(r"apache.*2"), "apache-2.0"),
    (re.compile(r"^mit"), "mit"),
    (re.compile(r"bsd.*(3|three)|3-?clause"), "bsd-3-clause"),
    (re.compile(r"bsd.*(2|two)|2-?clause"), "bsd-2-clause"),
    (re.compile(r"^(epl|eclipse).*2"), "epl-2.0"),
    (re.compile(r"hpnd|historical permission"), "hpnd"),
]


def norm_license(s: str) -> str:
    t = s.strip().lower().replace("licence", "license")
    t = re.sub(r"\blicense\b", "", t).strip(" -_")
    for rx, canon in _LIC_RULES:
        if rx.search(t):
            return canon
    m = re.search(r"(l|a)?gpl[-\s_v]*(\d(?:\.\d)?)", t)
    if m:
        return f"{m.group(1) or ''}gpl-{m.group(2)}"
    return re.sub(r"[\s_]+", "-", t)
