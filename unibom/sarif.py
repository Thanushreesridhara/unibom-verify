"""SARIF 2.1.0 export, so that CI systems (for example GitHub code scanning) can show the findings.

Levels: CONFIRMED -> error, REVIEW -> warning, UNVERIFIABLE -> note. Informational classes are always notes.
A finding points to the device file that is its evidence, or, if it only concerns a claim, to the BOM that makes it.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .model import CLASSES, CONFIRMED, INFORMATIONAL, REVIEW, UNVERIFIABLE, Finding, Report

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {CONFIRMED: "error", REVIEW: "warning", UNVERIFIABLE: "note"}


def _bom_for(f: Finding) -> str:
    if f.subject.startswith("cbom") or f.cls in {"C05", "C06", "C07", "C14", "C15", "C18"}:
        return "cbom"
    if f.cls in {"C08", "C09", "C10", "C11", "C13", "C16", "C17"} or f.subject.startswith("opt/"):
        return "aibom"
    return "sbom"


def _uri(report: Report, f: Finding) -> str:
    """Path of the evidence, relative to the working directory when the bundle is inside it."""
    bundle = Path(report.bundle)
    if bundle.is_absolute() and bundle.is_relative_to(Path.cwd()):
        bundle = bundle.relative_to(Path.cwd())
    inside = f"rootfs/{f.sources[0]}" if f.sources else f"bom/{_bom_for(f)}.cdx.json"
    return quote((bundle / inside).as_posix().lstrip("/"))


def to_sarif(report: Report) -> dict:
    used = sorted({f.cls for f in report.findings})
    rules = [{"id": c, "name": c, "shortDescription": {"text": CLASSES[c]}} for c in used]
    results = [{
        "ruleId": f.cls,
        "ruleIndex": used.index(f.cls),
        "level": "note" if f.cls in INFORMATIONAL else LEVEL[f.status],
        "message": {"text": f"{f.status}: {f.subject}: {f.message}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(report, f)}, "region": {"startLine": 1}}}],
        "partialFingerprints": {"unibomFinding/v1": f"{f.cls}:{f.subject}"},
        "properties": {"status": f.status, "subject": f.subject},
    } for f in report.findings]
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "UniBOM-Verify", "version": __version__,
                            "informationUri": "https://github.com/Thanushreesridhara/unibom-verify", "rules": rules}},
        "results": results,
    }]}


def dumps(report: Report) -> str:
    return json.dumps(to_sarif(report), indent=2)
