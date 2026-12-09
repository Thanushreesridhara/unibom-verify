"""CycloneDX 1.6 VEX export of the C04 (vulnerable component) findings.

Presence of an affected version on the device does not show that the vulnerable code is reachable, so every
entry is ``in_triage``; the verification status (CONFIRMED / REVIEW) is carried in the analysis detail.
Advisory IDs in the benchmark start with ``SYN-`` and are synthetic.
"""
from __future__ import annotations

import json
import re
import uuid

from .model import Report

_ADV = re.compile(r"affected by (\S+?) \(|affected by (\S+?);")


def to_vex(report: Report, serial: str | None = None) -> dict:
    vulns = []
    for f in report.findings:
        if f.cls != "C04":
            continue
        m = _ADV.search(f.message)
        adv = next((g for g in m.groups() if g), None) if m else None
        if not adv:
            continue
        vulns.append({
            "id": adv,
            "source": {"name": "unibom advisory list"},
            "analysis": {"state": "in_triage",
                         "detail": f"{f.status}: {f.message}. Presence of the affected version only; reachability not assessed."},
            "affects": [{"ref": f.subject}],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "serialNumber": serial or f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, report.bundle)}",
            "vulnerabilities": vulns}


def dumps(report: Report) -> str:
    return json.dumps(to_vex(report), indent=2)
