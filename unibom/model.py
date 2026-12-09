"""Findings, verification taxonomy and report types."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

CONFIRMED = "CONFIRMED"      # supported by deterministic evidence from the device or the BOMs
REVIEW = "REVIEW"            # heuristic or partial evidence; a human should check
UNVERIFIABLE = "UNVERIFIABLE"  # evidence is not accessible (encrypted, opaque, missing inventory)

CLASSES = {
    "C01": "Missing component: declared but not found on the device",
    "C02": "Incorrect component version (or version not checkable)",
    "C03": "Undeclared dependency: present on the device, absent from the BOM",
    "C04": "Vulnerable component (against an advisory list)",
    "C05": "Deprecated cryptographic primitive or protocol version",
    "C06": "Weak key size",
    "C07": "Expired or self-signed certificate",
    "C08": "Missing AI model metadata in the AI-BOM",
    "C09": "Inconsistent AI model / runtime dependency",
    "C10": "AI model claim contradicted by the model file (digest, size, format, architecture)",
    "C11": "Unverifiable provenance claim (model file unreadable, for example encrypted)",
    "C12": "Wrong or missing licence information",
    "C13": "Unsafe model format (code-executing pickle opcodes)",
    "C14": "CBOM inconsistent with device evidence or with the SBOM",
    "C15": "CBOM claims a post-quantum KEM but the TLS configuration offers only classical key exchange",
    "C16": "Shadow AI model: model content in a file without model name or extension, absent from the AI-BOM",
    "C17": "GGUF chat template, tokenizer or file type differs from the AI-BOM claim",
}


@dataclass
class Finding:
    cls: str
    subject: str
    status: str
    message: str
    sources: list[str] = field(default_factory=list)

    def key(self) -> tuple[str, str]:
        return (self.cls, self.subject)


@dataclass
class Report:
    bundle: str
    findings: list[Finding]
    runtime_s: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "bundle": self.bundle,
                "runtime_s": round(self.runtime_s, 4),
                "summary": self.summary(),
                "findings": [asdict(f) for f in self.findings],
                "notes": self.notes,
            },
            indent=2,
        )

    def summary(self) -> dict:
        out: dict[str, int] = {CONFIRMED: 0, REVIEW: 0, UNVERIFIABLE: 0}
        for f in self.findings:
            out[f.status] += 1
        return out

    def to_markdown(self) -> str:
        lines = [f"# UniBOM verification report: {self.bundle}", ""]
        s = self.summary()
        lines.append(f"Confirmed: {s[CONFIRMED]}  |  Needs review: {s[REVIEW]}  |  Unverifiable: {s[UNVERIFIABLE]}")
        lines.append("")
        for status in (CONFIRMED, REVIEW, UNVERIFIABLE):
            rows = [f for f in self.findings if f.status == status]
            if not rows:
                continue
            lines += [f"## {status} ({len(rows)})", "", "| Class | Subject | Detail |", "|---|---|---|"]
            for f in rows:
                lines.append(f"| {f.cls} {CLASSES[f.cls].split(':')[0]} | `{f.subject}` | {f.message} |")
            lines.append("")
        return "\n".join(lines)
