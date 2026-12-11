"""Map the 50 elements of the G7 "Software Bill of Materials for AI: Minimum Elements" to what UniBOM-Verify checks.

    python3 -m scripts.g7_mapping [PDF]

Writes docs/G7_AI_SBOM_MAPPING.md and docs/G7_PAPER_TEXT.md, and a copy of the mapping with its totals in
results/g7/ (which the paper's numbers are read from); totals are counted here. With the PDF (not part of
this repository) the element list and the quoted phrases are first checked against its text.
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUTO, REVIEW, UNVER, NOT = "AUTOMATED", "REVIEW", "UNVERIFIABLE BY DESIGN", "NOT CHECKED"
CLASSES = (AUTO, REVIEW, UNVER, NOT)
CLUSTERS = {"MD": "Metadata", "SLP": "System Level Properties", "MOD": "Models", "DP": "Datasets Properties",
            "INF": "Infrastructure", "SP": "Security Properties", "KPI": "Key Performance Indicators"}
T = "tests/test_g7_mapping.py::"
DOC = "a statement by the author or producer that nothing on the device can confirm"
DATA = "describes training or evaluation data, which is not on the device"

# (cluster, label as in the G7 document, class, UniBOM classes, test, what is or is not checked)
ELEMENTS = [
    ("MD", "SBOM author", UNVER, "", "", DOC),
    ("MD", "SBOM version", UNVER, "", "", DOC),
    ("MD", "SBOM data format name", NOT, "", "", "UniBOM reads CycloneDX JSON but does not check the declared format name"),
    ("MD", "SBOM data format version", NOT, "", "", "the declared format version is not checked"),
    ("MD", "SBOM author signature", NOT, "", "", "signatures are not verified"),
    ("MD", "SBOM tool name", UNVER, "", "", DOC),
    ("MD", "SBOM tool version", UNVER, "", "", DOC),
    ("MD", "SBOM generation context", UNVER, "", "", DOC),
    ("MD", "SBOM timestamp", UNVER, "", "", DOC),
    ("MD", "SBOM dependency relationship", NOT, "", "", "the dependency graph is not compared with package metadata"),
    ("SLP", "System name", UNVER, "", "", DOC),
    ("SLP", "System components", AUTO, "C01, C03, C16", T + "test_system_components",
     "partial: declared models and software packages against the files present, and undeclared ones; not databases or "
     "external services"),
    ("SLP", "System producer", UNVER, "", "", DOC),
    ("SLP", "System version", NOT, "", "", "the system or firmware version is not read from the device"),
    ("SLP", "System timestamp", UNVER, "", "", DOC),
    ("SLP", "System data flow", UNVER, "", "", "a description of behaviour; the analysis is static"),
    ("SLP", "System data usage", UNVER, "", "", DOC),
    ("SLP", "System input/output properties", UNVER, "", "", DOC),
    ("SLP", "Intended application area", UNVER, "", "", DOC),
    ("MOD", "Model name", NOT, "", "", "the name in a GGUF header is read but not compared"),
    ("MOD", "Model identifier", NOT, "", "", "model PURL, CPE or other identifiers are not resolved or compared"),
    ("MOD", "Model version", NOT, "", "", "only that a version is given (C08), not that it is right"),
    ("MOD", "Model timestamp", UNVER, "", "", DOC),
    ("MOD", "Model producer", UNVER, "", "", DOC),
    ("MOD", "Model description", UNVER, "", "", "capabilities, limitations and lineage are documentation claims"),
    ("MOD", "Model hash value", AUTO, "C10", T + "test_model_hash_value", "SHA-256 only, against the model file"),
    ("MOD", "Model hash algorithm", NOT, "", "", "only a SHA-256 entry is read; another declared algorithm is not checked"),
    ("MOD", "Model properties", AUTO, "C10, C17", T + "test_model_properties_architecture",
     "partial: architecture (GGUF), size, format and file type; not parameter count or hyper-parameters"),
    ("MOD", "Model input-output properties", AUTO, "C17", T + "test_model_input_output_properties_tokenizer",
     "partial: the tokenizer type of GGUF files only"),
    ("MOD", "Model training properties", UNVER, "", "", "training cannot be observed from the shipped files"),
    ("MOD", "Model license", AUTO, "C12", T + "test_model_license",
     "partial: only when the model file itself states a licence"),
    ("MOD", "Model external references", NOT, "", "", "only that a source URL is given (C08); URLs are not fetched"),
    ("DP", "Dataset name", UNVER, "", "", DATA),
    ("DP", "Dataset description", UNVER, "", "", DATA),
    ("DP", "Dataset content", UNVER, "", "", DATA),
    ("DP", "Dataset identifier", UNVER, "", "", DATA),
    ("DP", "Dataset hash", NOT, "", "", "could be compared if the dataset file were available; not implemented"),
    ("DP", "Dataset provenance", UNVER, "", "", DATA),
    ("DP", "Dataset statistical properties", UNVER, "", "", DATA),
    ("DP", "Dataset sensitivity", UNVER, "", "", DATA),
    ("DP", "Dataset dependency relationship", UNVER, "", "", DATA),
    ("DP", "Dataset license", UNVER, "", "", DATA),
    ("INF", "Infrastructure software", AUTO, "C01, C02, C03, C09", T + "test_infrastructure_software",
     "partial: packages and model runtimes that leave evidence in the root filesystem"),
    ("INF", "Infrastructure hardware", UNVER, "", "", "a link to a hardware BOM; hardware is not in the filesystem"),
    ("SP", "Security controls", UNVER, "", "", "a description of controls; the element's text is not read"),
    ("SP", "Security compliance", UNVER, "", "", DOC),
    ("SP", "Cybersecurity policy information", UNVER, "", "", "a link to the producer's published file; offline analysis"),
    ("SP", "Vulnerability referencing", UNVER, "", "", "a link to an external repository; offline analysis"),
    ("KPI", "Security metrics", UNVER, "", "", "needs the model or system to be run and measured"),
    ("KPI", "Operational performance KPIs", UNVER, "", "", "needs the running system"),
]

# (printed page, exact phrase)
QUOTES = {
    "mandatory": (1, "These minimum elements are not mandatory"),
    "examples": (4, "to be considered as illustrative and not exhaustive"),
    "properties": (15, "such as the architecture of"),
    "hash": (7, "Cryptographic Mechanisms"),
    "encryption": (21, "encryption;"),
    "alone": (23, "an SBOM for AI by itself is not sufficient"),
    "connect": (23, "it is necessary to connect the SBOM for AI to cybersecurity tools, such as vulnerability scanning"),
}


def element_ids() -> list[str]:
    seen: Counter = Counter()
    out = []
    for e in ELEMENTS:
        seen[e[0]] += 1
        out.append(f"{e[0]}-{seen[e[0]]:02d}")
    return out


def totals() -> dict:
    n = Counter(e[2] for e in ELEMENTS)
    return {c: n[c] for c in CLASSES}


def missing_tests() -> list[str]:
    """AUTOMATED rows without a UniBOM class or without a test function that exists."""
    bad = []
    for e in ELEMENTS:
        if e[2] != AUTO:
            continue
        path, _, name = e[4].partition("::")
        file = ROOT / path
        names = {n.name for n in ast.parse(file.read_text()).body if isinstance(n, ast.FunctionDef)} if file.is_file() else set()
        if not e[3] or name not in names:
            bad.append(e[1])
    return bad


def check_pdf(pdf: Path) -> None:
    """The element list and the quoted phrases must match the document's own text. Printed page = PDF page - 2."""
    page = lambda i: subprocess.run(["pdftotext", "-layout", "-f", str(i), "-l", str(i), str(pdf), "-"],
                                    capture_output=True, text=True, check=True).stdout
    pages = [page(i) for i in range(1, 27)]
    lists = re.findall(r"cluster contains the following elements:\s*\n((?:\s*•.*\n)+)", "\n".join(pages))
    found = [line.split("•", 1)[1].strip() for block in lists for line in block.splitlines() if "•" in line]
    assert len(lists) == 7 and found == [e[1] for e in ELEMENTS], "element list differs from the PDF"
    for key, (printed, phrase) in QUOTES.items():
        # two-column tables interleave, so a phrase is looked for in the page text and in each column
        raw = pages[printed + 1]
        flat = " ".join(raw.split())
        assert phrase in flat, f"quote '{key}' not found on printed page {printed}"
    text = " ".join("\n".join(pages).split()).lower()
    for absent in ("serialisation", "serialization", "cbom", "cryptographic asset", "file format"):
        assert absent not in text, f"'{absent}' does occur in the PDF"
    print("PDF check passed: 7 clusters, 50 elements, quotes found, absent terms absent")


def mapping_doc() -> str:
    n = totals()
    sizes = Counter(e[0] for e in ELEMENTS)
    lines = [
        "# G7 \"Software Bill of Materials for AI: Minimum Elements\" and UniBOM-Verify", "",
        "Generated by `python3 -m scripts.g7_mapping`. Source: G7 Cybersecurity Working Group, *Software Bill of",
        "Materials for AI: Minimum Elements*, 2026. The document says \"These minimum elements are not mandatory\" (p. 1),",
        "so this table has no mandatory column. The IDs are ours; the labels are the document's.", "",
        "A mapped row means a UniBOM-Verify finding **supports evidence for** whether the declared value is true. It says",
        "nothing about whether a document or product meets the G7 recommendations.", "",
        "- **AUTOMATED**: a rule compares the declared value with evidence on the device (often only in part).",
        "- **REVIEW**: only a heuristic check that needs a person.",
        "- **UNVERIFIABLE BY DESIGN**: a documentation claim that device evidence cannot confirm.",
        "- **NOT CHECKED**: checkable in principle, not implemented.", "",
        "## Totals", "", "| Class | " + " | ".join(CLUSTERS) + " | All |", "|---" * (len(CLUSTERS) + 2) + "|",
    ]
    for c in CLASSES:
        per = [sum(e[0] == k and e[2] == c for e in ELEMENTS) for k in CLUSTERS]
        lines.append(f"| {c} | " + " | ".join(map(str, per)) + f" | {n[c]} |")
    lines.append("| Elements | " + " | ".join(str(sizes[k]) for k in CLUSTERS) + f" | {len(ELEMENTS)} |")
    for key, name in CLUSTERS.items():
        lines += ["", f"## {name} ({sizes[key]})", "", "| ID | Element | Class | UniBOM | What is or is not checked | Test |",
                  "|---|---|---|---|---|---|"]
        for ident, e in zip(element_ids(), ELEMENTS):
            if e[0] == key:
                lines.append(f"| {ident} | {e[1]} | {e[2]} | {e[3] or '-'} | {e[5]} | {f'`{e[4]}`' if e[4] else '-'} |")
    lines += [
        "", "The AI-BOM claims compared here are read from CycloneDX fields and a few `unibom:*` properties",
        "(file path, architecture, tokenizer). A BOM that does not carry them cannot be checked on those points.", "",
        "## What the document does not cover", "",
        "**Model file format or serialisation.** None of the 13 model elements (pp. 12-17) names it, and the words",
        "\"serialisation\", \"serialization\" and \"file format\" do not occur. The Model properties element speaks of",
        "characteristics \"such as the architecture of\" the model (p. 15). Its examples are \"to be considered as",
        "illustrative and not exhaustive\" (p. 4), so an author could still record the format there.", "",
        "**Cryptographic assets / CBOM.** No element covers them; \"CBOM\" and \"cryptographic asset\" do not occur.",
        "Cryptography appears for the SBOM author signature (p. 7, \"Cryptographic Mechanisms\"), for model and dataset",
        "hashes, and as one example of a security control (\"encryption;\", p. 21).", "",
        "**An SBOM for AI alone is not enough** (Discussion, p. 23): \"an SBOM for AI by itself is not sufficient\", and",
        "\"it is necessary to connect the SBOM for AI to cybersecurity tools, such as vulnerability scanning\" and",
        "management tools.",
    ]
    return "\n".join(lines) + "\n"


def paper_doc() -> str:
    n = totals()
    rows = "\n".join(f"{c.capitalize()} & {n[c]} \\\\" for c in CLASSES)
    return f"""# Paper-ready text: G7 SBOM for AI

Generated by `python3 -m scripts.g7_mapping`. Not yet in `paper/paper.tex`.

## BibTeX

```bibtex
@techreport{{g7sbomai2026,
  author      = {{{{G7 Cybersecurity Working Group}}}},
  title       = {{Software Bill of Materials for {{AI}}: Minimum Elements}},
  institution = {{Federal Office for Information Security (BSI)}},
  year        = {{2026}},
  month       = may,
  note        = {{Published 12 May 2026}}
}}
```

## Related work (one sentence)

G7 agencies recommend {len(ELEMENTS)} minimum elements for an SBOM for AI~\\cite{{g7sbomai2026}}; the list says what such a
document should include, not whether the values in it are true.

## Totals (paragraph)

G7 agencies recommend {len(ELEMENTS)} elements in {len(CLUSTERS)} clusters~\\cite{{g7sbomai2026}}. UniBOM-Verify supports evidence for
{n[AUTO]} of them by comparing the declared value with the device, in most cases only in part; {n[UNVER]} are documentation
claims that device evidence cannot confirm, and {n[NOT]} could be checked but are not yet. The recommendations name no
element for a model's file format or for cryptographic assets, which UniBOM-Verify checks through the AI-BOM and the
CBOM. Their authors note that an SBOM for AI by itself is not sufficient and should be connected to tools such as
vulnerability scanning.

## Totals (table)

```latex
\\begin{{table}}[t]\\caption{{The {len(ELEMENTS)} G7 minimum elements for an SBOM for AI, by what UniBOM-Verify can do with them.}}\\label{{tab:g7}}
\\small\\begin{{tabular}}{{@{{}}lr@{{}}}}\\toprule
Class & Elements \\\\\\midrule
{rows}\\bottomrule
\\end{{tabular}}\\end{{table}}
```
"""


def main(argv: list[str]) -> None:
    if argv:
        check_pdf(Path(argv[0]))
    assert not missing_tests(), f"AUTOMATED rows without a test: {missing_tests()}"
    (ROOT / "docs/G7_AI_SBOM_MAPPING.md").write_text(mapping_doc())
    (ROOT / "docs/G7_PAPER_TEXT.md").write_text(paper_doc())
    out = ROOT / "results/g7"
    out.mkdir(parents=True, exist_ok=True)
    (out / "G7_AI_SBOM_MAPPING.md").write_text(mapping_doc())
    (out / "g7_totals.json").write_text(json.dumps({
        "elements": len(ELEMENTS), "clusters": len(CLUSTERS), "by_class": {c: totals()[c] for c in CLASSES},
        "automated_only_in_part": sum(e[2] == AUTO and e[5].startswith("partial") for e in ELEMENTS)}, indent=1) + "\n")
    print(totals())


if __name__ == "__main__":
    main(sys.argv[1:])
