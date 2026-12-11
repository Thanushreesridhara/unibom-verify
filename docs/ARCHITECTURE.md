# Architecture

UniBOM-Verify takes a device's files and its three bills of materials (SBOM, CBOM, AI-BOM) and reports where the
documents do not match the device, or do not match each other. Everything is static: files are read, never executed,
and model files are never loaded.

- [1. Overview](#1-overview)
- [2. Code modules](#2-code-modules)
- [3. What happens during one run](#3-what-happens-during-one-run)
- [4. What is compared with what](#4-what-is-compared-with-what)
- [5. How a finding gets its status](#5-how-a-finding-gets-its-status)
- [6. Example: a contradiction between two BOMs](#6-example-a-contradiction-between-two-boms)
- [7. Use in a pipeline](#7-use-in-a-pipeline)
- [8. How the tool is evaluated](#8-how-the-tool-is-evaluated)

## 1. Overview

```mermaid
flowchart LR
    FW["Firmware image<br/>(tar.gz, SquashFS)"] -->|unpack| RF["rootfs/<br/>device files"]
    VENDOR["Vendor or BOM generator"] --> BOMS["bom/<br/>SBOM, CBOM, AI-BOM<br/>(CycloneDX 1.6)"]
    RF --> V(["UniBOM-Verify"])
    BOMS --> V
    ADV["Advisory list<br/>(optional)"] --> V
    V --> REP["Report<br/>Markdown, JSON, SARIF"]
    V --> VEX["VEX document<br/>(optional)"]
    V --> EXIT["Exit code<br/>0 pass, 1 findings, 2 did not run"]
```

A **bundle** is one directory per device: `rootfs/` plus `bom/`. Any of the three BOMs may be missing, but not all.

## 2. Code modules

```mermaid
flowchart TB
    subgraph unibom["unibom/ : the verifier"]
        CLI["__main__.py<br/>command line"]
        UNP["unpack.py<br/>firmware to rootfs"]
        EXT["extract.py<br/>evidence from device files"]
        BIO["bomio.py<br/>reads CycloneDX"]
        NORM["normalize.py<br/>names, versions, licences"]
        VER["verify.py<br/>all rules"]
        MOD["model.py<br/>Finding, Report, classes"]
        SAR["sarif.py"]
        VX["vex.py"]
    end
    CLI --> VER
    VER --> EXT
    VER --> BIO
    VER --> NORM
    VER --> MOD
    CLI --> SAR
    CLI --> VX
    SAR --> MOD
    VX --> MOD
```

`unpack.py` is a separate step that you run before verification.

| Folder | Content |
|---|---|
| `unibom/` | The verifier (above) |
| `bench/` | Synthetic benchmark generator, baselines, evaluation |
| `scripts/` | Real-image runs, extra comparisons, analysis |
| `tests/` | Unit tests |
| `results/` | Committed outputs of the experiments |
| `paper/` | Paper; its tables are generated from `results/` |
| `examples/` | One sample bundle with its report, and a CI example |

## 3. What happens during one run

```mermaid
flowchart TB
    START(["verify bundle"]) --> SCAN
    START --> LOAD

    subgraph SCAN["1. Collect evidence from rootfs/ (extract.py)"]
        S1["Software<br/>dpkg, opkg, pip,<br/>version strings in binaries"]
        S2["Models<br/>GGUF, safetensors, ONNX headers,<br/>pickle opcodes"]
        S3["Cryptography<br/>certificates,<br/>settings under etc/"]
    end

    subgraph LOAD["2. Read the claims (bomio.py)"]
        B1["SBOM: software"]
        B2["AI-BOM: models"]
        B3["CBOM: algorithms,<br/>certificates, protocols"]
    end

    SCAN --> N["3. Normalise both sides (normalize.py)"]
    LOAD --> N
    N --> R1["Software rules<br/>C01 C02 C03 C12"]
    N --> R2["Vulnerability rule<br/>C04"]
    N --> R3["Crypto rules<br/>C05 C06 C07 C14 C18<br/>C15 (information only)"]
    N --> R4["Model rules<br/>C01 C03 C08 C09 C10 C11<br/>C12 C13 C16 C17"]
    R1 --> D["4. Merge duplicates,<br/>keep the strongest status"]
    R2 --> D
    R3 --> D
    R4 --> D
    D --> OUT(["5. Report"])
```

The classes C01 to C18 are defined in [SPEC.md](SPEC.md).

## 4. What is compared with what

There are two kinds of check: one BOM against the device, and one BOM against another.

```mermaid
flowchart LR
    SBOM["SBOM<br/>software"]
    CBOM["CBOM<br/>cryptography"]
    AIBOM["AI-BOM<br/>models"]
    DEV[("Device files")]

    SBOM <-->|"packages, versions,<br/>licences"| DEV
    CBOM <-->|"certificates, key sizes,<br/>TLS settings"| DEV
    AIBOM <-->|"model hash, format,<br/>licence, content"| DEV

    CBOM <-.->|"C14: TLS 1.3 claimed,<br/>OpenSSL too old"| SBOM
    CBOM <-.->|"C18: post-quantum claimed,<br/>OpenSSL too old"| SBOM
    AIBOM <-.->|"C09: model runtime missing<br/>or too old"| SBOM
```

Solid lines are checks against the device. Dotted lines are **cross-BOM** checks: each document can be valid on its
own, and only the pair shows the problem. The library versions in the SBOM also decide whether a suspicious model
construct (C13) is CONFIRMED or only REVIEW. The `--no-cross` option switches the cross-BOM checks off.

## 5. How a finding gets its status

```mermaid
flowchart TB
    Q(["A claim or a file to check"]) --> A{"Can the evidence<br/>be read?"}
    A -->|"no: encrypted, opaque,<br/>no package list"| U["UNVERIFIABLE<br/>not checked, do not treat as clean"]
    A -->|yes| B{"Is the evidence<br/>deterministic?"}
    B -->|"yes: package record,<br/>hash, certificate"| C["CONFIRMED<br/>fix the BOM or the device"]
    B -->|"no: pattern or<br/>partial evidence"| R["REVIEW<br/>a person decides"]
```

This applies when something looks wrong or cannot be checked. A claim that matches the evidence produces no finding.

## 6. Example: a contradiction between two BOMs

This is in the sample bundle `examples/dev-0001` (synthetic).

```mermaid
sequenceDiagram
    participant C as CBOM
    participant V as UniBOM-Verify
    participant S as SBOM
    C->>V: the device uses TLS 1.3
    S->>V: openssl 1.0.2u is installed
    Note over V: TLS 1.3 needs OpenSSL 1.1.1 or newer
    V-->>V: CONFIRMED C14 cross:tls-openssl
```

```bash
python -m unibom verify examples/dev-0001 --advisories bench/advisories.json
```

## 7. Use in a pipeline

```mermaid
flowchart LR
    REL["New firmware release"] --> UP["Unpack image"]
    UP --> RUN["unibom verify"]
    BOM["BOMs from the vendor"] --> RUN
    RUN --> Q{"Exit code"}
    Q -->|0| OK["Release or accept"]
    Q -->|1| FIX["Stop: look at findings"]
    Q -->|2| ERR["Stop: check did not run"]
```

How to run it from the command line, in a container or in GitHub Actions: [PIPELINE.md](PIPELINE.md).

## 8. How the tool is evaluated

```mermaid
flowchart LR
    GEN["bench/generate.py<br/>synthetic devices<br/>with known faults"] --> DEV["dev split<br/>rules are written here"]
    DEV --> TAG["freeze rules<br/>(git tag)"]
    TAG --> TEST["new test split<br/>run once"]
    TEST --> EVAL["bench/evaluate.py<br/>UniBOM-Verify and baselines"]
    EVAL --> RES[("results/")]
    REAL["Real firmware and<br/>container images<br/>(scripts/)"] --> RES
    RES --> PAPER["paper/gen_tables.py<br/>tables and numbers"]
```

Benchmark devices, package versions and `SYN-` advisories are synthetic. Which results folder belongs to which
version of the rules is explained in [results/README.md](../results/README.md).
