# Control mapping (informational, not a compliance claim)

UniBOM-Verify findings relate to published guidance as listed below. The mapping is at document level: it says which
finding class produces evidence relevant to a topic. It is **not** a certification and does not show that a device
meets any standard. Clause numbers are deliberately not cited; check the current text of each document before relying
on a mapping.

| Topic (document) | Relevant findings | What the tool contributes |
|---|---|---|
| SBOM minimum elements: component name, version, supplier, identifiers (NTIA, "The Minimum Elements For a Software Bill of Materials", 2021) | C01, C02, C03, C12 | Checks that declared components exist on the device with the declared version; reports undeclared components and wrong licences. Supplier, author and timestamp fields are not checked. |
| Device software inventory and vulnerability handling (NIST IR 8425, IoT product cybersecurity baseline) | C03, C04 (VEX export) | Reports components with a known affected version and exports them as a CycloneDX VEX document with state `in_triage`. |
| Cryptography inventory and weak algorithms (CycloneDX CBOM) | C05, C06, C07, C14 | Checks declared cryptographic assets against certificates and configuration. |
| Post-quantum migration planning (NIST FIPS 203/204/205; NIST IR 8547, transition to post-quantum cryptography, final version October 2026, which replaced the 2024 draft) | C15, C18 | Lists public-key assets in use or declared (informational, REVIEW) and flags a declared post-quantum KEM that the configuration does not offer. |
| AI model transparency and supply chain (CycloneDX ML-BOM) | C08-C11, C13, C16, C17 | Checks model metadata, digests, formats and runtime dependencies against model files; flags unsafe serialisation and undeclared models. |
| AI SBOM minimum elements (G7 Cybersecurity Working Group, "Software Bill of Materials for AI: Minimum Elements", 2026; G7 agencies recommend them, they are not mandatory) | C01-C03, C09, C10, C12, C16, C17 | Supports evidence for 6 of the 50 elements, mostly in part; 33 are documentation claims and 11 are not checked. Element-by-element: [G7_AI_SBOM_MAPPING.md](G7_AI_SBOM_MAPPING.md). |

Limits: all benchmark advisories are synthetic (`SYN-` IDs); the VEX output states presence only and makes no
exploitability claim; C15 is migration-planning information and does not say that RSA or elliptic-curve
cryptography is broken today.


## Notes on cited advisories

### CVE-2026-27489 (ONNX, "Path Traversal via Symlink")

Cited in the text of a C13 external-data finding when a symlink leaves the model directory.

- Vulnerability class, from the title of GitHub advisory GHSA-3r9x-f23j-gc73: path traversal via symlink.
- Affected versions: the two sources disagree. NVD says before 1.21.0; the GitHub advisory says before 1.20.0 (and
  names 1.21.0 as the patched version). Both read on 2026-12-10.
- Range used: **before 1.20.0**, the narrower one, so that the CVE is only named for versions on which both sources
  agree. onnx 1.20.x with such a symlink is still reported CONFIRMED, through CVE-2026-34447.

Sources: <https://nvd.nist.gov/vuln/detail/CVE-2026-27489>,
<https://github.com/onnx/onnx/security/advisories/GHSA-3r9x-f23j-gc73>
