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
| Post-quantum migration planning (NIST FIPS 203/204/205; NIST IR 8547, transition to post-quantum cryptography; the paper cites the 2024 initial public draft, and a final version has since been published) | C15, C18 | Lists public-key assets in use or declared (informational, REVIEW) and flags a declared post-quantum KEM that the configuration does not offer. |
| AI model transparency and supply chain (CycloneDX ML-BOM) | C08-C11, C13, C16, C17 | Checks model metadata, digests, formats and runtime dependencies against model files; flags unsafe serialisation and undeclared models. |

Limits: all benchmark advisories are synthetic (`SYN-` IDs); the VEX output states presence only and makes no
exploitability claim; C15 is migration-planning information and does not say that RSA or elliptic-curve
cryptography is broken today.
