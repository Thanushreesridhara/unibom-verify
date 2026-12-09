# Paper outline (ACM sigconf, 5 pages main body)

Title idea: **UniBOM-Verify: Checking SBOM, CBOM and AI-BOM Claims Against the Device, and Against Each Other**

Abstract (about 150 words): problem (BOMs are declarations, checked in isolation), what we built, benchmark and
baselines, headline numbers (from `results/`), honest scope (synthetic benchmark, unpacked rootfs).

1. **Introduction** (0.6 page): IoT supply-chain transparency needs BOMs; three BOM types; gap = verification and
   cross-BOM consistency; contributions (3 bullets): taxonomy + verifier, benchmark with ground truth, evaluation vs baselines.
2. **Background and related work** (0.6 page): CycloneDX 1.6 / ECMA-424 (SBOM, CBOM, ML-BOM); SBOM quality studies
   (Xia et al. ICSE 2023; Balliu et al. IEEE S&P Magazine 2023); AI-BOM completeness (Erfan et al. arXiv 2607.17242);
   malicious model files (Zhao et al. ASE 2024). Add NTIA minimum elements, GGUF and safetensors format docs only after verifying.
3. **Problem definition and threat model** (0.5 page): what "verified" means; three statuses; scope and non-goals
   (no firmware unpacking, static only).
4. **Approach** (1.2 pages): pipeline figure; evidence extractors; normalisation; rules per BOM; cross-BOM rules
   (the novelty, with 2 examples); status labels; Table 1 taxonomy (class, evidence, automated / needs review / unverifiable).
5. **Benchmark and methodology** (0.8 page): generator, two device styles, benign variations, opaque cases,
   dev/test split with unseen variants, ground-truth definition, baselines (say which are stand-ins), metrics.
6. **Results** (1.0 page): Table 2 per-class P/R/F1 UniBOM vs baselines on test; ablations; runtime; one case study
   (cross-BOM finding walk-through); Figure with per-class recall.
7. **Error analysis, limitations, ethics** (0.5 page): every FP/FN class explained; same-author circularity; synthetic data;
   real-artifact check result; no model executed; no real systems touched.
8. **Conclusion** (0.1 page).
References (up to 2 pages).

## Writing rules
- Every claim backed by a number in `results/` or a verified reference.
- Say "on our synthetic benchmark" next to every performance number.
- Distinguish: automated (CONFIRMED), needs human review (REVIEW), cannot be verified (UNVERIFIABLE) in Table 1 and in results.
- Do not claim novelty of individual checks (digest, expiry); claim the **unified, cross-BOM** verification and the benchmark.

## Judging criteria map
| Criterion | Where it is addressed |
|---|---|
| Problem definition | Sec 1, 3 |
| Technical innovation (unified cross-BOM) | Sec 4 |
| Methodological rigor | Sec 5, 6, 7 (ground truth, baselines, P/R/FPR/FNR, runtime, case study, error analysis) |
| Impact | Sec 1, 8, README (how to add devices/formats/rules) |
| Clarity (automated / manual / unverifiable) | Table 1, status labels |
| Tool/repo, reproducibility | README, one command per table |

## Video outline (max 5 min; full script in docs/PITCH.md)
1. Problem (0:00-0:40) 2. Gap: BOMs in isolation (0:40-1:10) 3. Approach and taxonomy (1:10-2:10)
4. Benchmark and baselines (2:10-3:00) 5. Results (3:00-3:50) 6. Demo: one cross-BOM finding (3:50-4:20)
7. Limitations and impact (4:20-4:50). Keep 10 s spare.
