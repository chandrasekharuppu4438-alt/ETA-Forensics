# ETA-Forensics: An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics

*(Academic Research Paper Draft — Implementation & Controlled Synthetic Evaluation)*

## Abstract
Temporal reconstruction in digital forensics is frequently undermined by system clock drift, abrupt clock adjustments, and deliberate filesystem timestamp manipulation. Existing workflows often inspect artifacts in isolation or rely on opaque anomaly scores without provenance. This paper presents **ETA-Forensics**, an explainable AI-assisted framework integrating read-only SHA-256 evidence custody, UTC timestamp normalization, external time-anchor identification, piecewise clock-offset modeling, deterministic NTFS manipulation rules (`NTFS-001`..`NTFS-010`), unsupervised Isolation Forest scoring, grounded Retrieval-Augmented Generation (RAG), and SHA-256-verified forensic reporting on a unified SQLite `v12` schema (53 tables). In controlled synthetic benchmarks (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`, `seed=42`), the framework achieved `1.0000` F1 on synthetic time-anchor identification (MAE `0.1365 s`), `1.0000` F1 on 14 synthetic NTFS scenarios, and `0.8000` F1 (`1.0000` recall, `0.7500` FPR) with Isolation Forest versus `0.5000` F1 (`0.0000` FPR) for deterministic rules on a held-out synthetic test split, while reconstructing 1,500-event timelines in `47.22 ms`.

**Keywords:** Digital Forensics, Time-Anchor Identification, Clock Drift, NTFS Timestomping, Isolation Forest, Explainable AI, Retrieval-Augmented Generation.

---

## 1. Introduction & Research Motivation
Digital forensic timelines depend on the integrity and comparability of timestamps across heterogeneous artifacts such as browser SQLite databases, Windows Event Logs (`.evtx`), and NTFS structures (`$MFT`, `$UsnJrnl`, `$LogFile`). When local clocks drift or are altered, raw timestamps cannot be compared directly to external network events. Conversely, automated anomaly detectors that omit human-interpretable evidence chains risk misclassifying benign OS behaviors—such as NTFS file-system tunneling or legitimate file copies—as malicious tampering.

## 2. Problem Statement & Research Gap
Three gaps motivate ETA-Forensics:
1. **Fragmented Temporal Pipelines:** Few open platforms unify external time-anchor detection, piecewise clock modeling, NTFS cross-artifact rules, and ML anomaly detection in one case-isolated database.
2. **Observed vs. Corrected Conflation:** Mutating observed timestamps during clock correction destroys evidentiary provenance.
3. **Ungrounded AI Commentary:** Unconstrained LLM summaries risk hallucinating record IDs, citations, or legal conclusions.

## 3. Related Research Areas
- **Time-Anchor & Clock Skew Analysis:** Identifying external reference timestamps (NTP, W32Time, Event ID 4616) to estimate $\text{Offset} = T_{\text{ref}} - T_{\text{sys}}$ with uncertainty bounds.
- **NTFS Cross-Artifact Analysis:** Comparing `$STANDARD_INFORMATION` (`$SI`) against `$FILE_NAME` (`$FN`), `$UsnJrnl` (`BASIC_INFO_CHANGE`), and `$LogFile` transactions while accounting for tunneling.
- **Isolation Forest (Liu et al., 2008):** Unsupervised tree-based isolation for multi-dimensional temporal outliers without labeled attack training data.
- **Grounded RAG & XAI:** Citation-validated retrieval with untrusted-data isolation tags.

## 4. Proposed Methodology & System Architecture
ETA-Forensics enforces strict separation between **observed UTC** and **estimated corrected UTC** timestamps across 15 modular phases backed by SQLite `v12` (53 tables):
1. **Read-Only Custody & Extraction:** `0o444` evidence lock, SHA-256 verification, Chrome SQLite (WebKit 1601 epoch), EVTX, and derived NTFS CSV parsers (`mft_parser`, `usn_parser`, `logfile_parser`).
2. **Time-Anchor & Piecewise Clock Model:** 7-category anchor detector (excluding ordinary local NTFS timestamps), MAD outlier filtering, WLS drift regression, and 7-type temporal boundaries.
3. **Deterministic NTFS Rules (`NTFS-001`..`NTFS-010`):** Evaluates `$SI` vs. `$FN` discrepancies, subsecond zeroing, chronological inversions, USN `BASIC_INFO_CHANGE`, and `$LogFile` correlations with 12-part XAI.
4. **Isolation Forest Pipeline:** Extracts 27 non-leaking features across Groups A–D, trains unsupervised models (`scikit-learn` or `pure_python_liu2008` fallback) saved as SHA-256-verified JSON (`*.etaml.json`), and computes 8-part analytical explanations.
5. **Explainable AI, RAG & Reporting:** `PRAGMA query_only = ON` context builder, anti-hallucination citation/ID validator, dual-consent external Gemini gate, and ReportLab PDF / HTML / formula-safe CSV generation.

## 5. Experimental Setup (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`)
All experiments were executed reproducibly (`seed=42`) via `python -m forensic_engine.experimental_validation`:
- **Exp 1:** 15 synthetic EVTX anchors (stable `+60s`, drift `+3s/hr`, jump `+360s`) + 15 local `$MFT` decoys.
- **Exp 2:** 14 synthetic NTFS ground-truth scenarios.
- **Exp 3:** Unsupervised Isolation Forest (`scikit-learn 1.9.0`, `n_estimators=100`, contamination sweep `0.05`–`0.20`) evaluated on held-out synthetic test scenarios vs. Phase 7 rules.
- **Exp 4:** Timeline scalability (`250`–`1,500` events) and Phase 12 PDF/HTML/CSV generation + SHA-256 verification.

## 6. Results
- **Exp 1 (Time Anchors & Offsets):** Precision `1.0000`, Recall `1.0000`, Decoy Rejection `1.0000`, Offset MAE `0.1365 s`, RMSE `0.1542 s`.
- **Exp 2 (NTFS Rules):** `TP=6, FP=0, TN=8, FN=0`, F1 `1.0000`.
- **Exp 3 (ML vs. Rules, Held-Out Test Split):** Isolation Forest (`c=0.10`) achieved Precision `0.6667`, Recall `1.0000`, F1 `0.8000`, FPR `0.7500`, ROC-AUC `0.6250`, PR-AUC `0.6829`, while withholding `missing_artifact_coverage`. Phase 7 rules achieved Precision `1.0000`, Recall `0.3333`, F1 `0.5000`, FPR `0.0000`.
- **Exp 4 (Scalability & Reporting):** 1,500-event timeline built in `47.22 ms` (`31,765.3` events/sec); 9 report exports generated in `131.44 ms` and verified (`PASS`) in `37.32 ms`.

## 7. Discussion & Limitations
The results highlight the complementarity of deterministic rules (high precision, zero false positives on modeled patterns) and unsupervised ML (high recall on broader temporal drift/jump/sequence anomalies, at the cost of false positives on minority benign patterns). **Critical Limitations:** (1) All metrics are from controlled synthetic datasets and do not establish real-world forensic accuracy; (2) NTFS `$MFT`, `$UsnJrnl`, and `$LogFile` modules ingest derived CSV exports rather than raw binary structures; (3) automated findings never constitute legal proof without human investigator corroboration.

## 8. Conclusion & Future Work
ETA-Forensics demonstrates an auditable, explainable architecture for temporal digital forensics. Future work includes validation on real-world disk-image corpora, native binary NTFS parsing, additional filesystems, and multi-investigator RBAC.

## 9. References
1. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. IEEE ICDM, pp. 413–422.
2. Vanini, C., et al. (2024). *Automated Time-Anchor Identification in Digital Forensics* (project design reference).
3. Oh, J., Lee, S., & Hwang, H. (2024). *NTFS Timestamp Manipulation Detection* (project design reference).
