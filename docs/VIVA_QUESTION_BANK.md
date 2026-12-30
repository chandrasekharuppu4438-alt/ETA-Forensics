# ETA-Forensics — Viva & Project Evaluation Question Bank (65 Questions)

## A. Digital Forensics & Evidence Custody (Q1–Q10)
1. **What is ETA-Forensics?** An explainable AI-assisted framework for automated time-anchor identification, temporal anomaly analysis, and forensic reporting across browser, EVTX, and NTFS artifacts.
2. **How does ETA-Forensics preserve original evidence integrity?** Uploaded files are locked read-only (`0o444`), hashed with streaming SHA-256, and never modified by parsers or analyzers.
3. **What are the four explicit evidence integrity statuses?** `PASS`, `FAIL`, `MISSING`, and `NOT VERIFIED`.
4. **Why are internal server paths hidden from API responses and reports?** To prevent internal filesystem topology disclosure (`C:\...` or `/data/...` are redacted/omitted).
5. **What is the difference between `observed_timestamp_utc` and `estimated_corrected_timestamp_utc`?** Observed is the raw extracted timestamp normalized to UTC; estimated corrected is a model-projected UTC value. They are stored in separate columns so provenance is never overwritten.
6. **How are Chrome SQLite timestamps converted to UTC?** Chrome WebKit timestamps count microseconds since `1601-01-01T00:00:00Z`.
7. **How are Windows FILETIME timestamps converted?** 100-nanosecond intervals since `1601-01-01T00:00:00Z`.
8. **Does ETA-Forensics parse raw binary `$MFT`, `$UsnJrnl`, and `$LogFile`?** No—Phase 4 ingests derived CSV exports (e.g., MFTECmd-compatible CSVs) and explicitly records `raw_binary_*_parsed=False`.
9. **How are Chrome Cookies handled for privacy?** Only cookie metadata is extracted/reported; secrets (`encrypted_value`, `value`) are stripped.
10. **What is recorded in `audit_logs`?** Every investigation, evidence verification, extraction, ML training, AI review, and report generation/verification action with actor and UTC timestamp.

## B. Time Anchors, Clock Drift & Temporal Boundaries (Q11–Q20)
11. **What is an external time anchor?** A timestamped record tied to an independent external reference (e.g., NTP/W32Time sync or authenticated server log).
12. **Why are ordinary local NTFS `$MFT` timestamps excluded as external anchors?** Because they depend on the potentially skewed or manipulated local system clock.
13. **What is the signed clock offset convention in ETA-Forensics?** `Offset = T_reference - T_system`; positive means the system clock is behind the reference, negative means ahead.
14. **How are outlier anchors detected?** Using Median Absolute Deviation (MAD) and conflict checks across simultaneous anchors.
15. **How is clock drift modeled?** Weighted Linear Regression (WLS) over windowed offsets with a minimum-anchor guardrail (`< 3` anchors withheld).
16. **What is a temporal boundary?** A transition interval or observed OS event (such as Event ID 4616) where clock offset shifts abruptly.
17. **What are the 5 clock stability classifications?** Stable, gradual drift, abrupt step, conflicting references, and insufficient data.
18. **How is uncertainty propagated?** Via quadrature/RMS combination of reference and window uncertainties.
19. **What happened in Phase 13 Exp 1?** On 15 synthetic EVTX anchors + 15 local `$MFT` decoys, anchor Precision/Recall/F1 and decoy rejection were `1.0000`, with MAE `0.1365 s` and RMSE `0.1542 s`.
20. **Do those Exp 1 metrics prove real-world accuracy?** No—they are `CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`.

## C. NTFS Timestamp Manipulation Detection (Q21–Q30)
21. **What is the difference between `$STANDARD_INFORMATION` (`$SI`) and `$FILE_NAME` (`$FN`)?** `$SI` is user-modifiable via standard Windows APIs, whereas `$FN` is managed by the kernel during directory/file operations.
22. **Why does `$SI < $FN` not automatically prove timestomping?** Legitimate file copies and NTFS file-system tunneling can produce `$SI` timestamps older than `$FN`.
23. **How does ETA-Forensics control for NTFS tunneling?** Phase 7 suppresses known tunneling windows (e.g., 15s create-after-delete) and legitimate copy patterns.
24. **What does `$UsnJrnl` `BASIC_INFO_CHANGE` indicate?** A metadata/timestamp update to a file record, which when paired with `$SI`/`$FN` discrepancy strengthens suspicion (`NTFS-003`/`NTFS-009`).
25. **What is `$LogFile` correlation in Phase 7?** Correlating transaction/LSN patterns from derived `$LogFile` CSVs (`NTFS-006`).
26. **How many deterministic NTFS rules exist?** 10 rules: `NTFS-001` through `NTFS-010`.
27. **What does `NTFS-010` check?** Missing artifact coverage / insufficient evidence, preventing false certainty.
28. **What is the 12-part XAI engine in Phase 7?** A non-accusatory structured explanation detailing evidence, alternative explanations, and limitations.
29. **What were the Phase 13 Exp 2 NTFS benchmark results?** Across 14 synthetic scenarios: `TP=6, FP=0, TN=8, FN=0`, F1 `1.0000`.
30. **Why is `FP=0` in Exp 2 an expected property of synthetic validation?** Because the 14 scenarios specifically test the implemented rule logic and false-positive guards.

## D. Isolation Forest & Machine Learning (Q31–Q42)
31. **Why use Isolation Forest instead of supervised classification?** Forensic cases lack labeled attack datasets for every environment; Isolation Forest is unsupervised and isolates outliers via random tree path lengths (Liu et al., 2008).
32. **How many features are extracted in Phase 8?** 27 non-leaking temporal features across Groups A–D (`temporal_features.py`).
33. **What is data leakage prevention in Phase 8?** Ground-truth labels and post-hoc rule verdicts are never passed as features or used during training.
34. **What are the two Isolation Forest backends?** Native `scikit-learn` (when installed) and an exact `pure_python_liu2008` fallback.
35. **Why are ML models saved as `*.etaml.json` instead of `pickle`?** To eliminate arbitrary code execution risks from `pickle`/`joblib` deserialization, verified with SHA-256.
36. **What is the `contamination` parameter?** The expected proportion of outliers used to calibrate the decision threshold (`offset_`).
37. **Define Precision, Recall, and F1-score.** Precision = `TP/(TP+FP)`; Recall = `TP/(TP+FN)`; F1 = harmonic mean `2*P*R/(P+R)`.
38. **What happens when an event lacks feature coverage?** Phase 8 withholds scoring and classifies it as `insufficient_feature_coverage`.
39. **Are ML anomaly scores probabilities of guilt?** No—they are statistical outlier scores and are strictly advisory.
40. **How did Isolation Forest compare to Phase 7 rules in Exp 3?** On the held-out synthetic test split, ML (`c=0.10`) had higher Recall (`1.0000` vs. `0.3333`) and F1 (`0.8000` vs. `0.5000`), while rules had zero false positives (`FPR=0.0000` vs. `0.7500`).
41. **Why did ML have `FP=3` in Exp 3?** Minority benign patterns (e.g., legitimate copy with older `$SI_MODIFIED`) appeared statistically unusual relative to the training baseline.
42. **How does Phase 8 explain a prediction?** 8-part analytical XAI using baseline Z-scores, percentiles, and local perturbation sensitivity.

## E. RAG, Explainable AI & Security (Q43–Q54)
43. **How does Phase 10 RAG work?** Hybrid semantic + lexical retrieval over `0o444`-locked PDF/DOCX/TXT/MD/HTML documents using Sentence-Transformers/384d fallback and FAISS/JSON vector store.
44. **How is prompt injection mitigated in RAG and Phase 11 AI?** Content is scanned for injection markers and wrapped in `<UNTRUSTED_RETRIEVED_SOURCE>` / `<UNTRUSTED_EVIDENCE_DATA>` XML boundaries.
45. **How are hallucinated citations prevented?** `citation_manager` and `ReportDataCollector` verify every `document_id`, `chunk_id`, and `record_id` against SQLite before display.
46. **What enforces read-only safety in Phase 11?** `InvestigationContextBuilder` opens SQLite with `PRAGMA query_only = ON`.
47. **What is the dual-consent external AI gate?** External Gemini synthesis is blocked unless both `allow_external_ai=true` AND `authorize_external_ai_for_case=true`.
48. **What is the default AI mode?** Local deterministic synthesis (`ETA_ALLOW_EXTERNAL_AI=false`).
49. **How is cross-case data leakage prevented?** Every repository method and AI session is locked to a single `investigation_id`, raising security errors on mismatch.
50. **What is CSV formula injection and how is it prevented?** Leading `=`, `+`, `-`, `@`, `\t`, `\r` (even after whitespace) are prefixed with `'` in both Timeline and Report CSV exports.
51. **How is XSS prevented in HTML reports?** All untrusted fields are escaped via `html.escape(..., quote=True)` with zero inline scripts.
52. **How is path traversal prevented on downloads?** `resolve_confined_report_path` and `fs.realpathSync.native` verify files reside strictly inside `data/reports/` or `data/uploads/`.

## F. Architecture, Reporting & Limitations (Q55–Q65)
53. **How many tables exist in SQLite Schema v12?** 53 tables, running in WAL mode with `PRAGMA foreign_keys = ON`.
54. **Why use JSON-over-stdin CLIs between Express and Python?** To avoid shell-injection (`shell: false`) and share one Python forensic engine between React and Streamlit.
55. **Which library generates PDF reports?** ReportLab (`SimpleDocTemplate` with wrapped `Paragraph` tables and `repeatRows=1`).
56. **Can a report be generated if some phases have missing data?** Yes—`ReportValidator` flags missing sections and warnings explicitly without fabricating data.
57. **How does report versioning work?** Each generation increments `version_number` (`v1`, `v2`, ...) per investigation and never overwrites prior versions.
58. **How does report tamper detection work?** `verify_report_integrity` re-hashes every export file on disk and compares against `forensic_report_exports.sha256_hash`, marking `tampered` on mismatch.
59. **Are reports ever auto-approved?** No—`review_status` starts as `pending` and requires explicit human investigator review.
60. **What was the Phase 13 Exp 4 scalability result?** 1,500 timeline events built in `47.22 ms` (`31,765.3` events/sec); PDF+HTML+7 CSVs generated in `131.44 ms` and verified in `37.32 ms`.
61. **What does `React.lazy` improve in Phase 14?** Splits 12 workbenches into on-demand chunks, reducing the main bundle from `682.59 kB` to `258.49 kB`.
62. **How does `StatusBadge` meet accessibility guidelines?** It combines semantic icons, `sr-only` text prefixes, and uppercase labels rather than relying on color alone.
63. **What is the biggest limitation of the current evaluation?** All benchmarks are synthetic (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`); real-world disk-image corpus evaluation is future work.
64. **Can ETA-Forensics be used as standalone legal proof?** No—its mandatory disclaimer states it is an investigative technical aid requiring human corroboration.
65. **What is the current automated test status?** 117 / 117 unit tests passing across Phases 1–13.
