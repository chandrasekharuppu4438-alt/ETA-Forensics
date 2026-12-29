# ETA-Forensics User Guide

## 1. Starting the Application

### Local Python / Streamlit Workbench

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m database --init
streamlit run app.py
```

### Live Web Preview Workbench (Node / Express + Python SQLite)

The web workbench serves on port `3000` (`npm run dev`) and communicates with the exact same SQLite database (`data/eta_forensics.db`) via Python (`database/cli.py`).

---

## 2. Managing Forensic Investigations (Phase 2 Workflow)

### Step 1: Create a New Investigation
1. Select **Investigations** in the left navigation sidebar.
2. Open the **New Investigation** tab.
3. Review the auto-generated unique **Investigation ID** (`INV-YYYYMMDD-XXXXXX`) or click **Regenerate ID** if desired.
4. Enter the required **Case Title** and **Investigator Name**, select a **Case Type** and **Initial Investigation Status**, and provide an optional **Case Description**.
5. Click **Save Investigation**. The case is persisted to SQLite and an `investigation_created` audit entry is logged automatically.

### Step 2: Search and Filter Investigations
1. Open **All Investigations**.
2. Use the search field to match keywords across Investigation ID, Case Title, Investigator Name, Case Description, or Case Type.
3. Narrow results by **Status**, **Case Type**, or **Created From / Created To** dates.
4. Click **Open** (or select a case from the dashboard recent list) to inspect the full case record.

### Step 3: Update Case Information or Change Status
1. Inside **Case Detail**, use **Update Investigation Information** to modify the title, assigned investigator, case type, or description and click **Save Changes**.
2. Use **Update Investigation Status** to transition the case (`Open`, `In Progress`, `Under Review`, `Completed`, `Archived`) and optionally record a transition note in the audit trail.

### Step 4: Inspect Evidence Registry & Audit History
1. Review the **Evidence Registry Foundation** table inside the case detail view (read-only in Phase 2; evidence upload and SHA-256 verification will be activated in Phase 3).
2. Review **Investigation Audit History** for a chronological log of every creation, field modification, and status transition.

### Step 5: Delete an Investigation (Confirmed)
1. In the **Delete Investigation** section, type the exact Investigation ID to enable deletion.
2. Confirm deletion; the case is removed and a permanent `investigation_deleted` entry is written to `audit_logs`.

---

## 3. Uploading & Verifying Forensic Evidence (Phase 3 Workflow)

### Step 1: Upload Evidence Under an Existing Investigation
1. Select **Evidence Upload** in the left navigation sidebar and open the **Upload Evidence** tab.
2. Choose an existing **Associated Investigation** (uploads without a valid investigation are blocked).
3. Keep **Evidence Category** on **Auto-detect** or choose a specific category (Chrome History/Cookies SQLite, Windows EVTX, NTFS `$MFT`/`$UsnJrnl`/`$LogFile` parsed CSV, General CSV, JSON, or PDF).
4. Optionally enter the custodian name and chain-of-custody notes, then select one or multiple files.
5. Click **Validate, Hash & Register**. Each file is validated for extension, size, and binary/structural integrity, hashed with SHA-256, stored read-only (`0o444`) inside `data/uploads/<investigation_id>/`, and logged in `audit_logs`. Duplicate SHA-256 files within the same investigation are flagged and blocked unless explicitly allowed.

### Step 2: Search, Filter & Sort Evidence Inventory
1. Open the **Inventory** tab to inspect Evidence ID, Investigation ID, Filename, Category, File Size, SHA-256 hash, Uploaded UTC date, and Verification Status.
2. Filter by Investigation ID, Category, or Verification Status, search by filename or SHA-256 prefix, and sort ascending/descending.

### Step 3: Verify SHA-256 Integrity & Download Read-Only Copy
1. Click **Verify / Detail** on any evidence row.
2. Click **Verify SHA-256 Integrity** to recalculate the file's SHA-256 in read-only mode without modifying the file.
3. Review the original baseline SHA-256, current computed SHA-256, `PASS` / `FAIL` / `MISSING` result, and the full **SHA-256 Verification History** table.
4. Click **Download Read-Only Copy** when a copy of the preserved artifact is needed for external verification.

---

## 4. Running Automated Forensic Artifact Extraction (Phase 4 Workflow)

### Step 1: Select Investigation, Evidence & Extraction Module
1. Select **Artifact Extraction** in the left navigation sidebar and open the **Run Extraction** tab.
2. Choose the target **Investigation** and one of its **Uploaded Evidence Files**.
3. Keep **Extraction Module** on **Auto-select Parser (by Evidence Category)** or explicitly pick one of the five Phase 4 extractors (`chrome_parser`, `evtx_parser`, `mft_parser`, `usn_parser`, `logfile_parser`).
4. Click **Start Extraction**.

### Step 2: Review Integrity Proof, Warnings & Extracted Preview
1. ETA-Forensics verifies the file's SHA-256 before extraction (aborting immediately if any tampering is detected), parses the file strictly read-only, normalizes timestamps into UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`), and recalculates SHA-256 afterward to confirm **SHA-256 Unchanged Before & After**.
2. Inspect the **Parser & Normalization Warnings** panel (for example, unparseable timestamps or compressed BinXML records when `python-evtx` is not installed). Unparseable timestamps are preserved with `timestamp_error` status rather than silently discarded.

### Step 3: Explore Normalized Events & Extraction Run History
1. Open the **Normalized Events** tab to filter by Investigation, Source Artifact (`chrome_history`, `chrome_downloads`, `chrome_cookies`, `windows_evtx`, `ntfs_mft_csv`, `ntfs_usn_csv`, `ntfs_logfile_csv`), Extraction Status, or keyword search.
2. Click any event row to inspect its full `object_path`, `timezone_assumption`, `original_timestamp`, `normalized_timestamp_utc`, and JSON metadata (including `$SI` vs. `$FN` attribute groups, `BASIC_INFO_CHANGE` flags, or EVTX XML).
3. Open **Extraction History** to audit every historical extraction run, record counts, warnings/errors, and SHA-256 preservation proofs.

---

## 5. Time-Anchor Identification & External Reference Correlation (Phase 5 Workflow)

### Step 1: Detect Candidate Time Anchors from Extracted Events
1. Select **Time Anchor Analysis** in the left navigation sidebar.
2. Choose the target **Investigation**, optionally scope to specific extracted Phase 4 events, and configure the **Match Tolerance (s)** (default `300s`) and **Conflict Threshold (s)** (default `15s`).
3. Click **Detect Time Anchors**. ETA-Forensics scans extracted events for Windows clock-change events (`4616`, Kernel-General `1`), W32Time/NTP synchronization events, and embedded external server/network timestamps while strictly excluding ordinary local filesystem timestamps (`$MFT`, `$UsnJrnl`, `$LogFile`).

### Step 2: Import Investigator-Supplied External References (CSV / JSON)
1. Open the **Import External References** tab.
2. Upload a `.csv` or `.json` file (or paste records directly, optionally using the schema template buttons to inspect expected column names).
3. Ensure every external reference timestamp carries an explicit timezone offset or IANA timezone (e.g., `UTC`, `+05:30`, `America/New_York`). Records with missing/unknown timezones, malformed dates, duplicates, or local filesystem sources are automatically rejected with explicit reason codes.
4. Click **Validate & Import References** and inspect the **External Reference Validation Report** for accepted anchors, rejected rows, and cross-reference consistency warnings.

### Step 3: Inspect Clock Offsets, Uncertainty, Explainability & Event Correlations
1. In **Anchor Inventory & Offset Chart**, review the interactive Clock-Offset & Uncertainty chart (`Offset = Reference − System`, `±uncertainty` whiskers, zero baseline, mean/median guides, and conflict/outlier flags) and aggregate offset statistics.
2. Click any anchor row or chart marker to open **Explainability & Detail**, which separates the **Observed System Timestamp**, **External Reference Timestamp**, **Calculated Clock Offset**, and **Estimated Corrected Timestamp**, alongside the full 7-point forensic explainability breakdown and recorded limitations.
3. Open **Event Correlations** to filter Phase 4 events across all 7 correlation classifications (`matching_event`, `potential_anchoring_event`, `non_anchoring_event`, `insufficient_reference_evidence`, `conflicting_references`, `timezone_uncertainty`, `unreliable_anchor`). Original Phase 4 normalized timestamps remain untouched.

---

## 6. Windowed Clock Offset & Temporal Boundary Analysis (Phase 6 Workflow)

### Step 1: Configure & Run Windowed Temporal Analysis
1. Select **Clock Offset Analysis** in the left navigation sidebar.
2. Choose an **Investigation** that already contains Phase 4 extracted events and Phase 5 validated time anchors.
3. Configure analysis parameters: **Window Size (s)** (default `3600s`), **Window Overlap (s)** (`0` for fixed non-overlapping windows, or `> 0` for sliding windows), **Min Anchors / Window**, **Abrupt Step Threshold (s)**, **Drift Rate Threshold (s/hr)**, and **Conflict Threshold (s)**.
4. Click **Run Temporal Analysis**. Results are saved to SQLite under a unique `TRUN-*` run ID and recorded in `audit_logs`.

### Step 2: Inspect Windowed Offsets & Clock Drift Diagnostics
1. Open the **Windowed Offsets** tab to view the interactive windowed offset chart with `±uncertainty` error bands, window confidence levels, conflict flags, and sparse/insufficient windows where estimates are explicitly withheld.
2. Open the **Clock Drift** tab to inspect individual anchor error bars, the uncertainty-weighted linear regression (`WLS`) drift trend line, boundary markers, and the 5-state classification (`Stable Clock Offset`, `Gradual Clock Drift`, `Abrupt Clock Offset Change`, `Conflicting Reference Measurements`, or `Insufficient Evidence`).

### Step 3: Examine Temporal Boundaries & Review Temporal Anomalies
1. Open **Temporal Boundaries** to distinguish **Observed System Events** (such as Windows Event `4616`, Kernel-General `1`, or W32Time sync events) from **Algorithmic Transition Intervals** (`Earliest Possible Time` → `Latest Possible Time` with transition uncertainty) and expand the 8-part forensic explanation drawer.
2. Open **Temporal Anomalies** to filter findings by anomaly category, severity, or review status. Inspect the observed values, expected baseline, benign alternative explanations, and limitations, then update the investigator **Review Status** (`Unreviewed`, `Confirmed`, `Dismissed`, or `Needs Follow-up`) with optional notes.

### Step 4: Inspect Piecewise Clock Model & Non-Destructive Event Estimation
1. Open the **Piecewise Clock Model** tab to inspect contiguous clock segments (`Stable Offset`, `Gradual Drift`, `Conflicting Period`, `Insufficient Evidence`) and any extrapolation warnings.
2. Compare **Observed Normalized UTC** side by side with **Estimated Corrected UTC** (`Observed + Segment Offset`) for extracted Phase 4 events. Events falling outside supported segments explicitly withhold correction, and original observed timestamps remain strictly unmodified.

---

## 7. NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation (Phase 7 Workflow)

### Step 1: Upload & Extract Parsed NTFS CSV Artifacts
1. Under **Evidence Upload** (Phase 3) and **Artifact Extraction** (Phase 4), upload and extract available parsed NTFS CSV exports (`ntfs_mft_csv`, `ntfs_usn_csv`, `ntfs_logfile_csv`).
2. Optionally complete Phase 5 (Time-Anchor Analysis) and Phase 6 (Clock Offset Analysis) so Phase 7 can cross-check NTFS timestamps against validated external time anchors (`NTFS-007`) and detected clock-shift boundaries (`NTFS-008`).

### Step 2: Run NTFS Manipulation Detection Analysis
1. Select **NTFS Manipulation Detection** in the left navigation sidebar.
2. Choose the target **Investigation** and optionally adjust detection thresholds (SI/FN Tolerance, Tunneling Window default `15s`, Cross-Artifact Correlation Window default `300s`, Repeated Metadata Threshold default `3`).
3. Click **Run NTFS Analysis**. Results are saved under a unique `NRUN-*` ID without modifying any Phase 3 evidence files or Phase 4 normalized timestamps.

### Step 3: Inspect `$SI` vs `$FN`, `$UsnJrnl`, `$LogFile`, and Findings
1. **Analysis Dashboard:** Inspect artifact coverage (`$MFT`, `$UsnJrnl`, `$LogFile`, Phase 5 anchors, Phase 6 boundaries), indicator counts by classification, and the 10-rule evaluation matrix (`NTFS-001`..`NTFS-010`). Missing journals automatically trigger `NTFS-010` (`Insufficient Forensic Coverage`).
2. **`$SI` vs `$FN` Comparison:** Compare exact `$STANDARD_INFORMATION` (`0x10`) and `$FILE_NAME` (`0x30`) timestamps, calculated deltas, zeroed subsecond flags, and legitimate copy / NTFS tunneling suppression annotations.
3. **USN & LogFile Explorers:** Filter `$UsnJrnl` records (`BASIC_INFO_CHANGE`, isolated metadata updates, sequence anomalies) and parsed `$LogFile` transactions (`$SI` updates, LSN ordering).
4. **Findings & Cross-Artifact Correlations:** Filter findings by classification, severity, rule ID, or review status. Select any finding to inspect its **12-Part Forensic Explanation** (including exact timestamps compared, benign alternatives, Phase 5/6 context, missing evidence, and what cannot be concluded).

### Step 4: Record Immutable Investigator Review Decisions
1. In the **Investigator Review** panel for a selected finding, choose a status (`Pending Review`, `Under Review`, `Accepted Indicator`, `Rejected Indicator`, or `Inconclusive`).
2. When marking a finding as **Accepted Indicator** or **Rejected Indicator**, enter a required forensic justification reason and click **Submit Review**. Every review transition is appended immutably to `ntfs_investigator_reviews` and recorded in `audit_logs`.

---

## 8. Isolation Forest Temporal Anomaly Detection (Phase 8 Workflow)

### Step 1: Inspect Available Temporal Features
1. Select **ML Anomaly Detection** in the left navigation sidebar and choose a target **Investigation** that already has Phase 4 extracted events (and optionally Phase 5–7 outputs for richer clock/NTFS features and cross-module correlation).
2. Open the **Feature Explorer** tab to inspect all 27 engineered temporal features across Groups A–D, missing-value coverage ratios, and summary distributions. Observed Phase 4 timestamps and Phase 3 evidence files remain strictly unmodified.

### Step 2: Explicitly Authorize & Train an Unsupervised Model
1. Open the **Train & Predict** tab. ETA-Forensics never auto-trains models on page load.
2. Configure hyperparameters (`n_estimators`, `contamination`, `max_samples`, `random_state`, and scaling mode: `robust_iqr`, `log1p_robust`, or `none`) and optionally refine the selected non-leaking feature subset.
3. Check the **Explicit Training Authorization** confirmation box (`I confirm training an unsupervised Isolation Forest model...`) and click **Train Model**.
4. The trained model is saved as a SHA-256 verified JSON artifact inside the confined model store and registered in the **Model Registry** with its active backend (`scikit-learn` or `pure_python_liu2008`) and schema version (`etaf-ml-v1.0`).

### Step 3: Run Anomaly Prediction (Active or Compatible Cross-Case Model)
1. In **Train & Predict**, choose either the investigation's active model or another schema-compatible trained model from the registry.
2. Click **Run Anomaly Prediction**. Each record receives a deterministic statistical isolation rarity score in `[0, 1]` (never presented as a probability or proof of tampering) and one of 5 classifications (`Normal Pattern`, `Unusual Pattern`, `High Anomaly Score`, `Insufficient Feature Coverage`, or `Prediction Error`).

### Step 4: Inspect 8-Part Explainability, Cross-Module Correlations & Record Review
1. Open the **Model Dashboard** tab to inspect the score distribution histogram and summary counts, or open **Ranked Anomalies** to search and filter predictions by classification, source artifact, or review status.
2. Click any prediction row to open the **8-Part Analytical Explainability** drawer, displaying top contributing features, baseline robust Z-score & percentile deviations, local median-replacement perturbation sensitivity bars, benign alternative explanations, and explicit limitations (`8. What Cannot Be Concluded`).
3. Open **Cross-Module Correlations** to compare ML classifications alongside Phase 6 clock behavior and Phase 7 NTFS rule findings without merging or auto-escalating severities.
4. In the **Investigator Review** panel, record a status (`Pending Review`, `Under Review`, `Accepted Indicator`, `Rejected Indicator`, or `Benign / Explained`) with a required forensic rationale. Every decision is audited in `audit_logs`.

---

## 9. Unified Interactive Forensic Timeline & Event Reconstruction (Phase 9 Workflow)

### Step 1: Open the Unified Forensic Timeline
1. Select **Forensic Timeline** in the left navigation sidebar and choose the target **Investigation** in the top Investigation Header.
2. Review the live summary banner showing total unified events, supported clock-corrected counts, flagged anomaly counts, missing/invalid timestamp counts, and whether a Phase 6 piecewise clock model is available for the case.

### Step 2: Switch Timeline Modes & Apply Multi-Dimensional Filters
1. Choose one of the 5 forensic timeline modes:
   - **Observed Timeline (`observed`)** — Plots strictly immutable Phase 4 observed UTC timestamps.
   - **Corrected Timeline (`corrected`)** — Plots non-destructive estimated corrected UTC timestamps strictly within supported Phase 6 clock segments (withholding unsupported extrapolation).
   - **Comparative Timeline (`comparative`)** — Compares observed UTC vs. estimated corrected UTC side by side with offset connectors and `±uncertainty` whiskers.
   - **Anomaly-Focused Timeline (`anomaly`)** — Isolates Phase 6 temporal anomalies, Phase 7 NTFS indicators, and Phase 8 ML anomalies while preserving separate evidentiary badges.
   - **Evidence Source Timeline (`evidence_source`)** — Groups events by forensic evidence track (Chrome, EVTX, `$MFT`, `$UsnJrnl`, `$LogFile`, Anchors, Boundaries, Findings, ML).
2. Narrow events by date range, event category, source artifact, evidence file, severity, timestamp status, anomaly source, review status, or free-text search, and zoom/pan along the interactive multi-track SVG timeline. Phase 6 clock-shift boundaries appear as shaded uncertainty bands (distinguishing observed OS clock events from algorithmic transition intervals).
3. Inspect any records lacking a valid observed timestamp inside the separate **Missing / Invalid Timestamp Events** tray—ETA-Forensics never fabricates timestamps to force them onto the chronological axis.

### Step 3: Inspect 10-Part Explainability, Related Events & Cross-Module Context
1. Click any marker on the SVG timeline or row in the sortable, paginated **Timeline Event Table** to open the **10-Part Forensic Explanation Inspector** (`1. What Happened` through `10. What Cannot Be Concluded`) and the **Evidentiary Distinctions** matrix.
2. Use the **Correlated Events Explorer** to trace identifier-linked records (shared `forensic_event_id`, `(MFT Entry, Sequence)`, exact file path, or explicit cross-module references).
3. Use the cross-module navigation buttons in the inspector to jump directly to the corresponding Phase 4–8 workbench module for deeper inspection or review updates.

### Step 4: Export Filtered Timeline to CSV
1. Click **Export Filtered CSV** to download the current filtered view.
2. The exported CSV preserves separate `observed_timestamp_utc` and `estimated_corrected_timestamp_utc` columns, neutralizes spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, tab, CR), and logs a `timeline_exported` audit entry in `audit_logs`. Original Phase 3 evidence files and Phase 4 observed timestamps remain strictly unmodified.

---

## 10. Grounded RAG Forensic Knowledge Assistant (Phase 10 Workflow)

### Step 1: Upload & Register Trusted Forensic Reference Documents
1. Select **Forensic Knowledge** in the left navigation sidebar and open the **Document Library** tab.
2. Upload authoritative forensic standards, peer-reviewed papers, vendor documentation, or SOPs in **PDF**, **DOCX**, **TXT**, **Markdown**, or **HTML** format.
3. Choose one of the 15 seeded forensic domains (e.g., *NTFS File System Forensics*, *MFT and MACE Timestamps*, *Time Anchors*, *Clock Drift and Offset Analysis*, *Isolation Forest*), set the **Source Classification** and **Verification Status** (defaults to *Unverified* until reviewed), and optionally provide authentic Author, Publisher, Publication Date, and Source URL metadata.
4. Keep **Access Scope** on **Public Knowledge** for shared technical references, or select **Investigation Private** linked to a specific Investigation ID for case-restricted SOPs/notes.
5. Click **Ingest & Register Document**. Each document is validated for format & security, hashed with SHA-256, stored read-only (`0o444`), chunked with section/page metadata, and indexed into the SHA-256-verified local vector store.

### Step 2: Ask Grounded Questions in General or Investigation Mode
1. Open the **Forensic Assistant** tab.
2. Select **General Knowledge Mode** (queries public references only; private case documents are strictly blocked) or **Investigation Mode** (strictly scoped to one selected Investigation ID, combining public forensic references with optional authorized case context and that case's private documents).
3. By default, ETA-Forensics runs in **Local Retrieval-Only Mode** (`allow_external_ai = false`)—no data leaves your server. To enable optional server-side Gemini synthesis (`gemini-helium`), check **Enable server-side Gemini synthesis**; in Investigation Mode, a second explicit **Authorize sending this case's context to external AI** confirmation is strictly required before any case context is transmitted.
4. Optional metadata filters let you restrict retrieval by **Category**, **Document Type**, **Verification Status**, **Top-K**, and **Similarity Threshold**.

### Step 3: Inspect Verified Citations, Retrieved Chunks & Claim Audits
1. Every grounded response separates **Directly Supported Evidence**, **Reasonable Forensic Interpretation**, **Limitations & Unsupported Information**, and **Verified Source Citations**. If no indexed passages meet the similarity threshold, the assistant returns an explicit **Insufficient Context** notice instead of guessing.
2. Use the right-hand **Retrieval Inspector** to inspect:
   - **Citations:** Click any `[S#]` citation to open the full **Source Verification Drawer** showing exact document metadata, page/section location, and retrieved chunk text.
   - **Chunks:** Inspect hybrid similarity scores, lexical overlap, verification tier, and any prompt-injection quarantine notices.
   - **Claims & Conflicts:** Review automated conflicting-source alerts and citation verification checks confirming every inline `[S#]` matches an actual retrieved passage.

### Step 4: Verify Integrity, Manage Index & Cleanly Remove Documents
1. In **Document Library**, click **Verify SHA-256** on any document to confirm read-only integrity on disk, toggle **Verify / Unverify** to promote reviewed references to `verified_authoritative`, or use two-step **Delete → Confirm** to purge the database row, chunks, read-only disk file, and vector index entries simultaneously.
2. Open **Vector Index & Domains** to inspect active local embedding diagnostics, SHA-256 index integrity, historical index runs, trigger an **Incremental Index** or **Full Rebuild**, or register custom forensic categories.

---

## 11. Explainable AI-Assisted Digital Forensic Investigation (Phase 11 Workflow)

### Step 1: Open an Investigation in the AI Assistant Workbench
1. Select **Investigation AI Assistant** in the left navigation sidebar and choose a target **Investigation** from the top case selector.
2. Review the **Overview Dashboard (Tab A)** to see real-time completion across Phases 2–10, SHA-256 verification status, key finding counts, cross-module correlation counts, and any prompt-injection safety flags on untrusted evidence metadata.

### Step 2: Ask Case-Grounded Questions in Investigation Chat (Tab B)
1. Type a forensic question (or select a quick-prompt template covering case summary, timestamp interpretation, NTFS `$SI`/`$FN` discrepancies, Isolation Forest scores, clock boundaries, contradictions, or missing artifacts).
2. By default, ETA-Forensics executes strictly in **Local Grounded Mode** (`allow_external_ai = false`)—no private investigation data leaves the server.
3. To optionally synthesize phrasing with server-side Gemini (`@google/genai`, `store: false`), you must explicitly enable **both** checkboxes:
   - **Enable optional server-side Gemini synthesis**, AND
   - **Authorize sending this investigation's context to external AI**.
   Even when enabled, untrusted case records and retrieved knowledge passages are wrapped inside `<UNTRUSTED_EVIDENCE_DATA>` and `<UNTRUSTED_RETRIEVED_KNOWLEDGE>` delimiters and audited post-generation against valid case record IDs and retrieved `[S#]` citations; any invented ID, invalid citation, or legal-proof overclaim triggers automatic fallback to the verified deterministic local answer.
4. Every reply follows the mandatory 8-part forensic structure (**1. Directly Observed Evidence** through **8. Further Investigation Suggestions**). Sessions are strictly locked to one Investigation ID and can be resumed or cleared from the session sidebar.

### Step 3: Inspect 10-Part Explanations, Temporal Interpretation, ML XAI & Evidence Gaps (Tabs C–G)
1. **Evidence Explanation (Tab C):** Inspect the persisted 10-part explanation (`A. Observed Evidence` through `J. Conclusion`), linked Phase 4–10 record IDs, cross-artifact supporting links vs. contradictions, duplicate suppression counts, and verified Phase 10 RAG citations.
2. **Temporal Interpretation (Tab D):** Compare immutable Phase 4 **Observed UTC** timestamps side by side with Phase 6 **Estimated Corrected UTC** values strictly within supported clock-model segments (unsupported extrapolation is explicitly withheld).
3. **ML Explanation (Tab E):** Review Phase 8 Isolation Forest anomaly scores, ranks, feature coverage, baseline deviations, and local perturbation highlights—always framed as advisory statistical indicators rather than probabilities or standalone proof.
4. **Evidence Gaps & Recommendations (Tab F):** Explore prioritized (`High`, `Medium`, `Low`) gaps such as missing `$MFT`, `$UsnJrnl`, `$LogFile`, `EVTX`, sparse/conflicting time anchors, unsupported clock segments, or pending investigator reviews, with non-destructive follow-up actions.
5. **Case Summary (Tab G):** Generate and persist an evidence-grounded summary distinguishing completed vs. pending modules; cases are never auto-resolved (`requires_human_investigator_determination`).

### Step 4: Record Audited Investigator Reviews (Tab H)
1. Open **Investigator Review (Tab H)** and select any persisted AI explanation (`AIEXPL-*`).
2. Assign a human disposition (**Accepted**, **Rejected**, or **Inconclusive**), enter a mandatory forensic rationale, and submit.
3. Every decision appends an immutable audit entry to the explanation's `review_history` and logs `ai_explanation_reviewed` in `audit_logs` without altering Phase 1–10 evidence, SHA-256 hashes, or observed timestamps.
