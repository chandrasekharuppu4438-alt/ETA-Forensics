# ETA-Forensics User Manual

## 1. Setup & Launching the Application

1. **Install Python & Node Dependencies** (see [INSTALLATION_AND_DEPLOYMENT.md](INSTALLATION_AND_DEPLOYMENT.md)).
2. **Initialize SQLite Database (`v12`, 53 tables):**
   ```bash
   python -m database --init
   ```
3. **Start Express + React Workbench (Primary Web UI):**
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000`.
4. **Start Streamlit Workbench (Secondary Python UI):**
   ```bash
   streamlit run app.py
   ```

## 2. End-to-End Investigator Workflow

1. **Dashboard:** View live SQLite counts, integrity alerts, recent investigations, and audit logs.
2. **Create Investigation (Phase 2):** Open **Investigations**, enter `case_title`, `investigator_name`, `case_type`, and `case_description`, and save to generate an `INV-...` ID.
3. **Upload & Verify Evidence (Phase 3):** Open **Evidence Management**, select the investigation, choose the artifact category (Chrome History/Cookies SQLite, Windows EVTX, NTFS `$MFT`/`$UsnJrnl`/`$LogFile` CSV, General CSV, JSON, or PDF), and upload. Click **Verify SHA-256** to confirm `PASS` / `FAIL` / `MISSING`.
4. **Artifact Extraction (Phase 4):** Open **Artifact Extraction**, select the investigation/evidence, choose `auto` or a specific parser, and run extraction. Observed timestamps are normalized to UTC without altering originals.
5. **Time-Anchor Identification (Phase 5):** Open **Time Anchor Analysis**, run **Detect Anchors** on extracted events or import validated CSV/JSON external references.
6. **Clock Offset & Boundary Analysis (Phase 6):** Open **Clock Offset Analysis** to compute windowed offsets, WLS drift, temporal boundaries, and piecewise clock models.
7. **NTFS Analysis (Phase 7):** Open **NTFS Analysis** to run `NTFS-001`..`NTFS-010`, inspect `$SI`/`$FN` comparisons and alternative explanations, and record reviews.
8. **ML Anomaly Detection (Phase 8):** Open **ML Anomaly Detection**, confirm unsupervised training (`confirm_training`), score events, and inspect 8-part analytical explanations.
9. **Timeline Reconstruction (Phase 9):** Open **Timeline Reconstruction**, switch between observed/corrected modes, filter by artifact/severity, inspect the Missing Timestamp Tray, or export formula-safe CSV.
10. **RAG Knowledge Assistant (Phase 10):** Open **Forensic Knowledge Assistant**, upload reference documents, rebuild the vector index, and ask grounded questions with verified citations.
11. **Explainable AI Assistant (Phase 11):** Open **Explainable AI Assistant**, select a locked investigation, ask case-grounded questions (local deterministic by default; dual-consent required for external Gemini), and record investigator review decisions.
12. **Generate & Verify Forensic Reports (Phase 12):** Open **Investigation Reports**, select sections and formats (`pdf`, `html`, `csv`), click **Validate Data** -> **Generate Preview** -> **Confirm & Generate Report**, download exports, click **Verify SHA-256 Integrity**, and record human **Investigator Review**.
13. **Experimental Validation (Phase 13):** Run `python -m forensic_engine.experimental_validation` and `python -m forensic_engine.research_charts`, then inspect **Experimental Validation** / **Benchmark Results** in the UI.
