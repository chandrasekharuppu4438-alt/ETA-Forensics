# ETA-Forensics Complete API Reference

All endpoints are served by `server.ts` (`http://localhost:3000` by default) and delegate to Python JSON-over-stdin CLIs (`database/*_cli.py`). Single-investigation scoping is enforced via `investigation_id` parameters/payloads. Error responses return `{ "error": "<message>", "code": "<ERROR_CODE>" }` with HTTP `400` (`VALIDATION_ERROR`), `403` (`SECURITY_VIOLATION`), `404` (`NOT_FOUND`), `409` (`DUPLICATE_*`), or `500` (`INTERNAL_ERROR`).

## System & Investigations (Phases 1–2)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/system/status` | Live SQLite counts, schema v12 metadata, recent investigations & audit logs. |
| `GET` | `/api/investigations/generate-id` | Generate a unique deterministic `INV-...` ID. |
| `GET` | `/api/investigations` | List/filter investigations (`search`, `status`, `case_type`, `date_from`, `date_to`). |
| `POST` | `/api/investigations` | Create investigation (`case_title`, `investigator_name`, `case_type`, `case_description`). |
| `GET` | `/api/investigations/:id` | Fetch single investigation details & audit summary. |
| `PATCH` | `/api/investigations/:id` | Update investigation metadata. |
| `PATCH` | `/api/investigations/:id/status` | Transition investigation status (`open`, `in_progress`, `under_review`, `completed`, `archived`). |
| `DELETE` | `/api/investigations/:id` | Confirmed deletion of investigation (`confirm_delete=true`). |

## Evidence Management (Phase 3)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/evidence/summary` | Evidence counts & integrity summary. |
| `GET` | `/api/evidence` | List evidence files (`investigation_id` filter). |
| `POST` | `/api/evidence/upload` | Multipart upload; validates magic bytes/structure, locks `0o444`, computes SHA-256. |
| `GET` | `/api/evidence/:id` | Get evidence metadata & verification history. |
| `POST` | `/api/evidence/:id/verify` | Re-hash evidence file on disk (`PASS` / `FAIL` / `MISSING`). |
| `GET` | `/api/evidence/:id/download` | Confined read-only download from `data/uploads/`. |

## Artifact Extraction & Time Anchors (Phases 4–5)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/extraction/summary` | Extraction counts by artifact for `investigation_id`. |
| `POST` | `/api/extraction/run` | Run parser (`auto`, `chrome_parser`, `evtx_parser`, `mft_parser`, `usn_parser`, `logfile_parser`). |
| `GET` | `/api/extraction/events` | Paginated extracted `forensic_events`. |
| `GET` | `/api/extraction/runs` | Extraction run history & warnings. |
| `POST` | `/api/anchors/detect` | Detect external time anchors from Phase 4 events. |
| `POST` | `/api/anchors/import` | Validate & import CSV/JSON external reference timestamps. |
| `GET` | `/api/anchors/summary` | Time-anchor summary for `investigation_id`. |
| `GET` | `/api/anchors/offsets` | Aggregate clock-offset estimates & outliers. |
| `GET` | `/api/anchors/correlations` | Phase 4 event correlations. |
| `GET` | `/api/anchors` / `/api/anchors/:id` | List or inspect individual time anchors. |

## Temporal, NTFS, ML & Timeline (Phases 6–9)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/temporal-analysis/run` | Run windowed offset, drift, boundary, and piecewise clock model analysis. |
| `GET` | `/api/temporal-analysis/{summary,windows,boundaries,anomalies,clock-model,runs}` | Query Phase 6 outputs. |
| `PATCH` | `/api/temporal-analysis/anomalies/:id/review` | Record investigator review of a temporal anomaly. |
| `POST` | `/api/ntfs-analysis/run` | Execute `NTFS-001`..`NTFS-010` & cross-artifact correlation. |
| `GET` | `/api/ntfs-analysis/{summary,findings,findings/:id,runs,correlations}` | Query Phase 7 findings & correlations. |
| `PATCH` | `/api/ntfs-analysis/findings/:id/review` | Record investigator review of an NTFS finding. |
| `POST` | `/api/ml-analysis/train` | Train Isolation Forest (requires `confirm_training=true`). |
| `POST` | `/api/ml-analysis/predict` | Score events with a trained model. |
| `GET` | `/api/ml-analysis/{summary,predictions,predictions/:id,models,runs,features,correlations}` | Query Phase 8 ML artifacts & explanations. |
| `PATCH` | `/api/ml-analysis/predictions/:id/review` | Record investigator review of an ML prediction. |
| `GET` | `/api/timeline/{summary,events,events/:id,related/:id,boundaries,sources,export}` | Query timeline & download formula-safe CSV. |

## RAG Knowledge & Explainable AI (Phases 10–11)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET`/`POST` | `/api/knowledge/categories` | List or create forensic knowledge categories. |
| `POST` | `/api/knowledge/documents/upload` | Ingest PDF/DOCX/TXT/MD/HTML into read-only knowledge store. |
| `GET`/`PATCH`/`DELETE` | `/api/knowledge/documents`, `/api/knowledge/documents/:id` | Manage knowledge documents; `POST .../verify` checks SHA-256. |
| `POST`/`GET` | `/api/knowledge/index`, `/api/knowledge/index/status` | Rebuild or inspect vector index. |
| `POST` | `/api/knowledge/chat` | Grounded RAG query (rate-limited; local default or opt-in Gemini). |
| `GET`/`DELETE` | `/api/knowledge/conversations`, `/api/knowledge/conversations/:id`, `/api/knowledge/sources/:id` | Manage RAG sessions & inspect chunks. |
| `GET` | `/api/investigation-ai/{dashboard,summary,recommendations}/:investigationId` | Phase 11 single-case AI dashboard, summary & gaps. |
| `POST` | `/api/investigation-ai/chat` | Investigation-locked 8-part grounded AI query (dual-consent Gemini gate). |
| `GET`/`DELETE` | `/api/investigation-ai/sessions`, `/api/investigation-ai/sessions/:id` | Manage case-locked AI sessions. |
| `GET`/`POST` | `/api/investigation-ai/explanations/:id`, `.../review` | Inspect & review AI explanations. |

## Automated Forensic Reports & Validation (Phases 12–13)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/forensic-reports/validate/:investigationId` | Validate Phase 1–11 availability & integrity warnings. |
| `POST` | `/api/forensic-reports/preview/:investigationId` | Render transient HTML & structured report preview. |
| `POST` | `/api/forensic-reports/generate/:investigationId` | Generate versioned PDF/HTML/CSV exports & SHA-256 hashes. |
| `GET` | `/api/forensic-reports/:investigationId` | List all report versions for an investigation. |
| `GET` | `/api/forensic-reports/details/:reportId` | Full report details, sections, exports, integrity & reviews. |
| `GET` | `/api/forensic-reports/download/:reportId/{pdf,html,csv/:section}` | Confined download with `X-Report-SHA256` & `nosniff`. |
| `GET` | `/api/forensic-reports/verify/:reportId` | Independent SHA-256 verification (`PASS`/`FAIL`/`MISSING`). |
| `POST` | `/api/forensic-reports/review/:reportId` | Record human investigator review (`accepted`/`rejected`/`inconclusive`/`needs_corroboration`). |
| `GET` | `/api/experimental-validation/results` | Read `data/synthetic/experimental_results.json`. |
| `GET` | `/api/experimental-validation/figures/:filename` | Serve confined PNG research figures from `docs/figures/`. |
