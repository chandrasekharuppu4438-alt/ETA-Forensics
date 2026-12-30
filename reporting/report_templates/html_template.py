"""Self-contained, print-friendly, XSS-safe HTML forensic report template."""

from __future__ import annotations

import html
from typing import Any, Dict, List, Sequence


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _render_table(headers: Sequence[str], rows: Sequence[Sequence[Any]], empty_msg: str) -> str:
    if not rows:
        return f'<p class="muted-note">{_esc(empty_msg)}</p>'
    ths = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    trs: List[str] = []
    for row in rows:
        tds = "".join(f"<td>{_esc(cell)}</td>" for cell in row)
        trs.append(f"<tr>{tds}</tr>")
    return (
        '<div class="table-wrap"><table><thead><tr>'
        + ths
        + "</tr></thead><tbody>"
        + "".join(trs)
        + "</tbody></table></div>"
    )


def _badge(status: str) -> str:
    norm = (status or "").strip().upper()
    cls = "badge-neutral"
    if norm in {"PASS", "AVAILABLE", "ACCEPTED", "VERIFIED"}:
        cls = "badge-pass"
    elif norm in {"FAIL", "TAMPERED", "REJECTED", "HIGH"}:
        cls = "badge-fail"
    elif norm in {"MISSING", "PARTIAL", "INCONCLUSIVE", "NOT VERIFIED", "PENDING"}:
        cls = "badge-warn"
    return f'<span class="badge {cls}">{_esc(status)}</span>'


def render_forensic_report_html(report_doc: Dict[str, Any]) -> str:
    """Renders a structured Phase 12 forensic report dictionary into standalone safe HTML."""
    meta = report_doc["metadata"]
    sections_map = report_doc["sections"]
    selected = report_doc["selected_sections"]
    validation = report_doc["validation"]

    nav_links: List[str] = []
    section_blocks: List[str] = []

    for key in selected:
        sec = sections_map.get(key)
        if not sec:
            continue
        title = sec.get("title", key)
        nav_links.append(f'<a href="#sec-{_esc(key)}">{_esc(title)}</a>')
        avail = sec.get("availability_status", "available")
        body_html = _render_section_body(key, sec)
        section_blocks.append(
            f'<section id="sec-{_esc(key)}" class="report-section">'
            f'<div class="section-header">'
            f'<h2>{_esc(title)}</h2>'
            f'{_badge(avail.upper())}'
            f"</div>"
            f"{body_html}"
            f"</section>"
        )

    warnings_html = ""
    if validation.get("warnings"):
        items = "".join(f"<li>{_esc(w)}</li>" for w in validation["warnings"])
        warnings_html = f'<div class="warning-box"><strong>Validation Warnings</strong><ul>{items}</ul></div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{_esc(meta['report_title'])} — {_esc(meta['report_id'])}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --card: #ffffff;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #1d4ed8;
      --pass-bg: #dcfce7;
      --pass-fg: #166534;
      --warn-bg: #fef3c7;
      --warn-fg: #92400e;
      --fail-bg: #fee2e2;
      --fail-fg: #991b1b;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .layout {{
      display: grid;
      grid-template-columns: 270px 1fr;
      min-height: 100vh;
    }}
    .sidebar {{
      background: #0f172a;
      color: #e2e8f0;
      padding: 20px 16px;
      position: sticky;
      top: 0;
      height: 100vh;
      overflow-y: auto;
    }}
    .sidebar h1 {{
      font-size: 1rem;
      margin: 0 0 4px 0;
      color: #f8fafc;
    }}
    .sidebar .sub {{
      font-size: 0.75rem;
      color: #94a3b8;
      margin-bottom: 16px;
      word-break: break-all;
    }}
    .sidebar nav a {{
      display: block;
      color: #cbd5e1;
      text-decoration: none;
      font-size: 0.82rem;
      padding: 6px 8px;
      border-radius: 4px;
      margin-bottom: 2px;
    }}
    .sidebar nav a:hover {{
      background: #1e293b;
      color: #ffffff;
    }}
    .content {{
      padding: 28px 36px;
      max-width: 1120px;
    }}
    .cover-banner {{
      background: var(--card);
      border: 1px solid var(--border);
      border-left: 5px solid var(--accent);
      border-radius: 8px;
      padding: 22px 24px;
      margin-bottom: 20px;
    }}
    .cover-banner h1 {{ margin: 0 0 8px 0; font-size: 1.5rem; }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 10px 18px;
      margin-top: 12px;
      font-size: 0.88rem;
    }}
    .meta-item strong {{ display: block; font-size: 0.74rem; color: var(--muted); text-transform: uppercase; }}
    .report-section {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 20px 24px;
      margin-bottom: 18px;
      page-break-inside: avoid;
    }}
    .section-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
      margin-bottom: 14px;
      gap: 12px;
    }}
    .section-header h2 {{
      margin: 0;
      font-size: 1.12rem;
    }}
    .badge {{
      font-size: 0.72rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 999px;
      white-space: nowrap;
    }}
    .badge-pass {{ background: var(--pass-bg); color: var(--pass-fg); }}
    .badge-warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
    .badge-fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
    .badge-neutral {{ background: #e2e8f0; color: #334155; }}
    .table-wrap {{
      overflow-x: auto;
      margin-top: 10px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 7px 9px;
      text-align: left;
      vertical-align: top;
      word-break: break-word;
    }}
    th {{
      background: #f1f5f9;
      font-weight: 600;
    }}
    .muted-note {{
      color: var(--muted);
      font-style: italic;
      font-size: 0.88rem;
    }}
    .warning-box {{
      background: var(--warn-bg);
      color: var(--warn-fg);
      border: 1px solid #fcd34d;
      border-radius: 8px;
      padding: 12px 16px;
      margin-bottom: 18px;
      font-size: 0.88rem;
    }}
    .disclaimer-box {{
      background: #f8fafc;
      border: 1px solid var(--border);
      border-left: 4px solid #64748b;
      padding: 14px 16px;
      font-size: 0.9rem;
    }}
    @media (max-width: 900px) {{
      .layout {{ grid-template-columns: 1fr; }}
      .sidebar {{ position: static; height: auto; }}
      .content {{ padding: 16px; }}
    }}
    @media print {{
      .sidebar {{ display: none; }}
      .layout {{ grid-template-columns: 1fr; }}
      .report-section {{ box-shadow: none; }}
    }}
  </style>
</head>
<body>
  <div class="layout">
    <aside class="sidebar">
      <h1>ETA-Forensics</h1>
      <div class="sub">{_esc(meta['report_id'])} · v{_esc(meta['version_number'])}</div>
      <nav>{"".join(nav_links)}</nav>
    </aside>
    <main class="content">
      <div class="cover-banner">
        <div style="font-size:0.78rem;font-weight:700;color:#1d4ed8;">ETA-FORENSICS AUTOMATED DIGITAL FORENSIC REPORT</div>
        <h1>{_esc(meta['report_title'])}</h1>
        <div class="meta-grid">
          <div class="meta-item"><strong>Investigation ID</strong>{_esc(meta['investigation_id'])}</div>
          <div class="meta-item"><strong>Report ID</strong>{_esc(meta['report_id'])}</div>
          <div class="meta-item"><strong>Version</strong>v{_esc(meta['version_number'])}</div>
          <div class="meta-item"><strong>Generated (UTC)</strong>{_esc(meta['generated_at_utc'])}</div>
          <div class="meta-item"><strong>Report Status</strong>{_esc(meta['report_status'])}</div>
          <div class="meta-item"><strong>Generated By</strong>{_esc(meta['generated_by'])}</div>
        </div>
      </div>
      {warnings_html}
      {"".join(section_blocks)}
    </main>
  </div>
</body>
</html>
"""


def _render_section_body(key: str, sec: Dict[str, Any]) -> str:
    data = sec.get("data", {})
    if key == "cover_page":
        rows = [[k.replace("_", " ").title(), v] for k, v in data.items()]
        return _render_table(["Field", "Value"], rows, "No cover metadata available.")

    if key == "executive_summary":
        items = [
            f"<p><strong>Investigation Objective:</strong> {_esc(data.get('investigation_objective', 'Unavailable'))}</p>",
            f"<p><strong>Evidence Sources Analyzed:</strong> {_esc(data.get('evidence_sources_count', 0))} file(s)</p>",
            f"<p><strong>Evidence Integrity Status:</strong> {_esc(data.get('evidence_integrity_summary_text', 'Not verified'))}</p>",
            f"<p><strong>Clock Analysis Overview:</strong> {_esc(data.get('clock_analysis_overview', 'Unavailable'))}</p>",
            f"<p><strong>Major Findings:</strong> {_esc(data.get('major_findings_summary', 'None recorded'))}</p>",
            f"<p><strong>Temporal Anomalies:</strong> {_esc(data.get('temporal_anomalies_summary', 'None recorded'))}</p>",
            f"<p><strong>Important Limitations:</strong> {_esc(data.get('important_limitations', ''))}</p>",
            f"<p><strong>Investigator Review Status:</strong> {_esc(data.get('investigator_review_status', 'pending'))}</p>",
        ]
        return "".join(items)

    if key == "investigation_details":
        rows = [[k.replace("_", " ").title(), v] for k, v in data.items()]
        return _render_table(["Attribute", "Value"], rows, "No investigation details available.")

    if key == "evidence_inventory":
        ev_rows = [
            [
                e.get("evidence_id", ""),
                e.get("filename", ""),
                e.get("evidence_category", ""),
                e.get("file_size_bytes", 0),
                e.get("sha256_hash", ""),
                e.get("uploaded_at", ""),
                e.get("validation_status", ""),
                e.get("integrity_status", "NOT VERIFIED"),
                "Yes (" + str(e.get("duplicate_of_evidence_id") or "") + ")" if e.get("is_duplicate") else "No",
            ]
            for e in data.get("items", [])
        ]
        return _render_table(
            ["Evidence ID", "Filename", "Category", "Bytes", "SHA-256", "Uploaded (UTC)", "Validation", "Integrity", "Duplicate"],
            ev_rows,
            "No Phase 3 evidence files recorded for this investigation.",
        )

    if key == "artifact_extraction":
        runs = [
            [
                r.get("run_id", ""),
                r.get("evidence_id", ""),
                r.get("parser_name", ""),
                r.get("parsing_mode", ""),
                r.get("status", ""),
                r.get("records_extracted", 0),
                "; ".join(r.get("warnings", [])) or "None",
                r.get("error_message", "") or "None",
            ]
            for r in data.get("extraction_runs", [])
        ]
        counts = [[k, v] for k, v in data.get("event_counts_by_artifact", {}).items()]
        return (
            f"<p><strong>Total Extracted Events:</strong> {_esc(data.get('total_extracted_events', 0))} "
            f"(Missing/Invalid Timestamps: {_esc(data.get('missing_timestamp_events', 0))})</p>"
            f"<p class='muted-note'>{_esc(data.get('cookie_secret_policy', ''))}</p>"
            + _render_table(["Artifact Type", "Event Count"], counts, "No extracted events recorded.")
            + _render_table(
                ["Run ID", "Evidence ID", "Parser", "Parsing Mode", "Status", "Records", "Warnings", "Errors"],
                runs,
                "No Phase 4 extraction runs recorded.",
            )
        )

    if key == "time_anchor_analysis":
        rows = [
            [
                a.get("anchor_id", ""),
                a.get("anchor_type", ""),
                a.get("reference_source", ""),
                a.get("reference_timestamp_utc", ""),
                a.get("system_timestamp_utc", ""),
                a.get("timezone", ""),
                a.get("calculated_offset_seconds", ""),
                a.get("uncertainty_seconds", ""),
                a.get("reliability_tier", ""),
                "Yes" if a.get("is_outlier") else "No",
            ]
            for a in data.get("anchors", [])
        ]
        return (
            f"<p class='muted-note'>{_esc(data.get('offset_convention', ''))}</p>"
            + _render_table(
                ["Anchor ID", "Category", "Reference Source", "Reference UTC", "System UTC", "TZ", "Offset (s)", "Uncertainty (s)", "Reliability", "Outlier"],
                rows,
                "No Phase 5 time anchors recorded.",
            )
        )

    if key == "clock_offset_analysis":
        segs = [
            [
                s.get("segment_id", ""),
                s.get("segment_start_utc", ""),
                s.get("segment_end_utc", ""),
                s.get("offset_seconds", ""),
                s.get("drift_rate_sec_per_day", ""),
                s.get("uncertainty_seconds", ""),
                s.get("stability_classification", ""),
            ]
            for s in data.get("clock_model_segments", [])
        ]
        bnds = [
            [
                b.get("boundary_id", ""),
                b.get("boundary_type", ""),
                b.get("boundary_start_utc", ""),
                b.get("boundary_end_utc", ""),
                b.get("offset_delta_seconds", ""),
                b.get("summary", ""),
            ]
            for b in data.get("temporal_boundaries", [])
        ]
        return (
            f"<p class='muted-note'>{_esc(data.get('timestamp_separation_note', ''))}</p>"
            + _render_table(
                ["Segment ID", "Start UTC", "End UTC", "Offset (s)", "Drift (s/day)", "Uncertainty (s)", "Stability"],
                segs,
                "No Phase 6 piecewise clock segments recorded.",
            )
            + _render_table(
                ["Boundary ID", "Type", "Start UTC", "End UTC", "Delta (s)", "Summary"],
                bnds,
                "No Phase 6 temporal boundaries detected.",
            )
        )

    if key == "ntfs_timestamp_analysis":
        rows = [
            [
                f.get("finding_id", ""),
                f.get("rule_id", ""),
                f.get("file_name", "") or f.get("object_name", ""),
                f.get("classification", ""),
                f.get("severity", ""),
                f.get("si_created_utc", ""),
                f.get("fn_created_utc", ""),
                f.get("summary", ""),
            ]
            for f in data.get("findings", [])
        ]
        return (
            f"<p class='muted-note'>{_esc(data.get('limitations', ''))}</p>"
            + _render_table(
                ["Finding ID", "Rule", "File", "Classification", "Severity", "$SI Created", "$FN Created", "Summary"],
                rows,
                "No Phase 7 NTFS findings recorded.",
            )
        )

    if key == "ml_anomaly_analysis":
        models = [
            [
                m.get("model_id", ""),
                m.get("model_version", ""),
                m.get("backend", ""),
                m.get("contamination", ""),
                m.get("training_sample_count", ""),
                m.get("feature_schema_version", ""),
            ]
            for m in data.get("models", [])
        ]
        preds = [
            [
                p.get("prediction_id", ""),
                p.get("event_id", ""),
                p.get("anomaly_score", ""),
                p.get("anomaly_classification", ""),
                p.get("review_status", ""),
            ]
            for p in data.get("predictions", [])[:100]
        ]
        return (
            f"<p class='muted-note'>{_esc(data.get('ml_distinction_note', ''))}</p>"
            + _render_table(
                ["Model ID", "Version", "Backend", "Contamination", "Training Samples", "Feature Schema"],
                models,
                "No Phase 8 ML models recorded.",
            )
            + _render_table(
                ["Prediction ID", "Event ID", "Anomaly Score", "Classification", "Review Status"],
                preds,
                "No Phase 8 ML anomaly predictions recorded.",
            )
        )

    if key == "timeline_reconstruction":
        rows = [
            [
                t.get("timeline_event_id", ""),
                t.get("source_evidence_id", ""),
                t.get("event_type", ""),
                t.get("observed_timestamp_utc", ""),
                t.get("estimated_corrected_timestamp_utc", ""),
                t.get("timestamp_status", ""),
                t.get("anomaly_classification", ""),
            ]
            for t in data.get("events", [])[:150]
        ]
        return (
            f"<p><strong>Timeline Mode:</strong> {_esc(data.get('timeline_mode', 'unavailable'))} · "
            f"<strong>Loaded Events:</strong> {_esc(len(data.get('events', [])))}</p>"
            + _render_table(
                ["Timeline ID", "Evidence ID", "Event Type", "Observed UTC", "Estimated Corrected UTC", "TS Status", "Anomaly"],
                rows,
                "No Phase 9 timeline events cached.",
            )
        )

    if key == "rag_knowledge_references":
        rows = [
            [
                r.get("knowledge_source_id", ""),
                r.get("source_title", ""),
                r.get("relevant_section", ""),
                r.get("citation_code", ""),
                r.get("verification_status", ""),
                r.get("retrieved_summary", ""),
            ]
            for r in data.get("references", [])
        ]
        return _render_table(
            ["Source ID", "Title", "Section", "Citation", "Verification", "Retrieved Summary"],
            rows,
            "No validated Phase 10 RAG knowledge citations referenced.",
        )

    if key == "explainable_ai_findings":
        rows = [
            [
                x.get("explanation_id", ""),
                x.get("question_text", ""),
                x.get("model_used", ""),
                x.get("generation_mode", ""),
                x.get("review_status", ""),
                x.get("bounded_conclusion", ""),
            ]
            for x in data.get("explanations", [])
        ]
        return (
            f"<p class='muted-note'>{_esc(data.get('advisory_notice', ''))}</p>"
            + _render_table(
                ["Explanation ID", "Investigator Query", "Model", "Mode", "Review Status", "Bounded Conclusion (Advisory)"],
                rows,
                "No Phase 11 AI investigation explanations recorded.",
            )
        )

    if key == "evidence_gaps_recommendations":
        rows = [
            [
                g.get("priority", ""),
                g.get("related_evidence", ""),
                g.get("reason", ""),
                g.get("additional_info_required", ""),
                g.get("expected_investigative_value", ""),
            ]
            for g in data.get("items", [])
        ]
        return _render_table(
            ["Priority", "Related Evidence", "Reason", "Additional Info Required", "Expected Investigative Value"],
            rows,
            "No evidence gaps or recommendations recorded.",
        )

    if key == "limitations_disclaimers":
        return f'<div class="disclaimer-box">{_esc(data.get("disclaimer", ""))}</div>'

    if key == "investigator_review":
        rows = [
            [
                r.get("review_id", ""),
                r.get("review_status", ""),
                r.get("reviewer_name", ""),
                r.get("reviewed_at", ""),
                r.get("rationale", ""),
            ]
            for r in data.get("reviews", [])
        ]
        return (
            f"<p><strong>Current Review Status:</strong> {_esc(data.get('current_review_status', 'pending'))}</p>"
            + _render_table(
                ["Review ID", "Status", "Reviewer", "Reviewed At (UTC)", "Rationale"],
                rows,
                "No investigator review recorded yet. Automated reports are never auto-approved.",
            )
        )

    if key == "appendices":
        rows = [[k.replace("_", " ").title(), v] for k, v in data.items()]
        return _render_table(["Appendix Item", "Value"], rows, "No appendix metadata available.")

    return f"<pre>{_esc(data)}</pre>"
