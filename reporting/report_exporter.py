"""PDF (ReportLab), HTML, and formula-safe CSV exporters for Phase 12 forensic reports."""

from __future__ import annotations

import csv
import io
from typing import Any, Dict, List, Sequence, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from database.models import VALID_CSV_EXPORT_SECTIONS, ValidationError
from reporting.report_templates.html_template import render_forensic_report_html

FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(value: Any) -> str:
    """Prevents spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" \t\r\n")
    if text[0] in FORMULA_TRIGGER_PREFIXES or (stripped and stripped[0] in FORMULA_TRIGGER_PREFIXES):
        return "'" + text
    return text


def export_csv_section(report_doc: Dict[str, Any], section: str) -> Tuple[str, bytes]:
    """Exports a structured CSV byte payload for one of the 7 supported report sections."""
    sec_key = (section or "").strip().lower()
    if sec_key not in VALID_CSV_EXPORT_SECTIONS:
        raise ValidationError(
            f"Unsupported CSV export section '{section}'. "
            f"Valid sections: {', '.join(VALID_CSV_EXPORT_SECTIONS)}"
        )

    sections = report_doc["sections"]
    inv_id = report_doc["metadata"]["investigation_id"]
    rep_id = report_doc["metadata"]["report_id"]

    headers: List[str] = []
    rows: List[List[Any]] = []

    if sec_key == "evidence_inventory":
        headers = [
            "investigation_id",
            "evidence_id",
            "filename",
            "evidence_category",
            "file_size_bytes",
            "sha256_hash",
            "uploaded_at",
            "validation_status",
            "integrity_status",
            "is_duplicate",
            "duplicate_of_evidence_id",
        ]
        for item in sections.get("evidence_inventory", {}).get("data", {}).get("items", []):
            rows.append([
                inv_id,
                item.get("evidence_id", ""),
                item.get("filename", ""),
                item.get("evidence_category", ""),
                item.get("file_size_bytes", 0),
                item.get("sha256_hash", ""),
                item.get("uploaded_at", ""),
                item.get("validation_status", ""),
                item.get("integrity_status", ""),
                item.get("is_duplicate", False),
                item.get("duplicate_of_evidence_id", ""),
            ])

    elif sec_key == "timeline_events":
        headers = [
            "investigation_id",
            "timeline_event_id",
            "source_evidence_id",
            "event_type",
            "observed_timestamp_utc",
            "estimated_corrected_timestamp_utc",
            "timestamp_status",
            "anomaly_classification",
            "object_name",
        ]
        for ev in sections.get("timeline_reconstruction", {}).get("data", {}).get("events", []):
            rows.append([
                inv_id,
                ev.get("timeline_event_id", ""),
                ev.get("source_evidence_id", ""),
                ev.get("event_type", ""),
                ev.get("observed_timestamp_utc", ""),
                ev.get("estimated_corrected_timestamp_utc", ""),
                ev.get("timestamp_status", ""),
                ev.get("anomaly_classification", ""),
                ev.get("object_name", ""),
            ])

    elif sec_key == "time_anchors":
        headers = [
            "investigation_id",
            "anchor_id",
            "anchor_type",
            "evidence_id",
            "reference_source",
            "reference_timestamp_utc",
            "system_timestamp_utc",
            "timezone",
            "calculated_offset_seconds",
            "uncertainty_seconds",
            "reliability_tier",
            "is_outlier",
        ]
        for a in sections.get("time_anchor_analysis", {}).get("data", {}).get("anchors", []):
            rows.append([
                inv_id,
                a.get("anchor_id", ""),
                a.get("anchor_type", ""),
                a.get("evidence_id", ""),
                a.get("reference_source", ""),
                a.get("reference_timestamp_utc", ""),
                a.get("system_timestamp_utc", ""),
                a.get("timezone", ""),
                a.get("calculated_offset_seconds", ""),
                a.get("uncertainty_seconds", ""),
                a.get("reliability_tier", ""),
                a.get("is_outlier", False),
            ])

    elif sec_key == "clock_offsets":
        headers = [
            "investigation_id",
            "segment_id",
            "segment_start_utc",
            "segment_end_utc",
            "offset_seconds",
            "drift_rate_sec_per_day",
            "uncertainty_seconds",
            "stability_classification",
        ]
        for s in sections.get("clock_offset_analysis", {}).get("data", {}).get("clock_model_segments", []):
            rows.append([
                inv_id,
                s.get("segment_id", ""),
                s.get("segment_start_utc", ""),
                s.get("segment_end_utc", ""),
                s.get("offset_seconds", ""),
                s.get("drift_rate_sec_per_day", ""),
                s.get("uncertainty_seconds", ""),
                s.get("stability_classification", ""),
            ])

    elif sec_key == "ntfs_findings":
        headers = [
            "investigation_id",
            "finding_id",
            "rule_id",
            "file_name",
            "classification",
            "severity",
            "si_created_utc",
            "fn_created_utc",
            "summary",
        ]
        for f in sections.get("ntfs_timestamp_analysis", {}).get("data", {}).get("findings", []):
            rows.append([
                inv_id,
                f.get("finding_id", ""),
                f.get("rule_id", ""),
                f.get("file_name", "") or f.get("object_name", ""),
                f.get("classification", ""),
                f.get("severity", ""),
                f.get("si_created_utc", ""),
                f.get("fn_created_utc", ""),
                f.get("summary", ""),
            ])

    elif sec_key == "ml_anomalies":
        headers = [
            "investigation_id",
            "prediction_id",
            "event_id",
            "model_id",
            "anomaly_score",
            "anomaly_classification",
            "review_status",
        ]
        for p in sections.get("ml_anomaly_analysis", {}).get("data", {}).get("predictions", []):
            rows.append([
                inv_id,
                p.get("prediction_id", ""),
                p.get("event_id", ""),
                p.get("model_id", ""),
                p.get("anomaly_score", ""),
                p.get("anomaly_classification", ""),
                p.get("review_status", ""),
            ])

    elif sec_key == "investigator_reviews":
        headers = [
            "investigation_id",
            "report_id",
            "review_id",
            "review_status",
            "reviewer_name",
            "reviewed_at",
            "rationale",
        ]
        for r in sections.get("investigator_review", {}).get("data", {}).get("reviews", []):
            rows.append([
                inv_id,
                rep_id,
                r.get("review_id", ""),
                r.get("review_status", ""),
                r.get("reviewer_name", ""),
                r.get("reviewed_at", ""),
                r.get("rationale", ""),
            ])

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow([neutralize_csv_cell(h) for h in headers])
    for row in rows:
        writer.writerow([neutralize_csv_cell(cell) for cell in row])

    filename = f"{rep_id}_{sec_key}.csv"
    return filename, buf.getvalue().encode("utf-8")


def export_html_report(report_doc: Dict[str, Any]) -> bytes:
    """Exports the structured forensic report to standalone, safe HTML bytes."""
    html_str = render_forensic_report_html(report_doc)
    return html_str.encode("utf-8")


def _pdf_escape(val: Any) -> str:
    text = "" if val is None else str(val)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _build_wrapped_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    col_weights: Sequence[float],
    avail_width: float,
    cell_style: ParagraphStyle,
    header_style: ParagraphStyle,
) -> Table:
    """Builds a ReportLab Table with Paragraph cells and bounded widths so it never overflows."""
    total_w = sum(col_weights) or 1.0
    col_widths = [avail_width * (w / total_w) for w in col_weights]

    table_data: List[List[Paragraph]] = [
        [Paragraph(_pdf_escape(h), header_style) for h in headers]
    ]
    for row in rows:
        table_data.append([Paragraph(_pdf_escape(c), cell_style) for c in row])

    tbl = Table(table_data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def export_pdf_report(report_doc: Dict[str, Any]) -> bytes:
    """Generates a multi-page ReportLab PDF forensic report from verified report data."""
    buf = io.BytesIO()
    meta = report_doc["metadata"]
    selected = report_doc["selected_sections"]
    sections = report_doc["sections"]
    validation = report_doc["validation"]

    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.65 * inch,
        title=f"{meta['report_title']} ({meta['report_id']})",
        author="ETA-Forensics Automated Report Engine",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ETATitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=10,
    )
    h1_style = ParagraphStyle(
        "ETAH1",
        parent=styles["Heading1"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ETABody",
        parent=styles["Normal"],
        fontSize=9.2,
        leading=12.5,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=5,
    )
    muted_style = ParagraphStyle(
        "ETAMuted",
        parent=body_style,
        textColor=colors.HexColor("#475569"),
        fontName="Helvetica-Oblique",
    )
    cell_style = ParagraphStyle(
        "ETACell",
        parent=styles["Normal"],
        fontSize=7.6,
        leading=9.6,
        textColor=colors.HexColor("#0F172A"),
        wordWrap="CJK",
    )
    header_style = ParagraphStyle(
        "ETACellHeader",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    avail_w = doc.width
    story: List[Any] = []

    # Cover Page
    story.append(Spacer(1, 0.35 * inch))
    story.append(Paragraph("ETA-FORENSICS", h1_style))
    story.append(Paragraph(_pdf_escape(meta["report_title"]), title_style))
    story.append(
        Paragraph(
            "An Explainable AI-Assisted Framework for Automated Time-Anchor Identification "
            "and Temporal Anomaly Analysis in Digital Forensics",
            muted_style,
        )
    )
    story.append(Spacer(1, 0.25 * inch))

    cover_rows = [
        ["Investigation ID", meta["investigation_id"]],
        ["Report ID", meta["report_id"]],
        ["Version Number", f"v{meta['version_number']}"],
        ["Generated Timestamp (UTC)", meta["generated_at_utc"]],
        ["Report Status", meta["report_status"]],
        ["Generated By", meta["generated_by"]],
        ["Validation Status", validation.get("validation_status", "passed")],
    ]
    story.append(
        _build_wrapped_table(
            ["Report Metadata Field", "Value"],
            cover_rows,
            [2.2, 4.8],
            avail_w,
            cell_style,
            header_style,
        )
    )
    story.append(Spacer(1, 0.25 * inch))
    story.append(
        Paragraph(
            f"<b>Mandatory Disclaimer:</b> {_pdf_escape(report_doc.get('disclaimer', ''))}",
            body_style,
        )
    )
    story.append(PageBreak())

    # Table of Contents
    story.append(Paragraph("Table of Contents", h1_style))
    toc_rows = []
    for key in selected:
        sec = sections.get(key)
        if not sec:
            continue
        toc_rows.append([
            sec.get("title", key),
            sec.get("availability_status", "available").upper(),
            str(sec.get("record_count", 0)),
        ])
    story.append(
        _build_wrapped_table(
            ["Section", "Availability", "Records"],
            toc_rows,
            [4.5, 1.4, 1.0],
            avail_w,
            cell_style,
            header_style,
        )
    )
    if validation.get("warnings"):
        story.append(Spacer(1, 0.15 * inch))
        story.append(Paragraph("<b>Validation Warnings:</b>", body_style))
        for w in validation["warnings"]:
            story.append(Paragraph(f"- {_pdf_escape(w)}", muted_style))
    story.append(PageBreak())

    # Numbered Sections
    for key in selected:
        sec = sections.get(key)
        if not sec:
            continue
        story.append(Paragraph(_pdf_escape(sec.get("title", key)), h1_style))
        story.append(
            Paragraph(
                f"Availability: <b>{_pdf_escape(sec.get('availability_status', 'available').upper())}</b> "
                f"| Records: {_pdf_escape(sec.get('record_count', 0))}",
                muted_style,
            )
        )
        _append_pdf_section_content(
            story, key, sec.get("data", {}), avail_w, body_style, muted_style, cell_style, header_style
        )
        story.append(Spacer(1, 0.14 * inch))

    def _draw_header_footer(canvas: Any, doc_obj: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#475569"))
        canvas.drawString(
            doc_obj.leftMargin,
            LETTER[1] - 0.45 * inch,
            f"ETA-Forensics | {meta['investigation_id']} | {meta['report_id']} v{meta['version_number']}",
        )
        canvas.drawRightString(
            LETTER[0] - doc_obj.rightMargin,
            LETTER[1] - 0.45 * inch,
            f"UTC: {meta['generated_at_utc']}",
        )
        canvas.drawString(
            doc_obj.leftMargin,
            0.4 * inch,
            "Investigative Technical Aid — Requires Human Investigator Review",
        )
        canvas.drawRightString(
            LETTER[0] - doc_obj.rightMargin,
            0.4 * inch,
            f"Page {doc_obj.page}",
        )
        canvas.restoreState()

    doc.build(story, onFirstPage=_draw_header_footer, onLaterPages=_draw_header_footer)
    return buf.getvalue()


def _append_pdf_section_content(
    story: List[Any],
    key: str,
    data: Dict[str, Any],
    avail_w: float,
    body_style: ParagraphStyle,
    muted_style: ParagraphStyle,
    cell_style: ParagraphStyle,
    header_style: ParagraphStyle,
) -> None:
    if key in {"cover_page", "investigation_details", "appendices"}:
        rows = [[k.replace("_", " ").title(), v] for k, v in data.items()]
        story.append(_build_wrapped_table(["Field", "Value"], rows or [["Info", "Unavailable"]], [2.2, 4.8], avail_w, cell_style, header_style))
        return

    if key == "executive_summary":
        for label, field_key in [
            ("Investigation Objective", "investigation_objective"),
            ("Evidence Sources Analyzed", "evidence_sources_count"),
            ("Evidence Integrity Status", "evidence_integrity_summary_text"),
            ("Clock Analysis Overview", "clock_analysis_overview"),
            ("Major Findings", "major_findings_summary"),
            ("Temporal Anomalies", "temporal_anomalies_summary"),
            ("Important Limitations", "important_limitations"),
            ("Investigator Review Status", "investigator_review_status"),
        ]:
            story.append(Paragraph(f"<b>{label}:</b> {_pdf_escape(data.get(field_key, 'Unavailable'))}", body_style))
        return

    if key == "evidence_inventory":
        items = data.get("items", [])
        if not items:
            story.append(Paragraph("No Phase 3 evidence files recorded.", muted_style))
            return
        rows = [
            [
                e.get("evidence_id", ""),
                e.get("filename", ""),
                e.get("evidence_category", ""),
                e.get("file_size_bytes", 0),
                e.get("sha256_hash", ""),
                e.get("integrity_status", "NOT VERIFIED"),
            ]
            for e in items
        ]
        story.append(
            _build_wrapped_table(
                ["Evidence ID", "Filename", "Category", "Bytes", "SHA-256", "Integrity"],
                rows,
                [1.1, 1.3, 1.1, 0.6, 2.1, 0.8],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "artifact_extraction":
        story.append(
            Paragraph(
                f"Total Extracted Events: {data.get('total_extracted_events', 0)} | "
                f"Missing/Invalid Timestamps: {data.get('missing_timestamp_events', 0)}",
                body_style,
            )
        )
        runs = data.get("extraction_runs", [])
        if not runs:
            story.append(Paragraph("No Phase 4 extraction runs recorded.", muted_style))
            return
        rows = [
            [
                r.get("run_id", ""),
                r.get("evidence_id", ""),
                r.get("parser_name", ""),
                r.get("parsing_mode", ""),
                r.get("status", ""),
                r.get("records_extracted", 0),
            ]
            for r in runs
        ]
        story.append(
            _build_wrapped_table(
                ["Run ID", "Evidence ID", "Parser", "Mode", "Status", "Records"],
                rows,
                [1.2, 1.1, 1.2, 1.3, 0.8, 0.7],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "time_anchor_analysis":
        anchors = data.get("anchors", [])
        story.append(Paragraph(_pdf_escape(data.get("offset_convention", "")), muted_style))
        if not anchors:
            story.append(Paragraph("No Phase 5 time anchors recorded.", muted_style))
            return
        rows = [
            [
                a.get("anchor_id", ""),
                a.get("anchor_type", ""),
                a.get("reference_source", ""),
                a.get("reference_timestamp_utc", ""),
                a.get("system_timestamp_utc", ""),
                a.get("calculated_offset_seconds", ""),
                a.get("uncertainty_seconds", ""),
            ]
            for a in anchors[:80]
        ]
        story.append(
            _build_wrapped_table(
                ["Anchor ID", "Category", "Reference", "Ref UTC", "Sys UTC", "Offset (s)", "Uncert (s)"],
                rows,
                [0.9, 1.1, 1.1, 1.3, 1.3, 0.65, 0.65],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "clock_offset_analysis":
        segs = data.get("clock_model_segments", [])
        story.append(Paragraph(_pdf_escape(data.get("timestamp_separation_note", "")), muted_style))
        if not segs:
            story.append(Paragraph("No Phase 6 piecewise clock segments recorded.", muted_style))
            return
        rows = [
            [
                s.get("segment_id", ""),
                s.get("segment_start_utc", ""),
                s.get("segment_end_utc", ""),
                s.get("offset_seconds", ""),
                s.get("drift_rate_sec_per_day", ""),
                s.get("stability_classification", ""),
            ]
            for s in segs
        ]
        story.append(
            _build_wrapped_table(
                ["Segment ID", "Start UTC", "End UTC", "Offset (s)", "Drift (s/d)", "Stability"],
                rows,
                [1.0, 1.4, 1.4, 0.8, 0.8, 1.3],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "ntfs_timestamp_analysis":
        findings = data.get("findings", [])
        if not findings:
            story.append(Paragraph("No Phase 7 NTFS findings recorded.", muted_style))
            return
        rows = [
            [
                f.get("finding_id", ""),
                f.get("rule_id", ""),
                f.get("file_name", "") or f.get("object_name", ""),
                f.get("classification", ""),
                f.get("severity", ""),
                f.get("summary", ""),
            ]
            for f in findings[:80]
        ]
        story.append(
            _build_wrapped_table(
                ["Finding ID", "Rule", "File", "Classification", "Severity", "Summary"],
                rows,
                [0.9, 0.7, 1.1, 1.2, 0.7, 2.4],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "ml_anomaly_analysis":
        preds = data.get("predictions", [])
        story.append(Paragraph(_pdf_escape(data.get("ml_distinction_note", "")), muted_style))
        if not preds:
            story.append(Paragraph("No Phase 8 ML anomaly predictions recorded.", muted_style))
            return
        rows = [
            [
                p.get("prediction_id", ""),
                p.get("event_id", ""),
                p.get("anomaly_score", ""),
                p.get("anomaly_classification", ""),
                p.get("review_status", ""),
            ]
            for p in preds[:80]
        ]
        story.append(
            _build_wrapped_table(
                ["Prediction ID", "Event ID", "Score", "Classification", "Review Status"],
                rows,
                [1.3, 1.3, 0.8, 1.8, 1.3],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "timeline_reconstruction":
        events = data.get("events", [])
        if not events:
            story.append(Paragraph("No Phase 9 timeline events cached.", muted_style))
            return
        rows = [
            [
                e.get("timeline_event_id", ""),
                e.get("event_type", ""),
                e.get("observed_timestamp_utc", ""),
                e.get("estimated_corrected_timestamp_utc", ""),
                e.get("timestamp_status", ""),
            ]
            for e in events[:100]
        ]
        story.append(
            _build_wrapped_table(
                ["Timeline ID", "Event Type", "Observed UTC", "Estimated Corrected UTC", "TS Status"],
                rows,
                [1.1, 1.3, 1.6, 1.6, 1.0],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "rag_knowledge_references":
        refs = data.get("references", [])
        if not refs:
            story.append(Paragraph("No validated Phase 10 RAG citations referenced.", muted_style))
            return
        rows = [
            [
                r.get("knowledge_source_id", ""),
                r.get("source_title", ""),
                r.get("relevant_section", ""),
                r.get("citation_code", ""),
                r.get("verification_status", ""),
            ]
            for r in refs
        ]
        story.append(
            _build_wrapped_table(
                ["Source ID", "Title", "Section", "Citation", "Verification"],
                rows,
                [1.2, 2.0, 1.4, 1.1, 1.0],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "explainable_ai_findings":
        expls = data.get("explanations", [])
        story.append(Paragraph(_pdf_escape(data.get("advisory_notice", "")), muted_style))
        if not expls:
            story.append(Paragraph("No Phase 11 AI investigation explanations recorded.", muted_style))
            return
        rows = [
            [
                x.get("explanation_id", ""),
                x.get("question_text", ""),
                x.get("model_used", ""),
                x.get("review_status", ""),
                x.get("bounded_conclusion", ""),
            ]
            for x in expls[:30]
        ]
        story.append(
            _build_wrapped_table(
                ["Explanation ID", "Investigator Query", "Model", "Review", "Bounded Conclusion"],
                rows,
                [1.1, 1.8, 1.1, 0.8, 2.2],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "evidence_gaps_recommendations":
        items = data.get("items", [])
        if not items:
            story.append(Paragraph("No evidence gaps or recommendations recorded.", muted_style))
            return
        rows = [
            [
                g.get("priority", ""),
                g.get("related_evidence", ""),
                g.get("reason", ""),
                g.get("additional_info_required", ""),
            ]
            for g in items
        ]
        story.append(
            _build_wrapped_table(
                ["Priority", "Related Evidence", "Reason", "Additional Info Required"],
                rows,
                [0.8, 1.4, 2.4, 2.4],
                avail_w,
                cell_style,
                header_style,
            )
        )
        return

    if key == "limitations_disclaimers":
        story.append(Paragraph(_pdf_escape(data.get("disclaimer", "")), body_style))
        return

    if key == "investigator_review":
        revs = data.get("reviews", [])
        story.append(
            Paragraph(
                f"Current Review Status: <b>{_pdf_escape(data.get('current_review_status', 'pending'))}</b> "
                "(Automated reports are never auto-approved.)",
                body_style,
            )
        )
        if not revs:
            story.append(Paragraph("No investigator review recorded yet.", muted_style))
            return
        rows = [
            [
                r.get("review_id", ""),
                r.get("review_status", ""),
                r.get("reviewer_name", ""),
                r.get("reviewed_at", ""),
                r.get("rationale", ""),
            ]
            for r in revs
        ]
        story.append(
            _build_wrapped_table(
                ["Review ID", "Status", "Reviewer", "Reviewed At (UTC)", "Rationale"],
                rows,
                [1.1, 0.9, 1.2, 1.3, 2.5],
                avail_w,
                cell_style,
                header_style,
            )
        )
