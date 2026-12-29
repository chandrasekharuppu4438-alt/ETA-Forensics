"""Phase 11 Forensic Question Classification Engine.

Classifies investigator natural-language questions across all 16 forensic
investigation categories, extracts explicit record identifiers (event IDs,
evidence IDs, finding IDs, ML prediction IDs, anchor IDs, timeline IDs,
MFT entry numbers, filenames), determines required Phase 1–10 modules and
Phase 10 RAG knowledge categories, and never widens access across cases.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from database.models import AI_QUESTION_CATEGORY_LABELS

_RECORD_ID_PATTERN = re.compile(
    r"\b("
    r"INV-[A-Za-z0-9_-]+|"
    r"EV-[A-Za-z0-9_-]+|"
    r"EVT-[A-Za-z0-9_-]+|"
    r"ANC-[A-Za-z0-9_-]+|"
    r"EST-[A-Za-z0-9_-]+|"
    r"TW-[A-Za-z0-9_-]+|"
    r"BND-[A-Za-z0-9_-]+|"
    r"TANOM-[A-Za-z0-9_-]+|"
    r"SEG-[A-Za-z0-9_-]+|"
    r"NFND-[A-Za-z0-9_-]+|"
    r"FND-[A-Za-z0-9_-]+|"
    r"NCORR-[A-Za-z0-9_-]+|"
    r"MLPRED-[A-Za-z0-9_-]+|"
    r"MLMOD-[A-Za-z0-9_-]+|"
    r"MLCORR-[A-Za-z0-9_-]+|"
    r"TL-[A-Za-z0-9_-]+|"
    r"NTFS-\d{3}"
    r")\b",
    re.IGNORECASE,
)

_FILENAME_PATTERN = re.compile(
    r"\b([A-Za-z0-9_.\-]{2,64}\.(?:exe|dll|ps1|bat|txt|docx|xlsx|pdf|csv|evtx|sqlite|db|zip|log|sys|vbs|js|py))\b",
    re.IGNORECASE,
)

_MFT_ENTRY_PATTERN = re.compile(r"\b(?:mft|entry|record)\s*(?:number|no\.?|#|:)?\s*(\d{1,10})\b", re.IGNORECASE)


# (category, weighted_keywords, required_modules, rag_categories)
_CATEGORY_RULES: Tuple[Tuple[str, Tuple[Tuple[str, float], ...], Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "investigation_summary",
        (
            ("investigation summary", 4.0),
            ("case summary", 4.0),
            ("summarize", 3.2),
            ("summary", 2.8),
            ("overview", 2.8),
            ("status of the case", 3.5),
            ("overall findings", 3.2),
            ("what have we found", 3.0),
            ("executive brief", 3.0),
        ),
        (
            "investigation",
            "evidence",
            "verifications",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "temporal_anomalies",
            "clock_segments",
            "ntfs_findings",
            "ntfs_correlations",
            "ml_predictions",
            "timeline",
        ),
        ("forensic_reporting", "digital_forensics_fundamentals"),
    ),
    (
        "evidence_integrity",
        (
            ("sha-256", 4.0),
            ("sha256", 4.0),
            ("hash", 3.2),
            ("integrity", 3.5),
            ("chain of custody", 4.0),
            ("custody", 3.0),
            ("tampered evidence", 3.5),
            ("verification history", 3.5),
            ("read-only", 2.5),
            ("evidence inventory", 2.8),
        ),
        ("investigation", "evidence", "verifications"),
        ("evidence_integrity_and_custody", "forensic_investigation_standards"),
    ),
    (
        "usn_journal_interpretation",
        (
            ("usn", 4.2),
            ("$usnjrnl", 4.5),
            ("usnjrnl", 4.5),
            ("basic_info_change", 4.5),
            ("update sequence", 4.0),
            ("reason flag", 3.2),
        ),
        ("investigation", "evidence", "events", "ntfs_findings", "ntfs_correlations", "timeline"),
        ("usn_journal_analysis", "ntfs_filesystem_forensics"),
    ),
    (
        "logfile_interpretation",
        (
            ("$logfile", 4.5),
            ("logfile", 4.2),
            ("lsn", 3.8),
            ("redo operation", 4.0),
            ("undo operation", 4.0),
            ("updateresidentvalue", 4.2),
            ("transaction log", 3.4),
        ),
        ("investigation", "evidence", "events", "ntfs_findings", "ntfs_correlations", "timeline"),
        ("logfile_analysis", "ntfs_filesystem_forensics"),
    ),
    (
        "ntfs_timestamp_analysis",
        (
            ("ntfs", 3.5),
            ("$mft", 4.0),
            ("mft", 3.6),
            ("$standard_information", 4.5),
            ("$si", 4.0),
            ("0x10", 3.6),
            ("$file_name", 4.5),
            ("$fn", 4.0),
            ("0x30", 3.6),
            ("timestomp", 4.5),
            ("timestomping", 4.5),
            ("setfiletime", 4.2),
            ("mace", 3.8),
            ("macb", 3.8),
            ("tunneling", 3.6),
            ("subsecond", 3.4),
            ("ntfs-00", 4.2),
        ),
        (
            "investigation",
            "evidence",
            "events",
            "anchors",
            "temporal_boundaries",
            "ntfs_findings",
            "ntfs_correlations",
            "ml_predictions",
            "timeline",
        ),
        ("ntfs_filesystem_forensics", "mft_and_mace_timestamps", "usn_journal_analysis", "logfile_analysis"),
    ),
    (
        "ml_anomaly_explanation",
        (
            ("isolation forest", 4.8),
            ("ml anomaly", 4.5),
            ("machine learning", 4.0),
            ("anomaly score", 4.2),
            ("mlpred", 4.5),
            ("ml model", 4.0),
            ("perturbation", 3.8),
            ("feature contribution", 4.0),
            ("unusual feature", 3.8),
            ("high_anomaly_score", 4.5),
            ("unusual_pattern", 4.0),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "temporal_boundaries",
            "ntfs_findings",
            "ml_predictions",
            "ml_explanations",
            "ml_correlations",
            "timeline",
        ),
        ("isolation_forest", "temporal_anomaly_detection"),
    ),
    (
        "clock_offset_explanation",
        (
            ("clock offset", 4.5),
            ("clock skew", 4.5),
            ("clock drift", 4.5),
            ("piecewise", 4.0),
            ("windowed offset", 4.2),
            ("skew", 3.2),
            ("drift", 3.4),
            ("bios clock", 3.8),
            ("corrected timestamp", 3.6),
            ("estimated utc", 3.4),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "clock_segments",
            "temporal_anomalies",
        ),
        ("clock_drift_and_offset_analysis", "system_clock_and_time_sync", "time_anchors"),
    ),
    (
        "time_anchor_explanation",
        (
            ("time anchor", 4.6),
            ("time-anchor", 4.6),
            ("anchor", 3.4),
            ("external reference", 4.0),
            ("ntp", 3.6),
            ("w32time", 3.8),
            ("event id 4616", 4.0),
            ("4616", 3.4),
            ("anchoring event", 4.2),
        ),
        ("investigation", "events", "anchors", "offsets", "temporal_windows", "temporal_boundaries"),
        ("time_anchors", "system_clock_and_time_sync", "windows_event_log_forensics"),
    ),
    (
        "temporal_anomaly_explanation",
        (
            ("temporal anomaly", 4.6),
            ("temporal boundary", 4.4),
            ("abrupt change", 4.0),
            ("clock jump", 4.2),
            ("backward clock", 4.2),
            ("conflicting anchor", 4.0),
            ("transition interval", 3.8),
            ("tanom-", 4.5),
            ("bnd-", 4.0),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "temporal_anomalies",
            "clock_segments",
            "ml_predictions",
        ),
        ("temporal_anomaly_detection", "clock_drift_and_offset_analysis"),
    ),
    (
        "timestamp_interpretation",
        (
            ("timestamp", 3.0),
            ("observed vs", 3.8),
            ("observed versus", 3.8),
            ("when did", 3.2),
            ("what time", 3.0),
            ("timezone", 3.4),
            ("utc", 2.8),
            ("webkit epoch", 3.8),
            ("filetime", 3.4),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "offsets",
            "clock_segments",
            "temporal_boundaries",
            "ntfs_findings",
            "timeline",
        ),
        ("time_anchors", "clock_drift_and_offset_analysis", "forensic_timeline_reconstruction"),
    ),
    (
        "event_correlation",
        (
            ("correlate", 4.2),
            ("correlation", 4.2),
            ("cross-artifact", 4.4),
            ("cross artifact", 4.4),
            ("contradict", 4.0),
            ("contradictory", 4.2),
            ("conflict", 3.4),
            ("duplicate evidence", 4.0),
            ("independent source", 3.8),
            ("related event", 3.6),
        ),
        (
            "investigation",
            "evidence",
            "events",
            "anchors",
            "temporal_boundaries",
            "ntfs_findings",
            "ntfs_correlations",
            "ml_predictions",
            "ml_correlations",
            "timeline",
        ),
        ("forensic_timeline_reconstruction", "ntfs_filesystem_forensics"),
    ),
    (
        "timeline_reconstruction",
        (
            ("timeline", 4.2),
            ("chronolog", 4.0),
            ("sequence of events", 4.2),
            ("reconstruct", 3.8),
            ("reconstruction", 3.8),
            ("super-timeline", 4.2),
            ("what happened first", 3.6),
            ("tl-", 4.0),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "temporal_boundaries",
            "clock_segments",
            "ntfs_findings",
            "ml_predictions",
            "timeline",
        ),
        ("forensic_timeline_reconstruction", "time_anchors"),
    ),
    (
        "evidence_gap_identification",
        (
            ("evidence gap", 4.8),
            ("missing evidence", 4.6),
            ("missing artifact", 4.6),
            ("what is missing", 4.4),
            ("coverage gap", 4.4),
            ("limitation", 3.4),
            ("incomplete", 3.4),
            ("insufficient evidence", 4.0),
            ("unavailable artifact", 4.0),
        ),
        (
            "investigation",
            "evidence",
            "verifications",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "ntfs_findings",
            "ml_predictions",
            "timeline",
        ),
        ("digital_forensics_fundamentals", "evidence_integrity_and_custody"),
    ),
    (
        "alternative_explanation_analysis",
        (
            ("alternative explanation", 4.8),
            ("benign", 4.0),
            ("legitimate", 3.8),
            ("false positive", 4.4),
            ("innocent", 3.6),
            ("could this be normal", 4.2),
            ("other explanation", 4.0),
            ("file copy", 3.4),
            ("software update", 3.4),
            ("dst", 3.2),
        ),
        (
            "investigation",
            "events",
            "anchors",
            "temporal_boundaries",
            "temporal_anomalies",
            "ntfs_findings",
            "ml_predictions",
            "ml_explanations",
            "timeline",
        ),
        ("ntfs_filesystem_forensics", "temporal_anomaly_detection", "forensic_reporting"),
    ),
    (
        "further_investigation_recommendations",
        (
            ("next step", 4.6),
            ("recommend", 4.2),
            ("recommendation", 4.4),
            ("what should i check", 4.4),
            ("further investigation", 4.8),
            ("additional collection", 4.4),
            ("how to verify", 3.8),
            ("follow-up action", 4.2),
            ("collect next", 4.2),
        ),
        (
            "investigation",
            "evidence",
            "verifications",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "ntfs_findings",
            "ml_predictions",
            "timeline",
        ),
        ("forensic_investigation_standards", "digital_forensics_fundamentals"),
    ),
    (
        "general_forensic_knowledge",
        (
            ("in general", 3.5),
            ("what is the standard", 3.8),
            ("according to iso", 4.2),
            ("iso/iec 27037", 4.4),
            ("nist sp 800-86", 4.4),
            ("swgde", 4.2),
            ("how does windows", 3.4),
            ("how does ntfs work", 3.8),
            ("define ", 3.4),
            ("explain the concept", 3.8),
        ),
        ("investigation",),
        ("digital_forensics_fundamentals", "forensic_investigation_standards"),
    ),
)

_CASE_SIGNAL_TOKENS = (
    "this case",
    "this investigation",
    "our case",
    "our evidence",
    "uploaded",
    "detected",
    "finding",
    "findings",
    "prediction",
    "anchor",
    "anchors",
    "timeline",
    "sha-256",
    "mft",
    "usn",
    "logfile",
    "evtx",
    "chrome",
    "anomaly",
    "anomalies",
    "missing",
    "gap",
    "summary",
    "recommend",
)


@dataclass
class QuestionClassification:
    """Structured result of forensic question classification."""

    primary_category: str
    primary_label: str
    secondary_categories: List[str] = field(default_factory=list)
    required_modules: List[str] = field(default_factory=list)
    recommended_rag_categories: List[str] = field(default_factory=list)
    extracted_record_ids: List[str] = field(default_factory=list)
    extracted_filenames: List[str] = field(default_factory=list)
    extracted_mft_entries: List[str] = field(default_factory=list)
    requires_investigation_data: bool = True
    requires_rag_knowledge: bool = True
    matched_signals: List[str] = field(default_factory=list)
    classification_rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "primary_category": self.primary_category,
            "primary_label": self.primary_label,
            "secondary_categories": self.secondary_categories,
            "required_modules": self.required_modules,
            "recommended_rag_categories": self.recommended_rag_categories,
            "extracted_record_ids": self.extracted_record_ids,
            "extracted_filenames": self.extracted_filenames,
            "extracted_mft_entries": self.extracted_mft_entries,
            "requires_investigation_data": self.requires_investigation_data,
            "requires_rag_knowledge": self.requires_rag_knowledge,
            "matched_signals": self.matched_signals,
            "classification_rationale": self.classification_rationale,
        }


def classify_forensic_question(
    query: str,
    prior_category: Optional[str] = None,
) -> QuestionClassification:
    """Classifies an investigator query into one of 16 forensic categories."""
    cleaned = (query or "").strip()
    lower = cleaned.lower()

    record_ids = sorted({m.group(1) for m in _RECORD_ID_PATTERN.finditer(cleaned)})
    filenames = sorted({m.group(1) for m in _FILENAME_PATTERN.finditer(cleaned)})
    mft_entries = sorted({m.group(1) for m in _MFT_ENTRY_PATTERN.finditer(cleaned)})

    scores: Dict[str, float] = {}
    signals_by_cat: Dict[str, List[str]] = {}
    modules_by_cat: Dict[str, Tuple[str, ...]] = {}
    rag_by_cat: Dict[str, Tuple[str, ...]] = {}

    for category, kw_weights, req_mods, rag_cats in _CATEGORY_RULES:
        modules_by_cat[category] = req_mods
        rag_by_cat[category] = rag_cats
        total = 0.0
        hits: List[str] = []
        for phrase, weight in kw_weights:
            if phrase in lower:
                total += weight
                hits.append(phrase)
        if total > 0.0:
            scores[category] = total
            signals_by_cat[category] = hits

    # Boost categories implied by explicit record ID prefixes
    for rid in record_ids:
        upper = rid.upper()
        if upper.startswith(("NFND-", "FND-", "NCORR-", "NTFS-")):
            scores["ntfs_timestamp_analysis"] = scores.get("ntfs_timestamp_analysis", 0.0) + 4.0
            signals_by_cat.setdefault("ntfs_timestamp_analysis", []).append(f"id:{rid}")
        elif upper.startswith(("MLPRED-", "MLMOD-", "MLCORR-")):
            scores["ml_anomaly_explanation"] = scores.get("ml_anomaly_explanation", 0.0) + 4.5
            signals_by_cat.setdefault("ml_anomaly_explanation", []).append(f"id:{rid}")
        elif upper.startswith(("ANC-", "EST-")):
            scores["time_anchor_explanation"] = scores.get("time_anchor_explanation", 0.0) + 4.0
            signals_by_cat.setdefault("time_anchor_explanation", []).append(f"id:{rid}")
        elif upper.startswith(("TW-", "SEG-")):
            scores["clock_offset_explanation"] = scores.get("clock_offset_explanation", 0.0) + 4.0
            signals_by_cat.setdefault("clock_offset_explanation", []).append(f"id:{rid}")
        elif upper.startswith(("BND-", "TANOM-")):
            scores["temporal_anomaly_explanation"] = scores.get("temporal_anomaly_explanation", 0.0) + 4.0
            signals_by_cat.setdefault("temporal_anomaly_explanation", []).append(f"id:{rid}")
        elif upper.startswith("TL-"):
            scores["timeline_reconstruction"] = scores.get("timeline_reconstruction", 0.0) + 4.0
            signals_by_cat.setdefault("timeline_reconstruction", []).append(f"id:{rid}")
        elif upper.startswith("EV-"):
            scores["evidence_integrity"] = scores.get("evidence_integrity", 0.0) + 2.5
            signals_by_cat.setdefault("evidence_integrity", []).append(f"id:{rid}")
        elif upper.startswith("EVT-"):
            scores["timestamp_interpretation"] = scores.get("timestamp_interpretation", 0.0) + 3.0
            signals_by_cat.setdefault("timestamp_interpretation", []).append(f"id:{rid}")

    if mft_entries:
        scores["ntfs_timestamp_analysis"] = scores.get("ntfs_timestamp_analysis", 0.0) + 3.5
        signals_by_cat.setdefault("ntfs_timestamp_analysis", []).append(f"mft_entry:{mft_entries[0]}")

    # If a short follow-up question has no direct keyword hits, inherit prior category
    if not scores:
        if prior_category and prior_category in AI_QUESTION_CATEGORY_LABELS:
            primary = prior_category
            matched = ["follow_up_context"]
        elif any(tok in lower for tok in _CASE_SIGNAL_TOKENS) or filenames or record_ids:
            primary = "investigation_summary"
            matched = ["default_case_scope"]
        else:
            primary = "general_forensic_knowledge"
            matched = ["general_query_fallback"]
        secondary: List[str] = []
    else:
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        primary = ranked[0][0]
        matched = signals_by_cat.get(primary, [])
        secondary = [cat for cat, sc in ranked[1:4] if sc >= max(2.5, ranked[0][1] * 0.45)]

    # Merge required modules & RAG categories across primary + secondary
    req_modules_ordered: List[str] = []
    rag_cats_ordered: List[str] = []
    for cat in [primary, *secondary]:
        for mod in modules_by_cat.get(cat, ("investigation",)):
            if mod not in req_modules_ordered:
                req_modules_ordered.append(mod)
        for rc in rag_by_cat.get(cat, ()):
            if rc not in rag_cats_ordered:
                rag_cats_ordered.append(rc)

    # Pure general knowledge questions without case signals/IDs should NOT pull unrelated private case records
    has_case_ref = bool(
        record_ids
        or filenames
        or mft_entries
        or any(tok in lower for tok in ("this case", "this investigation", "our case", "in this case", "uploaded"))
    )
    requires_inv_data = not (primary == "general_forensic_knowledge" and not has_case_ref and not secondary)
    if not requires_inv_data:
        req_modules_ordered = ["investigation"]

    rationale = (
        f"Classified as '{AI_QUESTION_CATEGORY_LABELS[primary]}' "
        f"based on signals: {', '.join(matched[:6]) or 'default heuristics'}."
    )
    if secondary:
        rationale += (
            f" Secondary domains: {', '.join(AI_QUESTION_CATEGORY_LABELS[c] for c in secondary)}."
        )

    return QuestionClassification(
        primary_category=primary,
        primary_label=AI_QUESTION_CATEGORY_LABELS[primary],
        secondary_categories=secondary,
        required_modules=req_modules_ordered,
        recommended_rag_categories=rag_cats_ordered,
        extracted_record_ids=record_ids,
        extracted_filenames=filenames,
        extracted_mft_entries=mft_entries,
        requires_investigation_data=requires_inv_data,
        requires_rag_knowledge=True,
        matched_signals=matched,
        classification_rationale=rationale,
    )
