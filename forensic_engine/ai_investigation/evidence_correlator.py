"""Phase 11 Cross-Artifact Evidence Correlation & Contradiction Analysis Engine.

Correlates evidence and analytical findings across Phases 3–10 for a single
investigation using strict identifier-first matching (forensic_event_id,
file_reference + sequence_number, evidence_id, anchor_id, finding_id,
prediction_id) before temporal proximity.

Key guarantees:
  - Suppresses duplicate representations (same finding_fingerprint, same
    forensic_event_id across Phase 4 & Phase 9, duplicate uploaded evidence).
  - Separates independent supporting artifacts from single-source observations.
  - Explicitly detects contradictory evidence (conflicting anchors, ML vs. NTFS
    rule disagreements, rejected findings, clock boundary conflicts).
  - Never conflates rule-based indicators, statistical anomalies, ML advisory
    anomalies, and investigator-reviewed findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from database.models import AI_EVIDENCE_DISTINCTION_LABELS
from forensic_engine.ai_investigation.context_builder import InvestigationContextBundle


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    cleaned = str(ts).strip()
    if not cleaned:
        return None
    try:
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


@dataclass
class CorrelatedRelationship:
    """Single cross-artifact relationship, corroboration, contradiction, or duplicate suppression."""

    relationship_type: str  # supporting_independent | contradictory | duplicate_suppressed | temporal_proximity
    correlation_basis: str  # identifier | file_reference | temporal_proximity | cross_module_link
    source_module_a: str
    source_record_id_a: str
    source_module_b: str
    source_record_id_b: str
    evidence_distinction: str
    independent_sources_count: int
    duplicate_suppressed_count: int
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "relationship_type": self.relationship_type,
            "correlation_basis": self.correlation_basis,
            "source_module_a": self.source_module_a,
            "source_record_id_a": self.source_record_id_a,
            "source_module_b": self.source_module_b,
            "source_record_id_b": self.source_record_id_b,
            "evidence_distinction": self.evidence_distinction,
            "evidence_distinction_label": AI_EVIDENCE_DISTINCTION_LABELS.get(
                self.evidence_distinction, self.evidence_distinction
            ),
            "independent_sources_count": self.independent_sources_count,
            "duplicate_suppressed_count": self.duplicate_suppressed_count,
            "summary": self.summary,
            "details": self.details,
            "limitations": self.limitations,
        }


@dataclass
class EvidenceCorrelationReport:
    """Structured correlation output across all loaded modules for one investigation."""

    investigation_id: str
    supporting_relationships: List[CorrelatedRelationship] = field(default_factory=list)
    contradictions: List[CorrelatedRelationship] = field(default_factory=list)
    duplicate_suppressions: List[CorrelatedRelationship] = field(default_factory=list)
    independent_source_clusters: List[Dict[str, Any]] = field(default_factory=list)
    distinction_counts: Dict[str, int] = field(default_factory=dict)
    unsupported_conclusions: List[str] = field(default_factory=list)
    alternative_explanations: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def all_relationships(self) -> List[CorrelatedRelationship]:
        return [
            *self.supporting_relationships,
            *self.contradictions,
            *self.duplicate_suppressions,
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "supporting_relationships": [r.to_dict() for r in self.supporting_relationships],
            "contradictions": [r.to_dict() for r in self.contradictions],
            "duplicate_suppressions": [r.to_dict() for r in self.duplicate_suppressions],
            "independent_source_clusters": self.independent_source_clusters,
            "distinction_counts": self.distinction_counts,
            "unsupported_conclusions": self.unsupported_conclusions,
            "alternative_explanations": self.alternative_explanations,
            "limitations": self.limitations,
        }


def correlate_investigation_evidence(
    bundle: InvestigationContextBundle,
    focus_record_ids: Optional[List[str]] = None,
    focus_filenames: Optional[List[str]] = None,
    proximity_tolerance_seconds: float = 300.0,
) -> EvidenceCorrelationReport:
    """Correlates cross-artifact evidence with identifier-first priority and deduplication."""
    report = EvidenceCorrelationReport(investigation_id=bundle.investigation_id)
    focus_ids = {r.strip() for r in (focus_record_ids or []) if r and r.strip()}
    focus_names = {n.strip().lower() for n in (focus_filenames or []) if n and n.strip()}

    # Track distinction breakdown across loaded context items
    dist_counts: Dict[str, int] = {}
    for item in bundle.context_items:
        dist_counts[item.evidence_distinction] = dist_counts.get(item.evidence_distinction, 0) + 1
    report.distinction_counts = dist_counts

    # ------------------------------------------------------------------
    # 1. Duplicate Detection & Suppression (never double-count duplicates)
    # ------------------------------------------------------------------
    # 1a. Duplicate uploaded evidence files
    for ev in bundle.evidence_inventory:
        if ev.get("is_duplicate") and ev.get("duplicate_of_evidence_id"):
            report.duplicate_suppressions.append(
                CorrelatedRelationship(
                    relationship_type="duplicate_suppressed",
                    correlation_basis="identifier",
                    source_module_a="phase3_evidence",
                    source_record_id_a=ev["evidence_id"],
                    source_module_b="phase3_evidence",
                    source_record_id_b=str(ev["duplicate_of_evidence_id"]),
                    evidence_distinction="observed_evidence",
                    independent_sources_count=1,
                    duplicate_suppressed_count=1,
                    summary=(
                        f"Evidence {ev['evidence_id']} ({ev['original_filename']}) is a byte-identical "
                        f"SHA-256 duplicate of {ev['duplicate_of_evidence_id']}; counted as 1 independent source."
                    ),
                    details={"sha256_hash": ev["sha256_hash"]},
                    limitations="Duplicate copies do not provide independent corroboration.",
                )
            )

    # 1b. Duplicate NTFS finding fingerprints
    seen_fp: Dict[str, str] = {}
    unique_ntfs_findings: List[Dict[str, Any]] = []
    for f in bundle.ntfs_findings:
        fp = f.get("finding_fingerprint") or ""
        if fp and fp in seen_fp:
            report.duplicate_suppressions.append(
                CorrelatedRelationship(
                    relationship_type="duplicate_suppressed",
                    correlation_basis="identifier",
                    source_module_a="phase7_ntfs_detection",
                    source_record_id_a=f["finding_id"],
                    source_module_b="phase7_ntfs_detection",
                    source_record_id_b=seen_fp[fp],
                    evidence_distinction="deterministic_finding",
                    independent_sources_count=1,
                    duplicate_suppressed_count=1,
                    summary=(
                        f"NTFS finding {f['finding_id']} shares fingerprint with {seen_fp[fp]} "
                        f"(rule {f['rule_id']}); suppressed as duplicate representation."
                    ),
                    details={"rule_id": f["rule_id"], "finding_fingerprint": fp},
                    limitations="Repeated rule triggers on the same underlying record are deduplicated.",
                )
            )
            continue
        if fp:
            seen_fp[fp] = f["finding_id"]
        unique_ntfs_findings.append(f)

    # 1c. Same forensic_event_id represented in both Phase 4 events and Phase 9 timeline cache
    event_ids_loaded = {e["event_id"] for e in bundle.forensic_events}
    timeline_dup_count = 0
    for tl in bundle.timeline_events:
        feid = tl.get("forensic_event_id")
        if feid and feid in event_ids_loaded:
            timeline_dup_count += 1
    if timeline_dup_count > 0:
        report.duplicate_suppressions.append(
            CorrelatedRelationship(
                relationship_type="duplicate_suppressed",
                correlation_basis="identifier",
                source_module_a="phase4_forensic_event",
                source_record_id_a=bundle.forensic_events[0]["event_id"],
                source_module_b="phase9_timeline",
                source_record_id_b=bundle.timeline_events[0]["timeline_event_id"],
                evidence_distinction="observed_evidence",
                independent_sources_count=1,
                duplicate_suppressed_count=timeline_dup_count,
                summary=(
                    f"{timeline_dup_count} Phase 9 timeline cache rows mirror underlying Phase 4 forensic_events "
                    "by forensic_event_id and are NOT counted as independent corroborating sources."
                ),
                details={"mirrored_event_count": timeline_dup_count},
                limitations="Phase 9 timeline events are unified projections of Phase 4–8 records.",
            )
        )

    # ------------------------------------------------------------------
    # 2. Identifier-Based Cross-Artifact Supporting Correlations
    # ------------------------------------------------------------------
    seen_pairs: Set[Tuple[str, str]] = set()

    def _add_support(rel: CorrelatedRelationship) -> None:
        key = tuple(sorted((rel.source_record_id_a, rel.source_record_id_b)))
        if key in seen_pairs:
            return
        seen_pairs.add(key)
        report.supporting_relationships.append(rel)

    # 2a. Phase 7 NTFS cross-artifact record correlations (MFT <-> USN <-> LogFile)
    for c in bundle.ntfs_correlations[:25]:
        if focus_names and c["file_name"].lower() not in focus_names and not focus_ids:
            # Keep if we have few total correlations
            if len(bundle.ntfs_correlations) > 12:
                continue
        _add_support(
            CorrelatedRelationship(
                relationship_type="supporting_independent",
                correlation_basis="file_reference" if c["file_reference"] else "identifier",
                source_module_a=f"phase7_{c['source_artifact_a']}",
                source_record_id_a=c["source_record_a"] or c["correlation_id"],
                source_module_b=f"phase7_{c['source_artifact_b']}",
                source_record_id_b=c["source_record_b"] or c["correlation_id"],
                evidence_distinction="correlated_evidence",
                independent_sources_count=max(2, int(c.get("independent_sources_count") or 2)),
                duplicate_suppressed_count=0,
                summary=(
                    f"NTFS correlation {c['correlation_id']} links {c['source_artifact_a']} and "
                    f"{c['source_artifact_b']} for '{c['file_name'] or c['file_reference']}' "
                    f"via {c['correlation_method']} (confidence={c['confidence_level']})."
                ),
                details={
                    "correlation_id": c["correlation_id"],
                    "file_name": c["file_name"],
                    "file_reference": c["file_reference"],
                    "sequence_number": c["sequence_number"],
                    "time_delta_seconds": c["time_delta_seconds"],
                },
                limitations=c.get("limitations") or "Cross-artifact linkage does not establish intent.",
            )
        )

    # 2b. Phase 8 ML <-> Phase 7 NTFS / Phase 5 Anchor / Phase 6 Boundary correlations
    ntfs_by_id = {f["finding_id"]: f for f in unique_ntfs_findings}
    pred_by_id = {p["prediction_id"]: p for p in bundle.ml_predictions}

    for mc in bundle.ml_correlations[:25]:
        pid = mc.get("prediction_id") or mc["correlation_id"]
        ctype = mc.get("correlation_type") or ""
        ntfs_ids = mc.get("related_ntfs_finding_ids") or []
        anchor_ids = mc.get("related_anchor_ids") or []
        boundary_ids = mc.get("related_boundary_ids") or []

        if ctype in (
            "ml_supported_by_ntfs",
            "ml_supported_by_clock_behavior",
            "ml_and_rule_aligned",
            "corroborated_by_rule_and_anchor",
            "corroborated_by_ntfs",
        ):
            target_id = ntfs_ids[0] if ntfs_ids else (boundary_ids[0] if boundary_ids else (anchor_ids[0] if anchor_ids else mc["correlation_id"]))
            target_mod = "phase7_ntfs_detection" if ntfs_ids else ("phase6_temporal_boundary" if boundary_ids else "phase5_time_anchors")
            _add_support(
                CorrelatedRelationship(
                    relationship_type="supporting_independent",
                    correlation_basis="cross_module_link",
                    source_module_a="phase8_ml_prediction",
                    source_record_id_a=str(pid),
                    source_module_b=target_mod,
                    source_record_id_b=str(target_id),
                    evidence_distinction="correlated_evidence",
                    independent_sources_count=max(2, int(mc.get("independent_evidence_count") or 2)),
                    duplicate_suppressed_count=0,
                    summary=(
                        f"ML prediction {pid} ({mc['ml_classification']}) aligns with "
                        f"{target_mod} record {target_id} ({mc['rule_classification']}): {mc['summary'][:180]}"
                    ),
                    details={
                        "correlation_id": mc["correlation_id"],
                        "correlation_type": ctype,
                        "related_ntfs_finding_ids": ntfs_ids,
                        "related_anchor_ids": anchor_ids,
                        "related_boundary_ids": boundary_ids,
                    },
                    limitations=(
                        mc.get("limitations")
                        or "ML anomaly scores are advisory statistical signals, not deterministic proof."
                    ),
                )
            )
        elif ctype in (
            "ml_without_rule_support",
            "rule_not_detected_by_ml",
            "conflicting_evidence",
            "ml_only_no_rule",
            "rule_only_normal_ml",
            "conflicting_ml_and_rule",
            "ml_and_rule_divergent",
        ):
            target_id = ntfs_ids[0] if ntfs_ids else mc["correlation_id"]
            report.contradictions.append(
                CorrelatedRelationship(
                    relationship_type="contradictory",
                    correlation_basis="cross_module_link",
                    source_module_a="phase8_ml_prediction",
                    source_record_id_a=str(pid),
                    source_module_b="phase7_ntfs_detection" if ntfs_ids else "phase8_ml_correlation",
                    source_record_id_b=str(target_id),
                    evidence_distinction="ml_anomaly",
                    independent_sources_count=max(1, int(mc.get("independent_evidence_count") or 1)),
                    duplicate_suppressed_count=0,
                    summary=(
                        f"Divergence ({ctype}) between ML prediction {pid} ({mc['ml_classification']}) "
                        f"and rule evaluation ({mc['rule_classification']}): {mc['summary'][:180]}"
                    ),
                    details={
                        "correlation_id": mc["correlation_id"],
                        "correlation_type": ctype,
                        "related_ntfs_finding_ids": ntfs_ids,
                    },
                    limitations=(
                        "ML divergence from deterministic rules requires manual investigator inspection "
                        "and may reflect benign operational outliers or missing artifact coverage."
                    ),
                )
            )

    # 2c. Direct identifier linkage from NTFS findings to supporting anchors / boundaries / ML predictions
    for f in unique_ntfs_findings[:20]:
        for aid in f.get("supporting_anchor_ids", [])[:2]:
            _add_support(
                CorrelatedRelationship(
                    relationship_type="supporting_independent",
                    correlation_basis="identifier",
                    source_module_a="phase7_ntfs_detection",
                    source_record_id_a=f["finding_id"],
                    source_module_b="phase5_time_anchors",
                    source_record_id_b=str(aid),
                    evidence_distinction="correlated_evidence",
                    independent_sources_count=2,
                    duplicate_suppressed_count=0,
                    summary=(
                        f"NTFS finding {f['finding_id']} ({f['rule_id']}, '{f['file_name']}') "
                        f"is contextualized by time anchor {aid}."
                    ),
                    details={"rule_id": f["rule_id"], "file_name": f["file_name"]},
                    limitations="Anchor context clarifies clock offset but does not independently confirm file tampering.",
                )
            )
        for bid in f.get("supporting_boundary_ids", [])[:2]:
            _add_support(
                CorrelatedRelationship(
                    relationship_type="supporting_independent",
                    correlation_basis="identifier",
                    source_module_a="phase7_ntfs_detection",
                    source_record_id_a=f["finding_id"],
                    source_module_b="phase6_temporal_boundary",
                    source_record_id_b=str(bid),
                    evidence_distinction="correlated_evidence",
                    independent_sources_count=2,
                    duplicate_suppressed_count=0,
                    summary=(
                        f"NTFS finding {f['finding_id']} ({f['rule_id']}) overlaps temporal boundary {bid}, "
                        "which may represent a system clock change affecting observed timestamps."
                    ),
                    details={"rule_id": f["rule_id"], "boundary_id": bid},
                    limitations="Clock changes near an NTFS discrepancy are an alternative explanation to file-level timestomping.",
                )
            )

    # 2d. Direct link from ML predictions to NTFS findings (if not already covered by ml_correlations)
    for p in bundle.ml_predictions[:25]:
        if p["anomaly_classification"] in ("high_anomaly_score", "unusual_pattern"):
            for fid in p.get("related_ntfs_finding_ids", [])[:2]:
                if fid in ntfs_by_id:
                    _add_support(
                        CorrelatedRelationship(
                            relationship_type="supporting_independent",
                            correlation_basis="identifier",
                            source_module_a="phase8_ml_prediction",
                            source_record_id_a=p["prediction_id"],
                            source_module_b="phase7_ntfs_detection",
                            source_record_id_b=fid,
                            evidence_distinction="correlated_evidence",
                            independent_sources_count=2,
                            duplicate_suppressed_count=0,
                            summary=(
                                f"Flagged ML prediction {p['prediction_id']} (score={p['anomaly_score']}) "
                                f"links by ID to deterministic NTFS finding {fid} ({ntfs_by_id[fid]['rule_id']})."
                            ),
                            details={"anomaly_score": p["anomaly_score"], "rule_id": ntfs_by_id[fid]["rule_id"]},
                            limitations="Combined ML and rule indicators still require investigator verification.",
                        )
                    )

    # ------------------------------------------------------------------
    # 3. Contradictory Findings & Conflicts
    # ------------------------------------------------------------------
    # 3a. Conflicting time anchors from Phase 5 clock_offset_estimates
    for est in bundle.clock_offset_estimates:
        if est.get("has_conflicts") or est.get("outlier_anchor_ids"):
            outliers = est.get("outlier_anchor_ids") or []
            supporting = est.get("supporting_anchor_ids") or []
            report.contradictions.append(
                CorrelatedRelationship(
                    relationship_type="contradictory",
                    correlation_basis="cross_module_link",
                    source_module_a="phase5_clock_offset",
                    source_record_id_a=est["estimate_id"],
                    source_module_b="phase5_time_anchors",
                    source_record_id_b=str(outliers[0]) if outliers else est["estimate_id"],
                    evidence_distinction="statistical_anomaly",
                    independent_sources_count=len(supporting),
                    duplicate_suppressed_count=0,
                    summary=(
                        f"Clock offset estimate {est['estimate_id']} reports conflicting anchors "
                        f"(outliers: {', '.join(str(x) for x in outliers) or 'variation exceeded threshold'}; "
                        f"range {est['min_offset_seconds']}s to {est['max_offset_seconds']}s)."
                    ),
                    details={
                        "outlier_anchor_ids": outliers,
                        "offset_variation_seconds": est["offset_variation_seconds"],
                    },
                    limitations="Conflicting anchors may indicate an abrupt clock change, timezone mismatch, or unreliable reference.",
                )
            )

    # 3b. Investigator-rejected NTFS findings vs. active indicators
    for f in unique_ntfs_findings:
        if f["review_status"] == "rejected_indicator":
            report.contradictions.append(
                CorrelatedRelationship(
                    relationship_type="contradictory",
                    correlation_basis="identifier",
                    source_module_a="phase7_ntfs_detection",
                    source_record_id_a=f["finding_id"],
                    source_module_b="investigator_review",
                    source_record_id_b=f["finding_id"],
                    evidence_distinction="investigator_reviewed",
                    independent_sources_count=1,
                    duplicate_suppressed_count=0,
                    summary=(
                        f"Automated NTFS finding {f['finding_id']} ({f['rule_id']}) was REJECTED by an investigator "
                        f"(notes: {f['reviewer_notes'] or 'no notes recorded'})."
                    ),
                    details={"review_status": f["review_status"]},
                    limitations="Investigator review supersedes automated rule indicators.",
                )
            )

    # 3c. Evidence integrity verification failures
    for v in bundle.verifications:
        if v["status"] in ("FAIL", "MISSING"):
            report.contradictions.append(
                CorrelatedRelationship(
                    relationship_type="contradictory",
                    correlation_basis="identifier",
                    source_module_a="phase3_verification",
                    source_record_id_a=f"VER-{v['verification_id']}",
                    source_module_b="phase3_evidence",
                    source_record_id_b=v["evidence_id"],
                    evidence_distinction="observed_evidence",
                    independent_sources_count=1,
                    duplicate_suppressed_count=0,
                    summary=(
                        f"Evidence {v['evidence_id']} SHA-256 verification status is {v['status']} "
                        f"(expected {v['expected_sha256'][:12]}..., computed {v['computed_sha256'][:12]}...)."
                    ),
                    details={"verification_status": v["status"]},
                    limitations="Findings derived from evidence with failed hash integrity cannot be relied upon without re-acquisition.",
                )
            )

    # 3d. Phase 6 conflicting-anchor or backward clock temporal anomalies
    for an in bundle.temporal_anomalies:
        if an["anomaly_type"] in ("conflicting_anchors", "backward_clock_movement", "abrupt_offset_change"):
            anchor_ref = an["supporting_anchor_ids"][0] if an.get("supporting_anchor_ids") else an["anomaly_id"]
            report.contradictions.append(
                CorrelatedRelationship(
                    relationship_type="contradictory",
                    correlation_basis="identifier",
                    source_module_a="phase6_temporal_anomaly",
                    source_record_id_a=an["anomaly_id"],
                    source_module_b="phase5_time_anchors",
                    source_record_id_b=str(anchor_ref),
                    evidence_distinction="deterministic_finding",
                    independent_sources_count=max(1, len(an.get("supporting_anchor_ids", []))),
                    duplicate_suppressed_count=0,
                    summary=(
                        f"Temporal anomaly {an['anomaly_id']} ({an['anomaly_type']}, {an['severity']}): "
                        f"{an['explanation'][:200]}"
                    ),
                    details={
                        "observed_value": an["observed_value"],
                        "expected_value": an["expected_value"],
                    },
                    limitations=an.get("limitations") or "Temporal discontinuity does not distinguish manual change from NTP/DST adjustment.",
                )
            )

    # ------------------------------------------------------------------
    # 4. Secondary Temporal Proximity Check (only after identifier matching)
    # ------------------------------------------------------------------
    if bundle.temporal_boundaries and unique_ntfs_findings:
        for b in bundle.temporal_boundaries[:10]:
            b_start = _parse_iso(b.get("earliest_possible_time") or b.get("boundary_start_utc"))
            b_end = _parse_iso(b.get("latest_possible_time") or b.get("boundary_end_utc"))
            if not b_start or not b_end:
                continue
            for f in unique_ntfs_findings[:15]:
                if b["boundary_id"] in f.get("supporting_boundary_ids", []):
                    continue
                compared = f.get("timestamps_compared") or {}
                for ts_label, ts_val in compared.items():
                    dt = _parse_iso(str(ts_val))
                    if dt is None:
                        continue
                    if (
                        (b_start.timestamp() - proximity_tolerance_seconds)
                        <= dt.timestamp()
                        <= (b_end.timestamp() + proximity_tolerance_seconds)
                    ):
                        _add_support(
                            CorrelatedRelationship(
                                relationship_type="temporal_proximity",
                                correlation_basis="temporal_proximity",
                                source_module_a="phase7_ntfs_detection",
                                source_record_id_a=f["finding_id"],
                                source_module_b="phase6_temporal_boundary",
                                source_record_id_b=b["boundary_id"],
                                evidence_distinction="correlated_evidence",
                                independent_sources_count=2,
                                duplicate_suppressed_count=0,
                                summary=(
                                    f"Temporal proximity (±{int(proximity_tolerance_seconds)}s): "
                                    f"NTFS finding {f['finding_id']} timestamp '{ts_label}' ({ts_val}) "
                                    f"falls near clock boundary {b['boundary_id']} ({b['boundary_type']})."
                                ),
                                details={"timestamp_field": ts_label, "timestamp_value": str(ts_val)},
                                limitations="Temporal proximity is weaker than identifier-based linkage and does not establish causation.",
                            )
                        )
                        break

    # ------------------------------------------------------------------
    # 5. Independent Source Clusters (by filename / file_reference)
    # ------------------------------------------------------------------
    clusters: Dict[str, Dict[str, Any]] = {}
    for f in unique_ntfs_findings:
        key = (f["file_name"] or f["file_reference"] or f["finding_id"]).strip().lower()
        cl = clusters.setdefault(
            key,
            {
                "object_label": f["file_name"] or f["file_reference"] or f["finding_id"],
                "file_reference": f["file_reference"],
                "independent_artifacts": set(),
                "ntfs_finding_ids": [],
                "ml_prediction_ids": [],
                "event_ids": [],
                "anchor_ids": [],
            },
        )
        for art in f.get("supporting_artifacts", []):
            cl["independent_artifacts"].add(str(art))
        cl["ntfs_finding_ids"].append(f["finding_id"])
        cl["event_ids"].extend(f.get("supporting_event_ids", []))
        cl["anchor_ids"].extend(f.get("supporting_anchor_ids", []))

    for p in bundle.ml_predictions:
        if p["anomaly_classification"] not in ("high_anomaly_score", "unusual_pattern"):
            continue
        key = (p["object_name"] or p["record_key"]).strip().lower()
        if key in clusters:
            clusters[key]["ml_prediction_ids"].append(p["prediction_id"])
            clusters[key]["independent_artifacts"].add(f"ml:{p['source_artifact']}")

    for cl in clusters.values():
        report.independent_source_clusters.append(
            {
                "object_label": cl["object_label"],
                "file_reference": cl["file_reference"],
                "independent_artifacts": sorted(cl["independent_artifacts"]),
                "independent_artifact_count": len(cl["independent_artifacts"]),
                "ntfs_finding_ids": sorted(set(cl["ntfs_finding_ids"])),
                "ml_prediction_ids": sorted(set(cl["ml_prediction_ids"])),
                "event_ids": sorted(set(cl["event_ids"]))[:10],
                "anchor_ids": sorted(set(cl["anchor_ids"]))[:10],
            }
        )
    report.independent_source_clusters.sort(
        key=lambda x: (-x["independent_artifact_count"], -len(x["ntfs_finding_ids"]))
    )

    # ------------------------------------------------------------------
    # 6. Unsupported Temporal Conclusions & Alternative Explanations
    # ------------------------------------------------------------------
    if not bundle.time_anchors:
        report.unsupported_conclusions.append(
            "No verified time anchors are stored; converting observed local timestamps to true UTC cannot be supported."
        )
    unsupported_segments = [s for s in bundle.clock_model_segments if not s.get("is_supported")]
    if unsupported_segments:
        report.unsupported_conclusions.append(
            f"{len(unsupported_segments)} clock-model segment(s) lack sufficient anchor support; "
            "timestamp correction inside those intervals requires caution and cannot be asserted precisely."
        )
    if bundle.ntfs_findings and not bundle.time_anchors:
        report.unsupported_conclusions.append(
            "NTFS timestamp indicators exist without external time anchors; system-wide clock skew cannot yet be ruled out."
        )

    alt_set: List[str] = []
    for f in unique_ntfs_findings[:10]:
        for alt in f.get("alternative_explanations", []):
            s = str(alt).strip()
            if s and s not in alt_set:
                alt_set.append(s)
    for an in bundle.temporal_anomalies[:8]:
        for alt in an.get("alternative_explanations", []):
            s = str(alt).strip()
            if s and s not in alt_set:
                alt_set.append(s)
    if not alt_set:
        alt_set.extend(
            [
                "Legitimate file copy/move or backup/restore operations preserving original modification times.",
                "Automatic NTP/W32Time synchronization, daylight saving time transitions, or VM resume clock adjustments.",
                "Normal Windows NTFS tunneling behavior or software installer/patching bursts.",
            ]
        )
    report.alternative_explanations = alt_set[:8]

    if not report.supporting_relationships and not report.contradictions:
        report.limitations.append(
            "No cross-artifact relationships could be linked from the currently executed modules."
        )
    report.limitations.append(
        "Identifier-based matching is prioritized over temporal proximity; duplicate records are excluded from independent source counts."
    )

    return report
