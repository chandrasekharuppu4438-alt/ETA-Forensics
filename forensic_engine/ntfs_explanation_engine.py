"""Explainable Forensic Findings Engine for Phase 7 NTFS Detection.

Builds the mandatory 12-part forensic explanation structure and concise
investigator-friendly summary for every NTFS detection finding while enforcing
strict evidentiary restraint:
- Never claims confirmed timestamp manipulation or attacker intent.
- Explicitly states alternative benign explanations, Phase 5 anchor assessment,
  Phase 6 clock-boundary assessment, additional evidence needed, and what
  cannot be concluded from the current artifacts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence


def build_ntfs_explanation(
    *,
    what_was_detected: str,
    supporting_ntfs_artifacts: Sequence[str],
    exact_source_records: Sequence[str],
    timestamps_compared: Dict[str, Any],
    calculated_difference: str,
    detection_rule_applied: str,
    why_pattern_is_suspicious: str,
    alternative_explanations: Sequence[str],
    phase5_anchor_assessment: str,
    phase6_boundary_assessment: str,
    additional_evidence_needed: Sequence[str],
    what_cannot_be_concluded: str,
) -> Dict[str, Any]:
    """Constructs the standardized 12-part structured forensic explanation dictionary."""
    clean_artifacts = [str(a) for a in supporting_ntfs_artifacts if str(a).strip()]
    clean_records = [str(r) for r in exact_source_records if str(r).strip()]
    clean_alts = [str(a).strip() for a in alternative_explanations if str(a).strip()]
    clean_needed = [str(n).strip() for n in additional_evidence_needed if str(n).strip()]

    if not clean_alts:
        clean_alts = [
            "Legitimate OS/filesystem operations, archive extraction, backup restoration, or system clock adjustments."
        ]
    if not clean_needed:
        clean_needed = [
            "Raw binary NTFS artifacts ($MFT, $UsnJrnl:$J, $LogFile), Volume Shadow Copies, and independent external network/server logs."
        ]

    return {
        "1_what_was_detected": what_was_detected.strip(),
        "2_supporting_ntfs_artifacts": clean_artifacts,
        "3_exact_source_records": clean_records,
        "4_timestamps_compared": timestamps_compared,
        "5_calculated_difference": calculated_difference.strip(),
        "6_detection_rule_applied": detection_rule_applied.strip(),
        "7_why_pattern_is_suspicious": why_pattern_is_suspicious.strip(),
        "8_alternative_explanations": clean_alts,
        "9_phase5_anchor_assessment": phase5_anchor_assessment.strip(),
        "10_phase6_boundary_assessment": phase6_boundary_assessment.strip(),
        "11_additional_evidence_needed": clean_needed,
        "12_what_cannot_be_concluded": what_cannot_be_concluded.strip(),
    }


def build_concise_summary(
    *,
    rule_id: str,
    rule_name: str,
    file_name: str,
    classification: str,
    key_observation: str,
    calculated_difference_seconds: Optional[float] = None,
) -> str:
    """Produces a concise, non-accusatory investigator-friendly summary line."""
    target = f"'{file_name}'" if file_name else "investigation artifact coverage"
    diff_clause = ""
    if calculated_difference_seconds is not None:
        diff_clause = f" (delta: {calculated_difference_seconds:+.2f}s)"
    if classification == "strong_cross_artifact_indicator":
        qualifier = "Strong cross-artifact indicator (requires human verification; not proof of manipulation)"
    elif classification == "suspicious_timestamp_pattern":
        qualifier = "Suspicious timestamp pattern requiring investigator review"
    elif classification == "informational_indicator":
        qualifier = "Informational indicator"
    elif classification == "insufficient_evidence":
        qualifier = "Insufficient forensic coverage"
    else:
        qualifier = classification.replace("_", " ").capitalize()
    return f"[{rule_id} · {rule_name}] {qualifier} on {target}{diff_clause}: {key_observation}"


def derive_confidence(
    *,
    independent_artifact_count: int,
    has_file_ref_match: bool = False,
    has_both_si_fn: bool = False,
    has_supported_temporal_context: bool = False,
    has_conflicting_anchors: bool = False,
    is_coverage_gap: bool = False,
) -> tuple[str, str]:
    """Derives qualitative confidence level and transparent rationale from concrete evidence conditions.

    Never emits arbitrary percentage scores.
    """
    if is_coverage_gap:
        return (
            "insufficient",
            "Derived from missing or incomplete NTFS/temporal artifacts; insufficient coverage to assign a higher confidence level.",
        )

    factors: List[str] = []
    score_tier = 0

    if independent_artifact_count >= 3:
        score_tier += 3
        factors.append(f"corroborated across {independent_artifact_count} independent artifact types")
    elif independent_artifact_count == 2:
        score_tier += 2
        factors.append("corroborated across 2 independent artifact types")
    elif independent_artifact_count == 1:
        score_tier += 1
        factors.append("observed in 1 artifact source")

    if has_file_ref_match:
        score_tier += 1
        factors.append("linked via NTFS file reference number")
    if has_both_si_fn:
        score_tier += 1
        factors.append("complete $SI and $FN attribute pairs available")
    if has_supported_temporal_context:
        score_tier += 1
        factors.append("evaluated within a supported Phase 5/6 temporal baseline")
    if has_conflicting_anchors:
        score_tier = max(1, score_tier - 1)
        factors.append("downgraded due to conflicting external time anchors")

    if score_tier >= 5 and independent_artifact_count >= 2:
        level = "high"
    elif score_tier >= 3:
        level = "medium"
    elif score_tier >= 1:
        level = "low"
    else:
        level = "insufficient"

    rationale = (
        f"Confidence '{level}' derived from documented evidence conditions: "
        + ("; ".join(factors) if factors else "minimal supporting metadata")
        + ". Qualitative confidence reflects corroboration depth, not mathematical probability of tampering."
    )
    return level, rationale
