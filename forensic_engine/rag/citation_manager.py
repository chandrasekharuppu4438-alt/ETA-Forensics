"""Strict citation builder and anti-hallucination citation validator for Phase 10 RAG.

Ensures:
- Every citation references an actually retrieved chunk or authorized case record.
- No missing metadata (author, publication date, URL, page number) is ever fabricated.
- Any unverified or invented inline reference (e.g., `[S99]`) is detected and flagged.
- Outputs cleanly distinguish directly supported statements, reasonable interpretations,
  unsupported information, and conflicting source statements.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from forensic_engine.rag.context_builder import BuiltContext, SourceConflict
from forensic_engine.rag.retriever import RetrievedPassage


_INLINE_REF_RE = re.compile(r"\[([SC]\d+)\]")


@dataclass
class StructuredCitation:
    """Verified structured citation linked directly to a retrieved passage."""

    source_ref: str
    source_kind: str
    document_id: str
    chunk_id: str
    document_title: str
    section_title: str
    page_number: Optional[int]
    source_location: str
    author: Optional[str]
    publisher: Optional[str]
    publication_date: Optional[str]
    source_url: Optional[str]
    verification_status: str
    reliability_tier: int
    similarity_score: float
    supporting_passage: str
    cited_in_answer: bool = True
    verified_in_retrieval: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_ref": self.source_ref,
            "source_kind": self.source_kind,
            "document_id": self.document_id,
            "chunk_id": self.chunk_id,
            "document_title": self.document_title,
            "section_title": self.section_title,
            "page_number": self.page_number,
            "source_location": self.source_location,
            "author": self.author,
            "publisher": self.publisher,
            "publication_date": self.publication_date,
            "source_url": self.source_url,
            "verification_status": self.verification_status,
            "reliability_tier": self.reliability_tier,
            "similarity_score": round(self.similarity_score, 4),
            "supporting_passage": self.supporting_passage,
            "cited_in_answer": self.cited_in_answer,
            "verified_in_retrieval": self.verified_in_retrieval,
        }


@dataclass
class CitationValidationReport:
    """Validation result auditing every inline reference in a generated answer."""

    citations: List[StructuredCitation] = field(default_factory=list)
    referenced_ids: List[str] = field(default_factory=list)
    valid_referenced_ids: List[str] = field(default_factory=list)
    unverified_referenced_ids: List[str] = field(default_factory=list)
    all_citations_verified: bool = True
    sanitized_answer_text: str = ""
    directly_supported_statements: List[str] = field(default_factory=list)
    reasonable_interpretations: List[str] = field(default_factory=list)
    unsupported_information: List[str] = field(default_factory=list)
    conflicting_source_statements: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "citations": [c.to_dict() for c in self.citations],
            "referenced_ids": self.referenced_ids,
            "valid_referenced_ids": self.valid_referenced_ids,
            "unverified_referenced_ids": self.unverified_referenced_ids,
            "all_citations_verified": self.all_citations_verified,
            "directly_supported_statements": self.directly_supported_statements,
            "reasonable_interpretations": self.reasonable_interpretations,
            "unsupported_information": self.unsupported_information,
            "conflicting_source_statements": self.conflicting_source_statements,
        }


def _excerpt_passage(text: str, max_chars: int = 320) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= max_chars:
        return compact
    return compact[: max_chars - 3].rstrip() + "..."


def build_citation_from_passage(
    passage: RetrievedPassage,
    cited_in_answer: bool = True,
) -> StructuredCitation:
    """Converts a RetrievedPassage into a non-fabricated StructuredCitation."""
    return StructuredCitation(
        source_ref=passage.source_ref,
        source_kind=passage.source_kind,
        document_id=passage.document_id,
        chunk_id=passage.chunk_id,
        document_title=passage.document_title,
        section_title=passage.section_title,
        page_number=passage.page_number,  # Preserves None if unavailable
        source_location=passage.source_location,
        author=passage.author,  # Preserves None if unavailable
        publisher=passage.publisher,
        publication_date=passage.publication_date,
        source_url=passage.source_url,
        verification_status=passage.verification_status,
        reliability_tier=passage.reliability_tier,
        similarity_score=passage.combined_score,
        supporting_passage=_excerpt_passage(passage.chunk_text),
        cited_in_answer=cited_in_answer,
        verified_in_retrieval=True,
    )


def extract_referenced_source_ids(answer_text: str) -> List[str]:
    """Returns ordered unique inline citation tags such as ['S1', 'S2', 'C1']."""
    seen: Dict[str, None] = {}
    for match in _INLINE_REF_RE.finditer(answer_text or ""):
        seen[match.group(1)] = None
    return list(seen.keys())


def _extract_claim_categories(
    answer_text: str,
    valid_refs: Sequence[str],
    conflicts: Sequence[SourceConflict],
    insufficient_context: bool,
) -> tuple[List[str], List[str], List[str]]:
    """Partitions answer sentences into directly supported, interpretive, and unsupported buckets."""
    directly_supported: List[str] = []
    interpretations: List[str] = []
    unsupported: List[str] = []

    if insufficient_context:
        unsupported.append(
            "Insufficient retrieved forensic knowledge or authorized case context to answer conclusively."
        )
        return directly_supported, interpretations, unsupported

    valid_set = set(valid_refs)
    lines = [ln.strip() for ln in (answer_text or "").splitlines() if ln.strip()]
    current_bucket = "default"

    for line in lines:
        lower = line.lower()
        if line.startswith("#") or lower.startswith("**"):
            if "directly supported" in lower or "grounded evidence" in lower:
                current_bucket = "supported"
                continue
            if "interpretation" in lower or "forensic context" in lower or "analysis" in lower:
                current_bucket = "interpretation"
                continue
            if "limitation" in lower or "unsupported" in lower or "insufficient" in lower or "gap" in lower:
                current_bucket = "unsupported"
                continue
            if "conflict" in lower:
                current_bucket = "conflict"
                continue

        clean_line = re.sub(r"^[-*•]\s+", "", line).strip()
        if len(clean_line) < 12:
            continue

        refs_in_line = [m.group(1) for m in _INLINE_REF_RE.finditer(clean_line)]
        has_valid_ref = any(r in valid_set for r in refs_in_line)

        if current_bucket == "unsupported" or any(
            kw in lower
            for kw in (
                "not covered",
                "not specified in the retrieved",
                "insufficient",
                "does not contain",
                "no retrieved",
                "cannot be determined",
                "requires independent verification",
            )
        ):
            unsupported.append(clean_line)
        elif current_bucket == "interpretation" or any(
            kw in lower
            for kw in (
                "suggests",
                "may indicate",
                "consistent with",
                "investigators should",
                "corroborate",
                "alternative explanation",
                "benign",
            )
        ):
            interpretations.append(clean_line)
        elif has_valid_ref or current_bucket == "supported":
            directly_supported.append(clean_line)

    if not unsupported and not conflicts:
        unsupported.append(
            "Claims outside the cited passages above were not retrieved and are intentionally omitted."
        )

    return directly_supported[:10], interpretations[:8], unsupported[:8]


def validate_and_build_citations(
    answer_text: str,
    built_context: BuiltContext,
    insufficient_context: bool = False,
) -> CitationValidationReport:
    """Validates every inline citation against actually retrieved passages."""
    referenced = extract_referenced_source_ids(answer_text)
    valid_refs: List[str] = []
    unverified_refs: List[str] = []

    for ref in referenced:
        if ref in built_context.source_map:
            valid_refs.append(ref)
        else:
            unverified_refs.append(ref)

    sanitized_text = answer_text or ""
    if unverified_refs:
        for bad_ref in unverified_refs:
            sanitized_text = sanitized_text.replace(
                f"[{bad_ref}]",
                f"[UNVERIFIED_REFERENCE:{bad_ref}]",
            )
        sanitized_text += (
            "\n\n[Citation Audit Notice: Unverified source reference(s) "
            f"{', '.join(unverified_refs)} were flagged because they were not present "
            "in the retrieved passages.]"
        )

    # Build structured citations for all cited sources first, then attach any remaining retrieved sources
    citations: List[StructuredCitation] = []
    added_refs: set[str] = set()
    for ref in valid_refs:
        passage = built_context.source_map[ref]
        citations.append(build_citation_from_passage(passage, cited_in_answer=True))
        added_refs.add(ref)

    if not insufficient_context:
        for ref, passage in built_context.source_map.items():
            if ref not in added_refs:
                citations.append(build_citation_from_passage(passage, cited_in_answer=False))
                added_refs.add(ref)

    supported, interpretations, unsupported = _extract_claim_categories(
        sanitized_text,
        valid_refs,
        built_context.conflicts,
        insufficient_context,
    )

    return CitationValidationReport(
        citations=citations,
        referenced_ids=referenced,
        valid_referenced_ids=valid_refs,
        unverified_referenced_ids=unverified_refs,
        all_citations_verified=len(unverified_refs) == 0,
        sanitized_answer_text=sanitized_text,
        directly_supported_statements=supported,
        reasonable_interpretations=interpretations,
        unsupported_information=unsupported,
        conflicting_source_statements=[c.to_dict() for c in built_context.conflicts],
    )
