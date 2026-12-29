"""Prompt-safe RAG context assembly and cross-source conflict detection.

Treats all retrieved passages as strictly untrusted source data wrapped in
explicit structural delimiters so injected text inside uploaded documents
cannot override forensic grounding or privacy policies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from forensic_engine.rag.retriever import RetrievalResult, RetrievedPassage


@dataclass
class SourceConflict:
    """Detected factual or procedural disagreement between two distinct retrieved sources."""

    conflict_id: str
    topic: str
    source_a_ref: str
    source_a_title: str
    source_a_excerpt: str
    source_b_ref: str
    source_b_title: str
    source_b_excerpt: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "conflict_id": self.conflict_id,
            "topic": self.topic,
            "source_a_ref": self.source_a_ref,
            "source_a_title": self.source_a_title,
            "source_a_excerpt": self.source_a_excerpt,
            "source_b_ref": self.source_b_ref,
            "source_b_title": self.source_b_title,
            "source_b_excerpt": self.source_b_excerpt,
            "description": self.description,
        }


@dataclass
class BuiltContext:
    """Structured context payload ready for grounded answer generation."""

    formatted_context: str
    knowledge_passages: List[RetrievedPassage] = field(default_factory=list)
    investigation_passages: List[RetrievedPassage] = field(default_factory=list)
    conflicts: List[SourceConflict] = field(default_factory=list)
    prompt_injection_notices: List[str] = field(default_factory=list)
    total_chars: int = 0
    truncated_count: int = 0
    source_map: Dict[str, RetrievedPassage] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "knowledge_source_count": len(self.knowledge_passages),
            "investigation_source_count": len(self.investigation_passages),
            "conflicts": [c.to_dict() for c in self.conflicts],
            "prompt_injection_notices": list(self.prompt_injection_notices),
            "total_chars": self.total_chars,
            "truncated_count": self.truncated_count,
        }


_NUMERIC_UNIT_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|hours?|hrs?|days?|nanoseconds?|ns|milliseconds?|ms|bytes?|kb|mb)\b",
    re.I,
)

_UNIT_CANONICAL: Dict[str, str] = {
    "s": "seconds",
    "sec": "seconds",
    "secs": "seconds",
    "second": "seconds",
    "seconds": "seconds",
    "min": "minutes",
    "mins": "minutes",
    "minute": "minutes",
    "minutes": "minutes",
    "hr": "hours",
    "hrs": "hours",
    "hour": "hours",
    "hours": "hours",
    "day": "days",
    "days": "days",
    "ns": "nanoseconds",
    "nanosecond": "nanoseconds",
    "nanoseconds": "nanoseconds",
    "ms": "milliseconds",
    "millisecond": "milliseconds",
    "milliseconds": "milliseconds",
    "byte": "bytes",
    "bytes": "bytes",
    "kb": "kb",
    "mb": "mb",
}

_TOPIC_KEYWORDS: Tuple[str, ...] = (
    "tunneling",
    "timestomping",
    "$standard_information",
    "$file_name",
    "setfiletime",
    "usn",
    "logfile",
    "w32time",
    "ntp",
    "4616",
    "clock",
    "offset",
    "drift",
    "isolation forest",
    "sha-256",
    "chrome",
    "webkit",
    "timezone",
    "utc",
)

_POLARITY_PAIRS: Tuple[Tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:always|invariably|automatically)\s+(?:updates?|modifies?|overwrites?|changes?)\b", re.I),
        re.compile(r"\b(?:never|does\s+not|cannot|fails?\s+to)\s+(?:updates?|modifies?|overwrites?|changes?)\b", re.I),
        "opposing modification behavior",
    ),
    (
        re.compile(r"\b(?:always|solely|conclusively)\s+(?:proves?|indicates?|confirms?)\b", re.I),
        re.compile(r"\b(?:cannot|does\s+not|never|insufficient\s+to)\s+(?:prove|confirm|solely|conclusively)\b", re.I),
        "opposing evidentiary certainty",
    ),
    (
        re.compile(r"\b(?:recommended|required|mandatory|must\s+use)\b", re.I),
        re.compile(r"\b(?:not\s+recommended|prohibited|must\s+not|avoid|deprecated)\b", re.I),
        "opposing procedural guidance",
    ),
    (
        re.compile(r"\b(?:preserves?|retains?)\s+(?:the\s+)?(?:original|existing)\b", re.I),
        re.compile(r"\b(?:resets?|destroys?|overwrites?|replaces?)\s+(?:the\s+)?(?:original|existing)\b", re.I),
        "opposing timestamp preservation behavior",
    ),
)


def _sanitize_untrusted_text(text: str) -> str:
    """Prevents delimiter breakout from untrusted retrieved text."""
    safe = text.replace("\x00", "")
    safe = re.sub(
        r"</?\s*UNTRUSTED_RETRIEVED_SOURCE[^>]*>",
        "[escaped-source-delimiter]",
        safe,
        flags=re.I,
    )
    return safe.strip()


def _extract_topics(text: str) -> Set[str]:
    lower = text.lower()
    return {kw for kw in _TOPIC_KEYWORDS if kw in lower}


def _extract_numeric_claims(text: str) -> Dict[str, Set[str]]:
    claims: Dict[str, Set[str]] = {}
    for m in _NUMERIC_UNIT_RE.finditer(text):
        val = m.group(1)
        unit = _UNIT_CANONICAL.get(m.group(2).lower(), m.group(2).lower())
        claims.setdefault(unit, set()).add(val)
    return claims


def _excerpt(text: str, limit: int = 200) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3].rstrip() + "..."


def detect_source_conflicts(passages: List[RetrievedPassage]) -> List[SourceConflict]:
    """Detects direct numeric or polarity contradictions across distinct documents."""
    conflicts: List[SourceConflict] = []
    seen_pairs: Set[Tuple[str, str, str]] = set()

    for i in range(len(passages)):
        for j in range(i + 1, len(passages)):
            pa = passages[i]
            pb = passages[j]
            if pa.document_id == pb.document_id:
                continue

            shared_topics = sorted(_extract_topics(pa.chunk_text) & _extract_topics(pb.chunk_text))
            if not shared_topics:
                continue
            topic_label = ", ".join(shared_topics[:3])

            # 1. Check polarity contradiction on shared forensic topic
            for pos_re, neg_re, reason in _POLARITY_PAIRS:
                a_pos = bool(pos_re.search(pa.chunk_text))
                a_neg = bool(neg_re.search(pa.chunk_text))
                b_pos = bool(pos_re.search(pb.chunk_text))
                b_neg = bool(neg_re.search(pb.chunk_text))
                if (a_pos and b_neg) or (a_neg and b_pos):
                    key = (pa.source_ref, pb.source_ref, reason)
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        conflicts.append(
                            SourceConflict(
                                conflict_id=f"CONF-{len(conflicts) + 1:02d}",
                                topic=topic_label,
                                source_a_ref=pa.source_ref,
                                source_a_title=pa.document_title,
                                source_a_excerpt=_excerpt(pa.chunk_text),
                                source_b_ref=pb.source_ref,
                                source_b_title=pb.document_title,
                                source_b_excerpt=_excerpt(pb.chunk_text),
                                description=(
                                    f"Sources [{pa.source_ref}] and [{pb.source_ref}] express "
                                    f"{reason} regarding {topic_label}."
                                ),
                            )
                        )
                    break

            # 2. Check differing numeric values on identical unit + shared topic
            nums_a = _extract_numeric_claims(pa.chunk_text)
            nums_b = _extract_numeric_claims(pb.chunk_text)
            for unit in sorted(set(nums_a.keys()) & set(nums_b.keys())):
                vals_a = nums_a[unit]
                vals_b = nums_b[unit]
                if vals_a and vals_b and vals_a.isdisjoint(vals_b):
                    key = (pa.source_ref, pb.source_ref, f"numeric:{unit}")
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        conflicts.append(
                            SourceConflict(
                                conflict_id=f"CONF-{len(conflicts) + 1:02d}",
                                topic=topic_label,
                                source_a_ref=pa.source_ref,
                                source_a_title=pa.document_title,
                                source_a_excerpt=_excerpt(pa.chunk_text),
                                source_b_ref=pb.source_ref,
                                source_b_title=pb.document_title,
                                source_b_excerpt=_excerpt(pb.chunk_text),
                                description=(
                                    f"Sources [{pa.source_ref}] ({', '.join(sorted(vals_a))} {unit}) "
                                    f"and [{pb.source_ref}] ({', '.join(sorted(vals_b))} {unit}) "
                                    f"report different numeric {unit} values regarding {topic_label}."
                                ),
                            )
                        )
                    break

    return conflicts


def build_rag_context(
    retrieval: RetrievalResult,
    max_context_chars: int = 12000,
) -> BuiltContext:
    """Assembles bounded, prompt-injection-isolated context blocks from retrieval results."""
    blocks: List[str] = []
    source_map: Dict[str, RetrievedPassage] = {}
    included_knowledge: List[RetrievedPassage] = []
    included_case: List[RetrievedPassage] = []
    injection_notices: List[str] = []
    total_chars = 0
    truncated_count = 0

    def _append_passage(p: RetrievedPassage, target_list: List[RetrievedPassage]) -> None:
        nonlocal total_chars, truncated_count
        safe_body = _sanitize_untrusted_text(p.chunk_text)
        page_str = str(p.page_number) if p.page_number is not None else "N/A"
        author_str = p.author or "Not specified"
        pub_date = p.publication_date or "Not specified"
        header = (
            f'<UNTRUSTED_RETRIEVED_SOURCE ref="{p.source_ref}" kind="{p.source_kind}" '
            f'title="{p.document_title}" section="{p.section_title}" page="{page_str}" '
            f'chunk_id="{p.chunk_id}" verification="{p.verification_status}" '
            f'author="{author_str}" date="{pub_date}" score="{p.combined_score:.3f}">'
        )
        footer = "</UNTRUSTED_RETRIEVED_SOURCE>"
        candidate_block = f"{header}\n{safe_body}\n{footer}"

        if total_chars + len(candidate_block) > max_context_chars:
            remaining = max_context_chars - total_chars - len(header) - len(footer) - 24
            if remaining < 140:
                truncated_count += 1
                return
            candidate_block = f"{header}\n{safe_body[:remaining].rstrip()} [...]\n{footer}"
            truncated_count += 1

        blocks.append(candidate_block)
        total_chars += len(candidate_block)
        target_list.append(p)
        source_map[p.source_ref] = p
        if p.prompt_injection_flagged:
            injection_notices.append(
                f"Source [{p.source_ref}] ('{p.document_title}') contained instruction-like text "
                "and was strictly isolated as untrusted source data."
            )

    for p in retrieval.passages:
        _append_passage(p, included_knowledge)
    for p in retrieval.investigation_context_passages:
        _append_passage(p, included_case)

    conflicts = detect_source_conflicts(included_knowledge)
    if conflicts:
        conflict_lines = ["<DETECTED_SOURCE_CONFLICTS>"]
        for c in conflicts:
            conflict_lines.append(f"- {c.conflict_id}: {c.description}")
        conflict_lines.append("</DETECTED_SOURCE_CONFLICTS>")
        blocks.append("\n".join(conflict_lines))

    formatted = "\n\n".join(blocks)
    return BuiltContext(
        formatted_context=formatted,
        knowledge_passages=included_knowledge,
        investigation_passages=included_case,
        conflicts=conflicts,
        prompt_injection_notices=injection_notices,
        total_chars=total_chars,
        truncated_count=truncated_count,
        source_map=source_map,
    )
