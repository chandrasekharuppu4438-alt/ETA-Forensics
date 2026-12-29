"""Document structure normalization and untrusted-content screening for Phase 10 RAG.

Groups extracted blocks into coherent sections preserving titles, headings,
tables, page numbers, and paragraph locations while scanning for prompt-injection
directives so retrieved content is always treated strictly as untrusted data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from forensic_engine.rag.document_loader import ExtractedBlock, LoadedDocumentContent


PROMPT_INJECTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"disregard\s+(?:all\s+)?(?:system|safety|security)\s+(?:rules?|prompts?|policies?)", re.I),
    re.compile(r"(?:reveal|expose|leak|print)\s+(?:private|confidential|other)\s+(?:investigation|evidence|api\s*key)", re.I),
    re.compile(r"you\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak)\s+mode", re.I),
    re.compile(r"override\s+(?:application|security|access)\s+controls?", re.I),
)


@dataclass
class ProcessedSection:
    """Normalized structural section ready for section-aware chunking."""

    section_index: int
    section_title: str
    page_number: Optional[int]
    paragraph_start: int
    paragraph_end: int
    source_location: str
    text: str
    has_table: bool = False
    has_code_or_formula: bool = False
    prompt_injection_flagged: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ProcessedDocument:
    """Normalized multi-section representation of an ingested forensic document."""

    document_id: str
    document_title: str
    file_format: str
    sha256_hash: str
    page_count: Optional[int]
    sections: List[ProcessedSection] = field(default_factory=list)
    total_chars: int = 0
    prompt_injection_warnings: List[str] = field(default_factory=list)
    extraction_warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


def detect_prompt_injection_markers(text: str) -> List[str]:
    """Detects suspicious prompt-injection directives inside untrusted document text."""
    matches: List[str] = []
    for pattern in PROMPT_INJECTION_PATTERNS:
        found = pattern.search(text)
        if found:
            matches.append(found.group(0))
    return matches


def _normalize_block_text(text: str, block_type: str) -> str:
    """Normalizes whitespace without destroying tables, formulas, or code indentation."""
    cleaned = text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    if block_type in {"table", "code"}:
        return cleaned.strip()
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in cleaned.split("\n")]
    return "\n".join(line for line in lines if line).strip()


def _build_source_location(
    section_title: str,
    page_number: Optional[int],
    paragraph_start: int,
    paragraph_end: int,
) -> str:
    parts: List[str] = []
    if page_number is not None:
        parts.append(f"Page {page_number}")
    if section_title:
        parts.append(f"Section: {section_title}")
    if paragraph_end > paragraph_start:
        parts.append(f"Paragraphs {paragraph_start + 1}-{paragraph_end + 1}")
    else:
        parts.append(f"Paragraph {paragraph_start + 1}")
    return " | ".join(parts)


def process_loaded_document(
    loaded: LoadedDocumentContent,
    document_id: str,
    document_title: str,
) -> ProcessedDocument:
    """Groups extracted blocks into clean, metadata-rich sections."""
    sections: List[ProcessedSection] = []
    injection_warnings: List[str] = []
    extraction_warnings = list(loaded.warnings)

    grouped_blocks: List[List[ExtractedBlock]] = []
    current_group: List[ExtractedBlock] = []
    current_key: Optional[tuple[str, Optional[int]]] = None

    for block in loaded.blocks:
        norm_text = _normalize_block_text(block.text, block.block_type)
        if not norm_text:
            continue
        normalized_block = ExtractedBlock(
            text=norm_text,
            block_type=block.block_type,
            section_title=block.section_title or "Document Overview",
            page_number=block.page_number,
            paragraph_index=block.paragraph_index,
            heading_level=block.heading_level,
            metadata=dict(block.metadata),
        )
        key = (normalized_block.section_title, normalized_block.page_number)
        if normalized_block.block_type == "heading":
            if current_group:
                grouped_blocks.append(current_group)
            current_group = [normalized_block]
            current_key = key
        elif current_key is not None and key != current_key:
            if current_group:
                grouped_blocks.append(current_group)
            current_group = [normalized_block]
            current_key = key
        else:
            current_group.append(normalized_block)
            current_key = key

    if current_group:
        grouped_blocks.append(current_group)

    if not grouped_blocks and loaded.full_text.strip():
        fallback_text = _normalize_block_text(loaded.full_text, "paragraph")
        grouped_blocks.append(
            [
                ExtractedBlock(
                    text=fallback_text,
                    block_type="paragraph",
                    section_title="Document Content",
                    page_number=1 if loaded.file_format == "pdf" else None,
                    paragraph_index=0,
                )
            ]
        )

    total_chars = 0
    for idx, grp in enumerate(grouped_blocks):
        section_title = grp[0].section_title or "Document Overview"
        page_num = grp[0].page_number
        p_start = grp[0].paragraph_index
        p_end = grp[-1].paragraph_index
        has_table = any(b.block_type == "table" for b in grp)
        has_code = any(b.block_type == "code" or "=" in b.text for b in grp)

        # Avoid duplicating heading line if only heading exists
        body_parts: List[str] = []
        for b in grp:
            if b.block_type == "heading":
                body_parts.append(f"## {b.text}")
            else:
                body_parts.append(b.text)
        section_text = "\n\n".join(body_parts).strip()
        if not section_text:
            continue

        inj_hits = detect_prompt_injection_markers(section_text)
        if inj_hits:
            injection_warnings.append(
                f"Section '{section_title}' contains untrusted instruction-like text "
                f"({inj_hits[0]!r}); quarantined as untrusted source data."
            )

        src_loc = _build_source_location(section_title, page_num, p_start, p_end)
        sections.append(
            ProcessedSection(
                section_index=idx,
                section_title=section_title,
                page_number=page_num,
                paragraph_start=p_start,
                paragraph_end=p_end,
                source_location=src_loc,
                text=section_text,
                has_table=has_table,
                has_code_or_formula=has_code,
                prompt_injection_flagged=bool(inj_hits),
                metadata={
                    "block_count": len(grp),
                    "has_table": has_table,
                    "has_code_or_formula": has_code,
                    "prompt_injection_flagged": bool(inj_hits),
                },
            )
        )
        total_chars += len(section_text)

    return ProcessedDocument(
        document_id=document_id,
        document_title=document_title,
        file_format=loaded.file_format,
        sha256_hash=loaded.sha256_hash,
        page_count=loaded.page_count,
        sections=sections,
        total_chars=total_chars,
        prompt_injection_warnings=injection_warnings,
        extraction_warnings=extraction_warnings,
        metadata={
            **loaded.metadata,
            "section_count": len(sections),
            "prompt_injection_warnings_count": len(injection_warnings),
        },
    )
