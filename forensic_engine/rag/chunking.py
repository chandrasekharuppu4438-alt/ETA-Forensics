"""Section-aware and sentence-aware forensic document chunking for Phase 10 RAG.

Preserves titles, section headings, page numbers, source locations, tables,
and technical formulas without unnecessary mid-formula or mid-sentence breaks.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from database.models import KnowledgeChunkRecord, ValidationError, utc_now_iso
from forensic_engine.rag.document_processor import ProcessedDocument, ProcessedSection


@dataclass(frozen=True)
class ChunkingConfig:
    """Configurable chunking parameters."""

    chunk_size: int = 1000
    chunk_overlap: int = 150
    min_chunk_size: int = 60

    def validate(self) -> None:
        if self.chunk_size < 100 or self.chunk_size > 8000:
            raise ValidationError("chunk_size must be between 100 and 8000 characters.")
        if self.chunk_overlap < 0 or self.chunk_overlap >= self.chunk_size:
            raise ValidationError("chunk_overlap must be >= 0 and strictly less than chunk_size.")
        if self.min_chunk_size < 10 or self.min_chunk_size > self.chunk_size:
            raise ValidationError("min_chunk_size must be between 10 and chunk_size.")


# Split sentences cleanly while preserving abbreviations, decimal numbers, and file extensions
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9$(\"'])")


def _estimate_tokens(text: str) -> int:
    words = len(text.split())
    return max(1, int(round(words * 1.3)))


def _split_into_atomic_units(text: str) -> List[str]:
    """Splits text into atomic paragraphs, preserving tables, fenced code, and formulas."""
    raw_paragraphs = [p.strip() for p in re.split(r"\n{2,}", text) if p.strip()]
    units: List[str] = []
    for para in raw_paragraphs:
        # Keep markdown tables, code fences, and multi-line procedural lists intact as atomic units
        if (
            para.startswith("```")
            or (para.startswith("|") and "\n|" in para)
            or re.match(r"^(?:Formula|Equation|Step\s+\d+|1\.\s)", para, re.I)
        ):
            units.append(para)
        else:
            units.append(para)
    return units


def _split_long_paragraph_by_sentences(paragraph: str, max_len: int, overlap: int) -> List[str]:
    """Splits an oversized paragraph at sentence boundaries with overlap."""
    if len(paragraph) <= max_len:
        return [paragraph]

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(paragraph) if s.strip()]
    if len(sentences) <= 1:
        # Fall back to word-boundary slicing without splitting words mid-token
        words = paragraph.split()
        pieces: List[str] = []
        current: List[str] = []
        cur_len = 0
        for w in words:
            add_len = len(w) + (1 if current else 0)
            if current and cur_len + add_len > max_len:
                pieces.append(" ".join(current))
                # Carry overlap tail words
                overlap_words: List[str] = []
                ov_len = 0
                for prev_w in reversed(current):
                    if ov_len + len(prev_w) + 1 > overlap:
                        break
                    overlap_words.insert(0, prev_w)
                    ov_len += len(prev_w) + 1
                current = overlap_words + [w]
                cur_len = sum(len(x) for x in current) + max(0, len(current) - 1)
            else:
                current.append(w)
                cur_len += add_len
        if current:
            pieces.append(" ".join(current))
        return pieces

    chunks: List[str] = []
    cur_sents: List[str] = []
    cur_len = 0
    for sent in sentences:
        add_len = len(sent) + (1 if cur_sents else 0)
        if cur_sents and cur_len + add_len > max_len:
            chunks.append(" ".join(cur_sents))
            # Retain trailing sentences fitting within overlap budget
            overlap_sents: List[str] = []
            ov_len = 0
            for prev_s in reversed(cur_sents):
                if ov_len + len(prev_s) + 1 > overlap:
                    break
                overlap_sents.insert(0, prev_s)
                ov_len += len(prev_s) + 1
            cur_sents = overlap_sents + [sent]
            cur_len = sum(len(x) for x in cur_sents) + max(0, len(cur_sents) - 1)
        else:
            cur_sents.append(sent)
            cur_len += add_len
    if cur_sents:
        chunks.append(" ".join(cur_sents))
    return chunks


def _chunk_section(section: ProcessedSection, config: ChunkingConfig) -> List[str]:
    """Produces overlapping, section-respecting chunks from a single ProcessedSection."""
    units = _split_into_atomic_units(section.text)
    if not units:
        return []

    raw_chunks: List[str] = []
    current_units: List[str] = []
    current_len = 0

    for unit in units:
        if len(unit) > config.chunk_size:
            if current_units:
                raw_chunks.append("\n\n".join(current_units))
                current_units = []
                current_len = 0
            # Keep tables/code blocks intact up to 2x chunk_size before splitting
            if (unit.startswith("|") or unit.startswith("```")) and len(unit) <= config.chunk_size * 2:
                raw_chunks.append(unit)
            else:
                raw_chunks.extend(
                    _split_long_paragraph_by_sentences(unit, config.chunk_size, config.chunk_overlap)
                )
            continue

        add_len = len(unit) + (2 if current_units else 0)
        if current_units and current_len + add_len > config.chunk_size:
            raw_chunks.append("\n\n".join(current_units))
            # Carry section overlap from trailing text if budget permits
            if config.chunk_overlap > 0:
                tail = current_units[-1]
                overlap_seed = tail[-config.chunk_overlap :].lstrip()
                if overlap_seed and len(overlap_seed) + 2 + len(unit) <= config.chunk_size:
                    current_units = [overlap_seed, unit]
                    current_len = len(overlap_seed) + 2 + len(unit)
                else:
                    current_units = [unit]
                    current_len = len(unit)
            else:
                current_units = [unit]
                current_len = len(unit)
        else:
            current_units.append(unit)
            current_len += add_len

    if current_units:
        candidate = "\n\n".join(current_units)
        if raw_chunks and len(candidate) < config.min_chunk_size:
            if len(raw_chunks[-1]) + 2 + len(candidate) <= int(config.chunk_size * 1.35):
                raw_chunks[-1] = raw_chunks[-1] + "\n\n" + candidate
            else:
                raw_chunks.append(candidate)
        else:
            raw_chunks.append(candidate)

    return [c.strip() for c in raw_chunks if c.strip()]


def chunk_processed_document(
    processed: ProcessedDocument,
    config: Optional[ChunkingConfig] = None,
    access_scope: str = "public_knowledge",
    investigation_id: Optional[str] = None,
    category_slug: str = "digital_forensics_fundamentals",
    document_metadata: Optional[Dict[str, Any]] = None,
) -> List[KnowledgeChunkRecord]:
    """Chunks a ProcessedDocument into metadata-preserving KnowledgeChunkRecord objects."""
    cfg = config or ChunkingConfig()
    cfg.validate()

    chunks: List[KnowledgeChunkRecord] = []
    now = utc_now_iso()
    global_idx = 0

    for section in processed.sections:
        piece_texts = _chunk_section(section, cfg)
        total_in_sec = len(piece_texts)
        for local_idx, text in enumerate(piece_texts):
            content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
            chunk_id_digest = hashlib.sha256(
                f"{processed.document_id}:{global_idx}:{content_hash}".encode("utf-8")
            ).hexdigest()[:12].upper()
            chunk_id = f"CHK-{chunk_id_digest}"

            part_suffix = f" (Part {local_idx + 1}/{total_in_sec})" if total_in_sec > 1 else ""
            source_loc = f"{section.source_location}{part_suffix}"

            chunk_meta: Dict[str, Any] = {
                "section_index": section.section_index,
                "section_part": local_idx + 1,
                "section_parts_total": total_in_sec,
                "paragraph_start": section.paragraph_start,
                "paragraph_end": section.paragraph_end,
                "has_table": section.has_table,
                "has_code_or_formula": section.has_code_or_formula,
                "prompt_injection_flagged": section.prompt_injection_flagged,
                "file_format": processed.file_format,
                "document_sha256": processed.sha256_hash,
                "chunk_size_config": cfg.chunk_size,
                "chunk_overlap_config": cfg.chunk_overlap,
            }
            if document_metadata:
                for key in (
                    "author",
                    "publisher",
                    "publication_date",
                    "source_url",
                    "document_type",
                    "document_version",
                    "reliability_tier",
                    "verification_status",
                ):
                    if key in document_metadata:
                        chunk_meta[key] = document_metadata[key]

            chunks.append(
                KnowledgeChunkRecord(
                    chunk_id=chunk_id,
                    document_id=processed.document_id,
                    chunk_index=global_idx,
                    document_title=processed.document_title,
                    section_title=section.section_title,
                    page_number=section.page_number,
                    source_location=source_loc,
                    content_hash=content_hash,
                    chunk_text=text,
                    char_count=len(text),
                    token_estimate=_estimate_tokens(text),
                    access_scope=access_scope,
                    investigation_id=investigation_id,
                    category_slug=category_slug,
                    metadata=chunk_meta,
                    created_at=now,
                )
            )
            global_idx += 1

    return chunks
