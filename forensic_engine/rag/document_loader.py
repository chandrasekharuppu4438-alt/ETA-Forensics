"""Trusted knowledge document validation and structured text extraction for ETA-Forensics Phase 10.

Supports PDF, DOCX, TXT, Markdown, and HTML technical documentation while enforcing:
- Strict file-extension, size, and magic-byte / structural validation.
- Path-traversal protection and safe confined read-only storage (0o444).
- ZIP-bomb and XXE defenses for DOCX archives.
- Script/style/iframe stripping for HTML documents.
- Dual-backend extraction: uses PyMuPDF/pypdf/python-docx when installed, and
  falls back transparently to hardened pure-Python stdlib parsers so the RAG
  pipeline operates reproducibly even in minimal Python 3.11+ environments.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from database.models import (
    KnowledgeSecurityError,
    PathTraversalError,
    SUPPORTED_KNOWLEDGE_FORMATS,
    ValidationError,
)
from forensic_engine.evidence_hasher import (
    compute_bytes_sha256,
    compute_file_sha256,
    ensure_confined_path,
    sanitize_filename,
    set_file_read_only,
)

try:  # pragma: no cover - optional native PDF dependency
    import fitz as _fitz  # type: ignore
except Exception:  # pragma: no cover
    _fitz = None

try:  # pragma: no cover - optional native PDF dependency
    import pypdf as _pypdf  # type: ignore
except Exception:  # pragma: no cover
    _pypdf = None

try:  # pragma: no cover - optional native DOCX dependency
    import docx as _python_docx  # type: ignore
except Exception:  # pragma: no cover
    _python_docx = None

MAX_DOCX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb defense
MAX_DOCX_COMPRESSION_RATIO = 100.0
MAX_DOCX_ENTRIES = 500

FORMAT_TO_MIME: Dict[str, str] = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "markdown": "text/markdown",
    "html": "text/html",
}

EXECUTABLE_SIGNATURES: Tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"#!/",
)


@dataclass
class ExtractedBlock:
    """Represents a single extracted structural unit (heading, paragraph, table, or page)."""

    text: str
    block_type: str = "paragraph"  # heading | paragraph | table | code
    section_title: str = ""
    page_number: Optional[int] = None
    paragraph_index: int = 0
    heading_level: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LoadedDocumentContent:
    """Structured extraction output returned by document_loader."""

    file_format: str
    mime_type: str
    sha256_hash: str
    file_size_bytes: int
    detected_title: Optional[str]
    extractor_backend: str
    page_count: Optional[int]
    blocks: List[ExtractedBlock] = field(default_factory=list)
    full_text: str = ""
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


def detect_knowledge_format(filename: str) -> str:
    """Determines the supported knowledge document format from a validated filename."""
    clean = sanitize_filename(filename)
    suffix = Path(clean).suffix.lower()
    for fmt, exts in SUPPORTED_KNOWLEDGE_FORMATS.items():
        if suffix in exts:
            return fmt
    allowed = sorted({ext for exts in SUPPORTED_KNOWLEDGE_FORMATS.values() for ext in exts})
    raise ValidationError(
        f"Unsupported knowledge document format '{suffix or '(none)'}'. "
        f"Supported extensions: {', '.join(allowed)}."
    )


def validate_knowledge_document_bytes(
    filename: str,
    raw_bytes: bytes,
    max_bytes: int = 25 * 1024 * 1024,
) -> Tuple[str, str, str]:
    """Validates filename, size, magic bytes, and structural safety before ingestion.

    Returns (file_format, mime_type, sha256_hash).
    """
    clean_name = sanitize_filename(filename)
    file_format = detect_knowledge_format(clean_name)

    if not raw_bytes:
        raise ValidationError("Uploaded knowledge document is empty (0 bytes).")
    if len(raw_bytes) > max_bytes:
        raise ValidationError(
            f"Document size ({len(raw_bytes)} bytes) exceeds maximum allowed limit ({max_bytes} bytes)."
        )

    # Reject disguised native executables or shell scripts
    head = raw_bytes[:16]
    for sig in EXECUTABLE_SIGNATURES:
        if head.startswith(sig):
            raise KnowledgeSecurityError(
                "Uploaded file matches an executable or script signature and was rejected."
            )

    if file_format == "pdf":
        if not raw_bytes[:1024].lstrip().startswith(b"%PDF-"):
            raise ValidationError("Invalid PDF document: missing '%PDF-' magic header.")
    elif file_format == "docx":
        if not raw_bytes.startswith(b"PK\x03\x04"):
            raise ValidationError("Invalid DOCX document: missing ZIP/OOXML magic header.")
        _validate_docx_archive_safety(raw_bytes)
    else:
        # TXT, Markdown, HTML must be valid UTF-8/UTF-16 text without NUL binary corruption
        if b"\x00" in raw_bytes[:8192]:
            raise ValidationError(
                f"Invalid {file_format.upper()} document: binary NUL bytes detected in text payload."
            )
        try:
            raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            try:
                raw_bytes.decode("latin-1")
            except UnicodeDecodeError as exc:
                raise ValidationError(f"Unable to decode {file_format.upper()} text content.") from exc

    sha256_hash = compute_bytes_sha256(raw_bytes)
    return file_format, FORMAT_TO_MIME[file_format], sha256_hash


def _validate_docx_archive_safety(raw_bytes: bytes) -> None:
    """Enforces ZIP-bomb, path-traversal, and XXE protections on DOCX archives."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_DOCX_ENTRIES:
                raise KnowledgeSecurityError("DOCX archive exceeds maximum allowed member count.")

            names = set()
            total_uncompressed = 0
            for info in infos:
                member = info.filename
                if member.startswith("/") or member.startswith("\\") or ".." in Path(member).parts:
                    raise PathTraversalError(f"Unsafe archive entry path detected inside DOCX: {member}")
                names.add(member)
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
                    raise KnowledgeSecurityError(
                        "DOCX archive exceeds maximum uncompressed size limit (zip-bomb defense)."
                    )
                if info.compress_size > 0:
                    ratio = info.file_size / float(info.compress_size)
                    if ratio > MAX_DOCX_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
                        raise KnowledgeSecurityError(
                            "DOCX archive exhibits suspicious compression ratio (zip-bomb defense)."
                        )

            if "word/document.xml" not in names:
                raise ValidationError("Invalid DOCX archive: missing required 'word/document.xml'.")

            doc_xml = zf.read("word/document.xml")
            if b"<!DOCTYPE" in doc_xml or b"<!ENTITY" in doc_xml:
                raise KnowledgeSecurityError(
                    "DOCX document.xml contains prohibited XML DOCTYPE/ENTITY declarations."
                )
    except zipfile.BadZipFile as exc:
        raise ValidationError("Corrupted DOCX file: invalid ZIP container.") from exc


def store_knowledge_document_readonly(
    raw_bytes: bytes,
    target_root: Path,
    document_id: str,
    original_filename: str,
    access_scope: str = "public_knowledge",
    investigation_id: Optional[str] = None,
) -> Tuple[str, Path, str]:
    """Persists a validated knowledge document read-only inside confined storage.

    Returns (stored_filename, resolved_path, sha256_hash).
    """
    clean_name = sanitize_filename(original_filename)
    stored_filename = f"{document_id}_{clean_name}"

    if access_scope == "investigation_private":
        if not investigation_id:
            raise ValidationError("Investigation ID is required for investigation_private documents.")
        safe_inv = sanitize_filename(investigation_id)
        subdir = target_root / "investigations" / safe_inv
    else:
        subdir = target_root / "documents"

    subdir.mkdir(parents=True, exist_ok=True)
    target_path = ensure_confined_path(target_root, subdir / stored_filename)
    target_path.write_bytes(raw_bytes)
    set_file_read_only(target_path)
    verified_sha = compute_file_sha256(target_path)
    return stored_filename, target_path, verified_sha


def _decode_pdf_literal_string(raw: bytes) -> str:
    """Decodes a PDF literal string inside (...) handling escapes and octal codes."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            escape_map = {
                ord("n"): ord("\n"),
                ord("r"): ord("\r"),
                ord("t"): ord("\t"),
                ord("b"): ord("\b"),
                ord("f"): ord("\f"),
                ord("("): ord("("),
                ord(")"): ord(")"),
                ord("\\"): ord("\\"),
            }
            if nxt in escape_map:
                out.append(escape_map[nxt])
                i += 2
            elif nxt in (ord("\r"), ord("\n")):
                i += 2
                if nxt == ord("\r") and i < n and raw[i] == ord("\n"):
                    i += 1
            elif 0x30 <= nxt <= 0x37:  # octal
                oct_digits = bytes([nxt])
                i += 2
                for _ in range(2):
                    if i < n and 0x30 <= raw[i] <= 0x37:
                        oct_digits += bytes([raw[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits.decode("ascii"), 8) & 0xFF)
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1", errors="replace")


def _extract_text_from_pdf_content_stream(stream_bytes: bytes) -> str:
    """Extracts human-readable text from a decoded PDF content stream (BT..ET blocks)."""
    chunks: List[str] = []
    # Match TJ arrays or Tj/'/" literal/hex strings inside content stream
    i = 0
    n = len(stream_bytes)
    while i < n:
        if stream_bytes[i : i + 1] == b"(":
            depth = 1
            start = i + 1
            j = start
            while j < n and depth > 0:
                if stream_bytes[j] == 0x5C:  # escaped char
                    j += 2
                    continue
                if stream_bytes[j] == ord("("):
                    depth += 1
                elif stream_bytes[j] == ord(")"):
                    depth -= 1
                j += 1
            literal = _decode_pdf_literal_string(stream_bytes[start : j - 1])
            # Look ahead briefly for Tj / ' / " / array context
            tail = stream_bytes[j : min(n, j + 24)].lstrip()
            if (
                tail.startswith(b"Tj")
                or tail.startswith(b"'")
                or tail.startswith(b'"')
                or b"TJ" in stream_bytes[j : min(n, j + 256)]
                or b"ET" in stream_bytes[j : min(n, j + 256)]
            ):
                if literal:
                    chunks.append(literal)
            i = j
        elif stream_bytes[i : i + 2] == b"T*" or stream_bytes[i : i + 2] == b"TD" or stream_bytes[i : i + 2] == b"Td":
            chunks.append("\n")
            i += 2
        elif stream_bytes[i : i + 2] == b"ET":
            chunks.append("\n")
            i += 2
        else:
            i += 1
    text = "".join(chunks)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _extract_pdf_pure_python(raw_bytes: bytes) -> Tuple[List[Tuple[int, str]], Optional[str], List[str]]:
    """Hardened stdlib PDF text extractor supporting uncompressed and FlateDecode streams."""
    warnings: List[str] = []
    detected_title: Optional[str] = None

    title_match = re.search(rb"/Title\s*\(([^)]{1,300})\)", raw_bytes)
    if title_match:
        candidate = _decode_pdf_literal_string(title_match.group(1)).strip()
        if candidate:
            detected_title = candidate

    # Map indirect object IDs -> body bytes
    objects: Dict[int, bytes] = {}
    for match in re.finditer(rb"(\d+)\s+\d+\s+obj\b(.*?)\bendobj\b", raw_bytes, flags=re.DOTALL):
        obj_num = int(match.group(1))
        objects[obj_num] = match.group(2)

    def _decode_stream_obj(obj_body: bytes) -> str:
        s_match = re.search(rb"stream\r?\n(.*?)\r?\nendstream", obj_body, flags=re.DOTALL)
        if not s_match:
            return ""
        data = s_match.group(1)
        if b"/FlateDecode" in obj_body:
            try:
                data = zlib.decompress(data)
            except zlib.error:
                try:
                    data = zlib.decompress(data, -zlib.MAX_WBITS)
                except zlib.error:
                    warnings.append("Encountered compressed PDF stream that could not be decompressed.")
                    return ""
        return _extract_text_from_pdf_content_stream(data)

    # Identify /Type /Page objects in order
    page_texts: List[Tuple[int, str]] = []
    page_objs = [
        (oid, body)
        for oid, body in sorted(objects.items())
        if re.search(rb"/Type\s*/Page\b(?!s)", body)
    ]

    if page_objs:
        for page_idx, (_, body) in enumerate(page_objs, start=1):
            content_refs: List[int] = []
            arr_match = re.search(rb"/Contents\s*\[([^\]]+)\]", body)
            if arr_match:
                content_refs = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", arr_match.group(1))]
            else:
                single_match = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
                if single_match:
                    content_refs = [int(single_match.group(1))]

            parts: List[str] = []
            for ref_id in content_refs:
                if ref_id in objects:
                    txt = _decode_stream_obj(objects[ref_id])
                    if txt:
                        parts.append(txt)
            joined = "\n".join(parts).strip()
            page_texts.append((page_idx, joined))
    else:
        # Fallback: scan all stream objects
        stream_idx = 0
        for _, body in sorted(objects.items()):
            if b"stream" in body:
                txt = _decode_stream_obj(body)
                if txt:
                    stream_idx += 1
                    page_texts.append((stream_idx, txt))

    if not any(txt for _, txt in page_texts):
        warnings.append(
            "Pure-Python PDF parser extracted minimal text; install PyMuPDF (fitz) for scanned or complex PDFs."
        )
    return page_texts, detected_title, warnings


def _extract_pdf(raw_bytes: bytes) -> LoadedDocumentContent:
    """Extracts per-page text and structure from a PDF document."""
    sha = compute_bytes_sha256(raw_bytes)
    warnings: List[str] = []
    blocks: List[ExtractedBlock] = []
    detected_title: Optional[str] = None
    backend = "pure_python_pdf"
    page_texts: List[Tuple[int, str]] = []

    if _fitz is not None:  # pragma: no cover
        backend = "pymupdf"
        doc = _fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            meta = doc.metadata or {}
            if meta.get("title"):
                detected_title = str(meta["title"]).strip() or None
            for i, page in enumerate(doc, start=1):
                page_texts.append((i, page.get_text("text") or ""))
        finally:
            doc.close()
    elif _pypdf is not None:  # pragma: no cover
        backend = "pypdf"
        reader = _pypdf.PdfReader(io.BytesIO(raw_bytes))
        if reader.metadata and getattr(reader.metadata, "title", None):
            detected_title = str(reader.metadata.title).strip() or None
        for i, page in enumerate(reader.pages, start=1):
            page_texts.append((i, page.extract_text() or ""))
    else:
        page_texts, detected_title, warnings = _extract_pdf_pure_python(raw_bytes)

    para_idx = 0
    current_section = "Document Overview"
    for page_num, text in page_texts:
        cleaned = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not cleaned:
            continue
        paragraphs = [p.strip() for p in re.split(r"\n{2,}", cleaned) if p.strip()]
        for para in paragraphs:
            first_line = para.splitlines()[0].strip()
            is_heading = (
                len(first_line) <= 100
                and len(para.splitlines()) == 1
                and (
                    re.match(r"^(?:\d+(?:\.\d+)*\.?\s+|SECTION\s+\d+|CHAPTER\s+\d+)", first_line, re.I)
                    or (first_line.isupper() and len(first_line) >= 4)
                )
            )
            if is_heading:
                current_section = first_line
                blocks.append(
                    ExtractedBlock(
                        text=first_line,
                        block_type="heading",
                        section_title=current_section,
                        page_number=page_num,
                        paragraph_index=para_idx,
                        heading_level=1,
                    )
                )
            else:
                blocks.append(
                    ExtractedBlock(
                        text=para,
                        block_type="paragraph",
                        section_title=current_section,
                        page_number=page_num,
                        paragraph_index=para_idx,
                    )
                )
            para_idx += 1

    full_text = "\n\n".join(b.text for b in blocks).strip()
    return LoadedDocumentContent(
        file_format="pdf",
        mime_type=FORMAT_TO_MIME["pdf"],
        sha256_hash=sha,
        file_size_bytes=len(raw_bytes),
        detected_title=detected_title,
        extractor_backend=backend,
        page_count=len(page_texts) if page_texts else None,
        blocks=blocks,
        full_text=full_text,
        warnings=warnings,
        metadata={"extractor_backend": backend, "page_count": len(page_texts)},
    )


def _extract_docx(raw_bytes: bytes) -> LoadedDocumentContent:
    """Extracts headings, paragraphs, and tables from a validated DOCX archive."""
    _validate_docx_archive_safety(raw_bytes)
    sha = compute_bytes_sha256(raw_bytes)
    warnings: List[str] = []
    blocks: List[ExtractedBlock] = []
    detected_title: Optional[str] = None
    backend = "pure_python_docx_xml"

    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        # Attempt core properties title if present (never fabricate if absent)
        if "docProps/core.xml" in zf.namelist():
            try:
                core_bytes = zf.read("docProps/core.xml")
                if b"<!DOCTYPE" not in core_bytes and b"<!ENTITY" not in core_bytes:
                    core_root = ET.fromstring(core_bytes)
                    for elem in core_root.iter():
                        if elem.tag.endswith("}title") and elem.text and elem.text.strip():
                            detected_title = elem.text.strip()
                            break
            except ET.ParseError:
                warnings.append("Unable to parse DOCX docProps/core.xml metadata.")

        doc_xml = zf.read("word/document.xml")

    try:
        root = ET.fromstring(doc_xml)
    except ET.ParseError as exc:
        raise ValidationError(f"Malformed DOCX word/document.xml: {exc}") from exc

    body = None
    for elem in root:
        if elem.tag.endswith("}body") or elem.tag == "body":
            body = elem
            break
    if body is None:
        raise ValidationError("Invalid DOCX structure: missing <w:body> element.")

    current_section = "Document Overview"
    para_idx = 0
    tables_extracted = 0

    for child in body:
        local_tag = child.tag.split("}")[-1]
        if local_tag == "p":
            style_val = ""
            for ppr in child:
                if ppr.tag.split("}")[-1] == "pPr":
                    for sub in ppr:
                        if sub.tag.split("}")[-1] == "pStyle":
                            for attr_k, attr_v in sub.attrib.items():
                                if attr_k.endswith("val"):
                                    style_val = attr_v
            text_parts: List[str] = []
            for elem in child.iter():
                tag_name = elem.tag.split("}")[-1]
                if tag_name == "t" and elem.text:
                    text_parts.append(elem.text)
                elif tag_name == "tab":
                    text_parts.append("\t")
                elif tag_name == "br":
                    text_parts.append("\n")
            text = "".join(text_parts).strip()
            if not text:
                continue
            heading_match = re.match(r"Heading(\d+)", style_val, re.I)
            if heading_match or style_val.lower() in {"title", "subtitle"}:
                level = int(heading_match.group(1)) if heading_match else 1
                if style_val.lower() == "title" and not detected_title:
                    detected_title = text
                current_section = text
                blocks.append(
                    ExtractedBlock(
                        text=text,
                        block_type="heading",
                        section_title=current_section,
                        page_number=None,
                        paragraph_index=para_idx,
                        heading_level=level,
                    )
                )
            else:
                blocks.append(
                    ExtractedBlock(
                        text=text,
                        block_type="paragraph",
                        section_title=current_section,
                        page_number=None,
                        paragraph_index=para_idx,
                    )
                )
            para_idx += 1
        elif local_tag == "tbl":
            rows_md: List[str] = []
            for tr in child:
                if tr.tag.split("}")[-1] != "tr":
                    continue
                cells: List[str] = []
                for tc in tr:
                    if tc.tag.split("}")[-1] != "tc":
                        continue
                    cell_text = "".join(
                        e.text for e in tc.iter() if e.tag.split("}")[-1] == "t" and e.text
                    ).strip()
                    cells.append(cell_text.replace("|", "\\|"))
                if cells:
                    rows_md.append("| " + " | ".join(cells) + " |")
            if rows_md:
                if len(rows_md) >= 2:
                    col_count = rows_md[0].count("|") - 1
                    sep = "| " + " | ".join(["---"] * max(1, col_count)) + " |"
                    table_text = "\n".join([rows_md[0], sep, *rows_md[1:]])
                else:
                    table_text = "\n".join(rows_md)
                tables_extracted += 1
                blocks.append(
                    ExtractedBlock(
                        text=table_text,
                        block_type="table",
                        section_title=current_section,
                        page_number=None,
                        paragraph_index=para_idx,
                        metadata={"table_index": tables_extracted},
                    )
                )
                para_idx += 1

    if _python_docx is not None:  # pragma: no cover
        backend = "python_docx_compatible_xml"

    full_text = "\n\n".join(b.text for b in blocks).strip()
    return LoadedDocumentContent(
        file_format="docx",
        mime_type=FORMAT_TO_MIME["docx"],
        sha256_hash=sha,
        file_size_bytes=len(raw_bytes),
        detected_title=detected_title,
        extractor_backend=backend,
        page_count=None,
        blocks=blocks,
        full_text=full_text,
        warnings=warnings,
        metadata={"extractor_backend": backend, "tables_extracted": tables_extracted},
    )


def _extract_markdown_or_txt(raw_bytes: bytes, file_format: str) -> LoadedDocumentContent:
    """Extracts structured headings, tables, code/formula blocks, and paragraphs from MD/TXT."""
    sha = compute_bytes_sha256(raw_bytes)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")

    blocks: List[ExtractedBlock] = []
    detected_title: Optional[str] = None
    current_section = "Document Overview"
    para_idx = 0

    buffer: List[str] = []
    in_code_fence = False
    buffer_type = "paragraph"

    def _flush_buffer() -> None:
        nonlocal para_idx, buffer, buffer_type
        content = "\n".join(buffer).strip()
        buffer = []
        if not content:
            buffer_type = "paragraph"
            return
        blocks.append(
            ExtractedBlock(
                text=content,
                block_type=buffer_type,
                section_title=current_section,
                page_number=None,
                paragraph_index=para_idx,
            )
        )
        para_idx += 1
        buffer_type = "paragraph"

    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            if in_code_fence:
                buffer.append(raw_line)
                in_code_fence = False
                _flush_buffer()
            else:
                _flush_buffer()
                in_code_fence = True
                buffer_type = "code"
                buffer.append(raw_line)
            continue

        if in_code_fence:
            buffer.append(raw_line)
            continue

        md_heading = re.match(r"^(#{1,6})\s+(.+?)\s*#*$", stripped)
        txt_heading = (
            file_format == "txt"
            and len(stripped) <= 110
            and (
                re.match(r"^(?:\d+(?:\.\d+)*\.?\s+[A-Z].+|SECTION\s+\d+[:.\s]+.+)", stripped)
                or (stripped.isupper() and len(stripped) >= 5 and any(c.isalpha() for c in stripped))
            )
        )

        if md_heading:
            _flush_buffer()
            level = len(md_heading.group(1))
            title_txt = md_heading.group(2).strip()
            if level == 1 and not detected_title:
                detected_title = title_txt
            current_section = title_txt
            blocks.append(
                ExtractedBlock(
                    text=title_txt,
                    block_type="heading",
                    section_title=current_section,
                    page_number=None,
                    paragraph_index=para_idx,
                    heading_level=level,
                )
            )
            para_idx += 1
        elif txt_heading:
            _flush_buffer()
            if not detected_title:
                detected_title = stripped
            current_section = stripped
            blocks.append(
                ExtractedBlock(
                    text=stripped,
                    block_type="heading",
                    section_title=current_section,
                    page_number=None,
                    paragraph_index=para_idx,
                    heading_level=1,
                )
            )
            para_idx += 1
        elif not stripped:
            _flush_buffer()
        elif stripped.startswith("|") and stripped.endswith("|"):
            if buffer and buffer_type != "table":
                _flush_buffer()
            buffer_type = "table"
            buffer.append(stripped)
        else:
            if buffer and buffer_type == "table":
                _flush_buffer()
            buffer.append(raw_line)

    _flush_buffer()

    full_text = "\n\n".join(b.text for b in blocks).strip()
    return LoadedDocumentContent(
        file_format=file_format,
        mime_type=FORMAT_TO_MIME[file_format],
        sha256_hash=sha,
        file_size_bytes=len(raw_bytes),
        detected_title=detected_title,
        extractor_backend=f"stdlib_{file_format}",
        page_count=None,
        blocks=blocks,
        full_text=full_text,
        warnings=[],
        metadata={"extractor_backend": f"stdlib_{file_format}"},
    )


class _SafeHTMLTextExtractor(HTMLParser):
    """Strips script/style/iframe tags and extracts safe structured text & tables."""

    SKIP_TAGS = frozenset({"script", "style", "noscript", "iframe", "object", "embed", "svg"})
    HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._active_heading_level = 0
        self._in_table = False
        self._current_row: List[str] = []
        self._current_cell: List[str] = []
        self._in_cell = False
        self._table_rows: List[List[str]] = []
        self._buf: List[str] = []
        self.title: Optional[str] = None
        self.current_section = "Document Overview"
        self.blocks: List[ExtractedBlock] = []
        self._para_idx = 0

    def _flush_buf(self, block_type: str = "paragraph", heading_level: int = 0) -> None:
        text = re.sub(r"\s+", " ", "".join(self._buf)).strip()
        self._buf = []
        if not text:
            return
        if block_type == "heading":
            self.current_section = text
        self.blocks.append(
            ExtractedBlock(
                text=text,
                block_type=block_type,
                section_title=self.current_section,
                page_number=None,
                paragraph_index=self._para_idx,
                heading_level=heading_level,
            )
        )
        self._para_idx += 1

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
            self._buf = []
        elif t in self.HEADING_TAGS:
            self._flush_buf()
            self._active_heading_level = int(t[1])
        elif t in {"p", "div", "section", "article", "li", "blockquote", "pre"}:
            self._flush_buf()
        elif t == "br":
            self._buf.append("\n")
        elif t == "table":
            self._flush_buf()
            self._in_table = True
            self._table_rows = []
        elif t == "tr" and self._in_table:
            self._current_row = []
        elif t in {"td", "th"} and self._in_table:
            self._in_cell = True
            self._current_cell = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
            candidate = re.sub(r"\s+", " ", "".join(self._buf)).strip()
            if candidate and not self.title:
                self.title = candidate
            self._buf = []
        elif t in self.HEADING_TAGS:
            self._flush_buf(block_type="heading", heading_level=self._active_heading_level or 1)
            self._active_heading_level = 0
        elif t in {"p", "div", "section", "article", "li", "blockquote", "pre"}:
            self._flush_buf()
        elif t in {"td", "th"} and self._in_table:
            self._in_cell = False
            cell_txt = re.sub(r"\s+", " ", "".join(self._current_cell)).strip()
            self._current_row.append(cell_txt.replace("|", "\\|"))
            self._current_cell = []
        elif t == "tr" and self._in_table:
            if any(self._current_row):
                self._table_rows.append(self._current_row)
            self._current_row = []
        elif t == "table" and self._in_table:
            self._in_table = False
            if self._table_rows:
                md_rows = ["| " + " | ".join(row) + " |" for row in self._table_rows]
                if len(md_rows) >= 2:
                    sep = "| " + " | ".join(["---"] * len(self._table_rows[0])) + " |"
                    table_text = "\n".join([md_rows[0], sep, *md_rows[1:]])
                else:
                    table_text = "\n".join(md_rows)
                self.blocks.append(
                    ExtractedBlock(
                        text=table_text,
                        block_type="table",
                        section_title=self.current_section,
                        page_number=None,
                        paragraph_index=self._para_idx,
                    )
                )
                self._para_idx += 1
            self._table_rows = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_cell:
            self._current_cell.append(data)
        else:
            self._buf.append(data)


def _extract_html(raw_bytes: bytes) -> LoadedDocumentContent:
    """Safely extracts text, headings, and tables from approved HTML technical docs."""
    sha = compute_bytes_sha256(raw_bytes)
    try:
        html_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        html_str = raw_bytes.decode("latin-1", errors="replace")

    parser = _SafeHTMLTextExtractor()
    parser.feed(html_str)
    parser.close()
    parser._flush_buf()

    full_text = "\n\n".join(b.text for b in parser.blocks).strip()
    return LoadedDocumentContent(
        file_format="html",
        mime_type=FORMAT_TO_MIME["html"],
        sha256_hash=sha,
        file_size_bytes=len(raw_bytes),
        detected_title=parser.title,
        extractor_backend="stdlib_html_parser",
        page_count=None,
        blocks=parser.blocks,
        full_text=full_text,
        warnings=[],
        metadata={"extractor_backend": "stdlib_html_parser"},
    )


def load_document_from_bytes(
    filename: str,
    raw_bytes: bytes,
    max_bytes: int = 25 * 1024 * 1024,
) -> LoadedDocumentContent:
    """Validates and extracts structured content from raw document bytes."""
    file_format, _, _ = validate_knowledge_document_bytes(
        filename=filename, raw_bytes=raw_bytes, max_bytes=max_bytes
    )
    if file_format == "pdf":
        return _extract_pdf(raw_bytes)
    if file_format == "docx":
        return _extract_docx(raw_bytes)
    if file_format in {"txt", "markdown"}:
        return _extract_markdown_or_txt(raw_bytes, file_format)
    if file_format == "html":
        return _extract_html(raw_bytes)
    raise ValidationError(f"Unsupported knowledge document format: {file_format}")


def load_document_from_path(
    file_path: Path,
    original_filename: Optional[str] = None,
    max_bytes: int = 25 * 1024 * 1024,
) -> LoadedDocumentContent:
    """Reads and extracts structured content from an existing file strictly read-only."""
    path = Path(file_path)
    if not path.is_file():
        raise ValidationError(f"Document file not found: {path.name}")
    raw_bytes = path.read_bytes()
    return load_document_from_bytes(
        filename=original_filename or path.name,
        raw_bytes=raw_bytes,
        max_bytes=max_bytes,
    )
