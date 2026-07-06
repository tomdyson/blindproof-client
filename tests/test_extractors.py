import io

import pytest
from docx import Document

from blindproof import extract, extractor_version


def test_extract_markdown_decodes_utf8_bytes():
    assert extract(".md", b"# Hello\n\nWorld\n") == "# Hello\n\nWorld\n"


def test_extract_markdown_normalises_crlf_to_lf():
    assert extract(".md", b"line one\r\nline two\r\n") == "line one\nline two\n"


def test_extract_markdown_strips_utf8_bom():
    assert extract(".md", b"\xef\xbb\xbf# Hello\n") == "# Hello\n"


def test_extract_plain_text_decodes_utf8_bytes():
    assert extract(".txt", b"hello world\n") == "hello world\n"


def test_extract_plain_text_normalises_crlf_to_lf():
    assert extract(".txt", b"first\r\nsecond\r\n") == "first\nsecond\n"


def test_extract_rejects_unsupported_suffix():
    with pytest.raises(ValueError, match="unsupported"):
        extract(".rtf", b"anything")


# -- .docx extraction -------------------------------------------------------
#
# Frozen contract for docx-v1 (see docs/developers/client.md):
#   - body paragraphs only, joined with "\n"; no trailing newline
#   - blank paragraphs are preserved as blank lines
#   - headings are ordinary styled paragraphs, so their text is included
#   - tables, footnotes, comments, headers/footers are NOT included
# Golden tests below freeze this so a future python-docx bump that changes
# extraction output fails loudly rather than silently breaking history.


def _docx_bytes(paragraphs: list[str]) -> bytes:
    doc = Document()
    for text in paragraphs:
        doc.add_paragraph(text)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def test_extract_docx_joins_body_paragraphs_with_newlines():
    raw = _docx_bytes(["First paragraph", "Second paragraph"])
    assert extract(".docx", raw) == "First paragraph\nSecond paragraph"


def test_extract_docx_empty_document_returns_empty_string():
    assert extract(".docx", _docx_bytes([])) == ""


def test_extract_docx_preserves_blank_paragraphs_as_blank_lines():
    raw = _docx_bytes(["Above", "", "Below"])
    assert extract(".docx", raw) == "Above\n\nBelow"


def test_extract_docx_includes_heading_text():
    doc = Document()
    doc.add_heading("Chapter One", level=1)
    doc.add_paragraph("It was a dark and stormy night.")
    buf = io.BytesIO()
    doc.save(buf)
    assert extract(".docx", buf.getvalue()) == (
        "Chapter One\nIt was a dark and stormy night."
    )


# -- extractor versioning ---------------------------------------------------


def test_extractor_version_for_plain_text():
    assert extractor_version(".md") == "text-v1"
    assert extractor_version(".txt") == "text-v1"


def test_extractor_version_for_docx():
    assert extractor_version(".docx") == "docx-v1"


def test_extractor_version_rejects_unsupported_suffix():
    with pytest.raises(ValueError, match="unsupported"):
        extractor_version(".rtf")
