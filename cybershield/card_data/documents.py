"""
Cyber Shield 253 - Module Donnees de carte
Fichier : documents.py

Lecture des PDF (texte seulement) et des classeurs Excel .xlsx / .xlsm.
Bibliotheques facultatives :  pip install -e ".[documents]"
Les macros et formules ne sont jamais executees.
"""

from __future__ import annotations

import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .detector import Hit, detect, detect_cell

PDF_EXT, EXCEL_EXT = {".pdf"}, {".xlsx", ".xlsm"}
OLD_EXT = {".xls", ".xlsb", ".ods"}
DOCUMENT_EXT = PDF_EXT | EXCEL_EXT | OLD_EXT
MAX_PAGES = 5000
INSTALL = 'depuis le dossier du projet : pip install -e ".[documents]"'


class DocumentError(Exception):
    """Raison affichable pour laquelle un document n'a pas ete lu."""


@dataclass
class Unit:
    """Une ligne de PDF ou une cellule Excel."""
    line: int = 0
    where: str = ""
    hits: list[Hit] = field(default_factory=list)
    warning: str = ""


def iter_document(path: Path, max_bytes: int):
    ext = path.suffix.lower()
    if ext in PDF_EXT:
        yield from _iter_pdf(path)
    elif ext in EXCEL_EXT:
        yield from _iter_excel(path, max_bytes)
    else:
        raise DocumentError(f"format {ext} non pris en charge : enregistrer en .xlsx ou .csv")


def _iter_pdf(path: Path):
    try:
        from pypdf import PdfReader
    except ImportError:
        raise DocumentError(INSTALL) from None
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    empty = 0
    try:
        reader = PdfReader(path)
        if reader.is_encrypted and not reader.decrypt(""):
            raise DocumentError("PDF protégé par un mot de passe")
        total = len(reader.pages)
        for number in range(1, min(total, MAX_PAGES) + 1):
            text = reader.pages[number - 1].extract_text() or ""
            if not text.strip():
                empty += 1
            for line in text.splitlines():
                yield Unit(number, f"page {number}", detect(line, allow_ignore=False))
    except DocumentError:
        raise
    except Exception:   # un PDF abime ou piege peut lever presque n'importe quelle erreur
        raise DocumentError("PDF illisible ou endommagé") from None
    if empty:
        yield Unit(warning=f"{empty} page(s) sans texte sur {total} : document scanné, à vérifier à la main")
    if total > MAX_PAGES:
        yield Unit(warning=f"seules les {MAX_PAGES} premières pages ont été lues")


def _iter_excel(path: Path, max_bytes: int):
    try:
        import openpyxl
        from openpyxl.utils import get_column_letter
    except ImportError:
        raise DocumentError(INSTALL) from None
    try:
        with zipfile.ZipFile(path) as archive:
            if sum(m.file_size for m in archive.infolist()) > max_bytes * 5:
                raise DocumentError("classeur trop volumineux une fois décompressé")
        book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    except DocumentError:
        raise
    except Exception:
        raise DocumentError("classeur illisible ou protégé par un mot de passe") from None
    try:
        for sheet in book.worksheets:
            headers: list[str] = []
            for row_number, row in enumerate(sheet.iter_rows(values_only=True), start=1):
                if not headers and sum(isinstance(v, str) and bool(v.strip()) for v in row) >= min(2, len(row)):
                    headers = [str(v or "") for v in row]
                for i, value in enumerate(row):
                    hits = detect_cell(headers[i] if i < len(headers) else "", value)
                    if hits:
                        yield Unit(row_number, f"{sheet.title}!{get_column_letter(i + 1)}{row_number}", hits)
                yield Unit(row_number)
    except Exception:
        raise DocumentError("classeur endommagé : lecture incomplète") from None
    finally:
        book.close()
