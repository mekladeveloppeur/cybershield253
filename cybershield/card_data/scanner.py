"""
Cyber Shield 253 - Module Donnees de carte
Fichier : scanner.py

Parcours des fichiers (journaux, CSV, exports SQL, JSON, journaux .gz) et, sur demande,
ecriture de copies expurgees. Les fichiers d'origine ne sont jamais modifies.
"""

from __future__ import annotations

import csv
import gzip
import os
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from cybershield.supply_chain.secret_scanner import BINARY_EXT

from .detector import CVV, PAN, TRACK, Hit, detect, is_card_column, is_cvv_column, redact
from .documents import DOCUMENT_EXT, DocumentError, iter_document

DEFAULT_MAX_MB = 200
# Liste volontairement courte : un journal peut se trouver dans « build » ou « env ».
IGNORED_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv"}
TEXT_DESPITE_EXT = {".gz", ".lock"}
SEV_ORDER = {"CRITIQUE": 0, "ELEVEE": 1, "MOYENNE": 2}

RULES = {
    PAN: ("Numéro de carte en clair", "PCI DSS 3.5.1",
          "Masquer, chiffrer ou supprimer ce numéro, puis corriger l'application qui l'écrit."),
    CVV: ("Code de sécurité (CVV) conservé", "PCI DSS 3.3.1.2",
          "Supprimer ce code : il ne doit pas être conservé après l'autorisation, même chiffré."),
    TRACK: ("Piste magnétique conservée", "PCI DSS 3.3.1.1",
            "Supprimer cette donnée : elle permet de copier la carte."),
}


@dataclass
class CardFinding:
    kind: str
    name: str
    severity: str
    file: str
    line: int
    masked: str
    brand: str
    test_card: bool
    requirement: str
    advice: str
    where: str = ""      # emplacement lisible : « page 3 », « Feuil1!C2 »... (sinon numero de ligne)
    count: int = 1       # nombre de valeurs regroupees dans ce constat

    @property
    def place(self) -> str:
        return f"{self.file} ({self.where})" if self.where else f"{self.file}:{self.line}"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CardScanResult:
    target: str
    started_at: str
    findings: list[CardFinding] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0
    unique_cards: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)
    redacted_dir: str = ""

    def count(self, attribute: str) -> Counter:
        total: Counter = Counter()
        for f in self.findings:
            total[getattr(f, attribute)] += f.count
        return total

    @property
    def total(self) -> int:
        return sum(f.count for f in self.findings)


class CsvColumns:
    """Repere une colonne CVV dans un CSV, ou le code n'est pas precede du mot « cvv »."""

    def __init__(self, path: Path):
        self.enabled = path.name.lower().removesuffix(".gz").endswith((".csv", ".tsv"))
        self.delimiter, self.columns, self.card_header = ",", None, False

    def hits(self, line: str) -> list[Hit]:
        if not self.enabled:
            return []
        if self.columns is None:
            self.delimiter = max(",;\t|", key=line.count)
            cells = next(csv.reader([line], delimiter=self.delimiter), [])
            self.columns = {i for i, c in enumerate(cells) if is_cvv_column(c)}
            self.card_header = any(is_card_column(c) for c in cells)
            return []
        if not self.columns:
            return []
        found, start = [], 0
        for i, (cell, end) in enumerate(self._cells(line)):
            value = cell.strip().strip('"\'').strip()
            if i in self.columns and value.isdigit() and value.isascii() and len(value) in (3, 4):
                pos = line.index(value, start)
                found.append(Hit(CVV, pos, pos + len(value), "*" * len(value), "CRITIQUE"))
            start = end + 1
        return found

    def _cells(self, line: str):
        quoted, begin = False, 0
        for pos, char in enumerate(line):
            if char == '"':
                quoted = not quoted
            elif char == self.delimiter and not quoted:
                yield line[begin:pos], pos
                begin = pos + 1
        yield line[begin:], len(line)


def make_finding(hit: Hit, file: str, line: int, where: str = "", count: int = 1) -> CardFinding:
    name, requirement, advice = RULES[hit.kind]
    return CardFinding(hit.kind, name, hit.severity, file, line, hit.masked, hit.brand, hit.test_card,
                       requirement, advice, where, count)


def _open(path: Path):
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    return opener(path, "rt", encoding="utf-8", errors="surrogateescape", newline="")


def _skip_reason(path: Path, max_bytes: int) -> str:
    ext = path.suffix.lower()
    if ext in BINARY_EXT and ext not in TEXT_DESPITE_EXT:
        return "format non pris en charge"
    try:
        if path.stat().st_size > max_bytes:
            return "fichier trop volumineux"
        opener = gzip.open if ext == ".gz" else open
        with opener(path, "rb") as fh:
            if b"\x00" in fh.read(4096):
                return "format non pris en charge"
    except (OSError, EOFError):
        return "lecture impossible"
    return ""


def _iter_files(root: Path, excluded: list[Path]):
    if root.is_file():
        yield root
        return
    for folder, dirs, files in os.walk(root):
        here = Path(folder)
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS and not (here / d).is_symlink()
                         and (here / d).resolve() not in excluded)
        for name in sorted(files):
            path = here / name
            if path.is_file() and not path.is_symlink() and path.resolve() not in excluded:
                yield path


def _scan_file(path: Path, rel: str, result: CardScanResult, cards: set, max_bytes: int, copy=None) -> None:
    columns, read = CsvColumns(path), 0
    with _open(path) as fh:
        for number, line in enumerate(fh, start=1):
            read += len(line)
            if read > max_bytes:   # protege aussi contre une archive .gz piegee
                result.skipped.append((rel, f"analyse arrêtée à la ligne {number} : trop volumineux"))
                break
            hits = detect(line)
            spans = {(h.start, h.end) for h in hits}
            if "cybershield:ignore" not in line:
                hits += [h for h in columns.hits(line) if (h.start, h.end) not in spans]
            if columns.card_header:   # la colonne annonce des cartes : le doute est leve
                hits = [replace(h, severity="ELEVEE") if h.severity == "MOYENNE" else h for h in hits]
            result.lines_scanned += 1
            for hit in hits:
                if hit.pan:
                    cards.add(hit.pan)
                result.findings.append(make_finding(hit, rel, number))
            if copy:
                copy.write(redact(line, hits))


def _scan_document(path: Path, rel: str, result: CardScanResult, cards: set, max_bytes: int) -> None:
    for unit in iter_document(path, max_bytes):
        if unit.warning:
            result.skipped.append((rel, unit.warning))
            continue
        result.lines_scanned += 1
        for hit in unit.hits:
            if hit.pan:
                cards.add(hit.pan)
            result.findings.append(make_finding(hit, rel, unit.line, unit.where))


def scan_cards(target: str | Path, redact_dir: str | Path | None = None,
               max_mb: int = DEFAULT_MAX_MB, exclude: list[str | Path] | None = None,
               progress=lambda message: None) -> CardScanResult:
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"chemin introuvable : {target}")
    base = root if root.is_dir() else root.parent
    out = Path(redact_dir).resolve() if redact_dir else None
    if out and (out == base or out in base.parents):
        raise ValueError("le dossier des copies doit être différent du dossier analysé")
    excluded = [Path(p).resolve() for p in (exclude or [])] + ([out] if out else [])

    result = CardScanResult(str(root), datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            redacted_dir=str(out) if out else "")
    cards: set[str] = set()
    max_bytes = max_mb * 1024 * 1024
    for path in _iter_files(root, excluded):
        rel = path.relative_to(base).as_posix()
        rel = redact(rel, detect(rel))   # un nom de fichier peut aussi contenir un numero
        if path.suffix.lower() in DOCUMENT_EXT:
            progress(f"Analyse de {rel}")
            try:
                if path.stat().st_size > max_bytes:
                    raise DocumentError("fichier trop volumineux")
                _scan_document(path, rel, result, cards, max_bytes)
                result.files_scanned += 1
                if out:
                    result.skipped.append((rel, "analysé, mais pas de copie masquée pour ce format"))
            except (DocumentError, OSError) as exc:
                result.skipped.append((rel, str(exc) if isinstance(exc, DocumentError) else "lecture impossible"))
            continue
        reason = _skip_reason(path, max_bytes)
        if reason:
            result.skipped.append((rel, reason))
            continue
        progress(f"Analyse de {rel}")
        copy = None
        try:
            if out:
                dest = out / (rel + ".txt" if rel.lower().endswith(".gz") else rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                copy = dest.open("w", encoding="utf-8", errors="surrogateescape", newline="")
            _scan_file(path, rel, result, cards, max_bytes, copy)
            result.files_scanned += 1
        except (OSError, EOFError):
            result.skipped.append((rel, "lecture ou écriture interrompue"))
        finally:
            if copy:
                copy.close()
    result.unique_cards = len(cards)
    result.findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.file, f.line))
    return result
