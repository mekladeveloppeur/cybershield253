"""
Cyber Shield 253 - Module Donnees de carte
Fichier : detector.py

Detection des donnees de carte bancaire dans une ligne de texte :
numeros de carte (PAN), codes de securite (CVV/CVC) et pistes magnetiques.

Regle de conception : un numero complet ne sort JAMAIS de ce fichier.
Seule la version masquee (6 premiers + 4 derniers chiffres) est conservee.
Pour ignorer une ligne volontairement : ajouter le commentaire  cybershield:ignore
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

PAN, CVV, TRACK = "PAN", "CVV", "PISTE"

# Chiffres colles (13 a 19), ou groupes avec un separateur identique (4-4-4-4[-3] ou 4-6-5).
# Les separateurs stricts evitent de coller une heure ou une date au numero de carte.
PAN_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:"
    r"\d{13,19}"
    r"|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?"
    r"|\d{4}([ -])\d{6}\2\d{5}"
    r")(?![A-Za-z0-9]|\.\d)")

CVV_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:cvv2?|cvc2?|cav2|csc|card[ _-]?verification(?:[ _-]?(?:code|value))?|"
    r"security[ _-]?code|cryptogramme|code[ _-]?(?:de[ _-]?)?s[ée]curit[ée])"
    r"[\"']?\s*(?:=>|[:=])\s*[\"']?(\d{3,4})(?!\d)", re.I)

# Piste 1 : %B<PAN>^NOM^AAMM...   Piste 2 : ;<PAN>=AAMM...
TRACK_RE = re.compile(r"%B(\d{13,19})\^[^\^\n]{2,26}\^\d{4}[^\s?]*\??|;(\d{13,19})=\d{4}\d*\??")

CONTEXT_RE = re.compile(
    r"(?<![A-Za-z])(?:cartes?|cards?|pan|cc|ccnum|cardnumber|card_?no|num[ée]ro_?(?:de_?)?carte|visa|"
    r"mastercard|amex|cb|paiements?|payments?|cvv2?|cvc2?|exp(?:iry|iration)?)(?![A-Za-z])", re.I)
CONTEXT_WINDOW = 50

# Nom de colonne (CSV, Excel, base) : cvv, card_cvv, cvv_code, codeSecurite...
CVV_COLUMN_RE = re.compile(r"(?:^|[ _-])(?:cvv2?|cvc2?|cav2|csc|cryptogramme|security[ _-]?code|"
                           r"code[ _-]?(?:de[ _-]?)?s[ée]curit[ée])(?:$|[ _-])", re.I)

# Numeros publies par les prestataires de paiement pour les tests.
TEST_CARDS = {
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556",
    "5555555555554444", "5105105105105100", "2223003122003222", "5200828282828210",
    "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
    "30569309025904", "38520000023237", "3530111333300000", "3566002020360505",
    "6200000000000005", "4222222222222",
}


@dataclass(frozen=True)
class Hit:
    """Constat dans une ligne. `pan` ne sert qu'au comptage en memoire (jamais affiche ni exporte)."""
    kind: str
    start: int
    end: int
    masked: str
    severity: str
    brand: str = ""
    test_card: bool = False
    pan: str = ""

    def __repr__(self) -> str:   # evite qu'un numero complet parte dans un journal d'erreur
        return f"Hit({self.kind}, {self.masked}, {self.severity})"


def luhn_ok(number: str) -> bool:
    """Algorithme de Luhn : un chiffre sur deux est double en partant de la droite."""
    total = 0
    for i, char in enumerate(reversed(number)):
        digit = int(char)
        if i % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def card_brand(number: str) -> str:
    """Reseau de la carte d'apres ses premiers chiffres et sa longueur ('' si inconnu)."""
    size, p2, p3, p4 = len(number), int(number[:2]), int(number[:3]), int(number[:4])
    if number[0] == "4" and size in (13, 16, 19):
        return "Visa"
    if size == 16 and (51 <= p2 <= 55 or 2221 <= p4 <= 2720):
        return "Mastercard"
    if size == 15 and p2 in (34, 37):
        return "American Express"
    if 16 <= size <= 19:
        if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649:
            return "Discover"
        if 3528 <= p4 <= 3589:
            return "JCB"
        if p2 == 62:
            return "UnionPay"
    if 14 <= size <= 19 and (300 <= p3 <= 305 or p2 in (36, 38, 39)):
        return "Diners Club"
    return ""


def is_card_number(number: str) -> bool:
    return len(set(number)) > 1 and bool(card_brand(number)) and luhn_ok(number)


def mask_pan(number: str) -> str:
    return number[:6] + "*" * (len(number) - 10) + number[-4:]


def is_cvv_column(name: str) -> bool:
    return bool(CVV_COLUMN_RE.search(name.strip().lstrip("\ufeff")))


def is_card_column(name: str) -> bool:
    return bool(CONTEXT_RE.search(name))


def detect_cell(column: str, value) -> list[Hit]:
    """Analyse une cellule d'un tableau ou d'une base en tenant compte du nom de sa colonne."""
    if value is None or isinstance(value, bool):
        return []
    number = isinstance(value, (int, float))
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = str(value).strip()
    if is_cvv_column(column) and text.isascii() and text.isdigit() and (len(text) in (3, 4) or
                                                                       (number and 0 < len(text) < 3)):
        return [Hit(CVV, 0, len(text), "*" * len(text), "CRITIQUE")]
    hits = detect(text, allow_ignore=False)
    if is_card_column(column):
        hits = [replace(h, severity="ELEVEE") if h.severity == "MOYENNE" else h for h in hits]
        # Excel ne garde que 15 chiffres : le 16e d'une carte saisie en nombre devient 0.
        if not hits and number and len(text) == 16 and text.endswith("0") and card_brand(text):
            hits = [Hit(PAN, 0, 16, text[:6] + "*" * 6 + text[12:15] + "?", "MOYENNE", card_brand(text))]
    return hits


def detect(line: str, allow_ignore: bool = True) -> list[Hit]:
    """Renvoie les donnees de carte trouvees dans une ligne, dans l'ordre d'apparition."""
    if allow_ignore and "cybershield:ignore" in line:
        return []
    hits: list[Hit] = []
    taken: list[tuple[int, int]] = []

    for m in TRACK_RE.finditer(line):
        number = m.group(1) or m.group(2)
        if is_card_number(number):
            hits.append(Hit(TRACK, m.start(), m.end(), mask_pan(number), "CRITIQUE",
                            card_brand(number), number in TEST_CARDS, number))
            taken.append(m.span())

    cvvs = [m.span(1) for m in CVV_RE.finditer(line)]
    for start, end in cvvs:
        hits.append(Hit(CVV, start, end, "*" * (end - start), "CRITIQUE"))

    for m in PAN_RE.finditer(line):
        if any(m.start() < e and s < m.end() for s, e in taken):
            continue
        number = re.sub(r"[ -]", "", m.group())
        if not is_card_number(number):
            continue
        around = line[max(0, m.start() - CONTEXT_WINDOW):m.start()] + " " + line[m.end():m.end() + CONTEXT_WINDOW]
        sure = bool(cvvs) or m.group() != number or bool(CONTEXT_RE.search(around))
        hits.append(Hit(PAN, m.start(), m.end(), mask_pan(number), "ELEVEE" if sure else "MOYENNE",
                        card_brand(number), number in TEST_CARDS, number))
    return sorted(hits, key=lambda h: h.start)


def redact(line: str, hits: list[Hit]) -> str:
    """Copie de la ligne sans donnee exploitable : PAN masque, CVV et piste supprimes."""
    for hit in sorted(hits, key=lambda h: h.start, reverse=True):
        new = hit.masked if hit.kind == PAN else "[SUPPRIME]"
        line = line[:hit.start] + new + line[hit.end:]
    return line
