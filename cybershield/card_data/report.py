"""
Cyber Shield 253 - Module Donnees de carte
Fichier : report.py

Rapports HTML, JSON et CSV, et evenements JSON (une ligne par constat) pour Wazuh.
Aucun de ces fichiers ne contient de numero complet ni de CVV.
"""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment

from cybershield import __version__
from .scanner import CardScanResult

SEV_LABELS = {"CRITIQUE": "Critique", "ELEVEE": "Élevée", "MOYENNE": "Moyenne"}
MAX_ROWS = 1000
NOTICE = ("Ce rapport aide à repérer des données de carte. Il ne remplace pas un audit PCI DSS "
          "mené par un évaluateur qualifié (QSA).")

TEMPLATE = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Données de carte - {{ name }}</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px/1.55 "Segoe UI",Roboto,Arial,sans-serif;color:#1c2b3d;background:#f5f8fb}
header{background:#07182f;color:#cfe0f2;padding:30px max(24px,calc((100vw - 1080px)/2))}h1{margin:0 0 4px;color:#fff;font-size:27px}
main{max-width:1080px;margin:0 auto;padding:26px 24px 60px}h2{color:#0b2545;font-size:20px;margin:34px 0 12px}
.k{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.k div{background:#fff;border:1px solid #d9e3ed;border-radius:8px;padding:14px 16px}.k b{display:block;font-size:29px;color:#0b2545;line-height:1.2}
.s{border-left:6px solid;background:#fff;padding:14px 18px;font-size:17px;font-weight:600;margin-bottom:18px}.bad{border-color:#b91c1c}.good{border-color:#15803d}
.t{overflow-x:auto}table{width:100%;border-collapse:collapse;background:#fff}th,td{text-align:left;padding:9px 11px;border:1px solid #d9e3ed;vertical-align:top}th{background:#e8f0f8;color:#0b2545}
code{font-family:Consolas,monospace;overflow-wrap:anywhere}.CRITIQUE{color:#a11414;font-weight:700}.ELEVEE{color:#b44108;font-weight:700}.MOYENNE{color:#815400;font-weight:700}
@media print{body{background:#fff}header{color:#000;background:none}h1{color:#000}}
</style></head><body>
<header><h1>Recherche de données de carte</h1>{{ r.target }}<br>{{ r.started_at }}, Cyber Shield 253 v{{ version }}</header><main>
{% if r.findings %}<p class="s bad">Des données de carte sont lisibles dans {{ files }} emplacement(s). À traiter en priorité.</p>
{% else %}<p class="s good">Aucune donnée de carte trouvée dans ce qui a été analysé.</p>{% endif %}
<div class="k"><div><b>{{ kinds.PAN + kinds.PISTE }}</b>numéros trouvés</div><div><b>{{ r.unique_cards }}</b>cartes différentes</div><div><b>{{ kinds.CVV }}</b>CVV conservés</div><div><b>{{ r.files_scanned }}</b>{{ unit }} analysé{{ 'e' if unit == 'tables' }}s</div><div><b>{{ r.skipped|length }}</b>éléments incomplets ou ignorés</div></div>
{% if r.findings %}<h2>Que faire maintenant</h2><ol><li>Limiter l'accès aux fichiers concernés et noter qui a pu les lire.</li><li>Prévenir le responsable sécurité, qui décide des preuves à conserver.</li><li>Supprimer les CVV et les pistes, puis masquer les numéros, y compris dans les sauvegardes.</li><li>Corriger l'application qui écrit ces données, puis relancer l'analyse.</li></ol>
<h2>Constats</h2>{% if r.findings|length > max_rows %}<p>Les {{ max_rows }} premiers constats sur {{ r.findings|length }}. La liste complète est dans le CSV et le JSON.</p>{% endif %}
<div class="t"><table><tr><th>Gravité</th><th>Constat</th><th>Emplacement</th><th>Valeur masquée</th><th>Exigence</th></tr>
{% for f in r.findings[:max_rows] %}<tr><td class="{{ f.severity }}">{{ labels[f.severity] }}</td><td>{{ f.name }}{% if f.brand %} ({{ f.brand }}){% endif %}{% if f.count > 1 %}<br>{{ f.count }} valeurs{% endif %}{% if f.test_card %}<br>Numéro de test connu{% endif %}</td><td><code>{{ f.place }}</code></td><td><code>{{ f.masked }}</code></td><td>{{ f.requirement }}</td></tr>
{% endfor %}</table></div>{% endif %}
{% if r.skipped %}<h2>Éléments incomplets ou ignorés</h2><p>Leur contenu n'a pas été entièrement vérifié.</p><ul>{% for file, why in r.skipped[:200] %}<li><code>{{ file }}</code> : {{ why }}</li>{% endfor %}</ul>{% endif %}
<h2>Limites</h2><p>L'outil lit les fichiers texte, journaux .gz, PDF contenant du texte, fichiers Excel .xlsx et bases PostgreSQL, MySQL, MariaDB et SQLite. Il ne lit pas les images, les PDF scannés ni les données chiffrées. {{ notice }}</p>
</main></body></html>"""


def _display(text: str) -> str:
    """Nom de fichier affichable, meme si son encodage n'est pas valide."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def to_dict(result: CardScanResult) -> dict:
    return {
        "outil": "Cyber Shield 253", "version": __version__, "module": "donnees_carte",
        "cible": _display(result.target), "date": result.started_at,
        "resume": {"constats": result.total, "cartes_differentes": result.unique_cards,
                   "par_type": dict(result.count("kind")), "par_gravite": dict(result.count("severity")),
                   "fichiers_analyses": result.files_scanned, "lignes_analysees": result.lines_scanned},
        "constats": [{**f.to_dict(), "file": _display(f.file)} for f in result.findings],
        "fichiers_ignores": [{"fichier": _display(f), "raison": why} for f, why in result.skipped],
        "avertissement": NOTICE,
    }


def render_html(result: CardScanResult) -> str:
    kinds = {"PAN": 0, "CVV": 0, "PISTE": 0, **result.count("kind")}
    page = Environment(autoescape=True).from_string(TEMPLATE).render(
        r=result, name=result.target.rsplit("/", 1)[-1], version=__version__, kinds=kinds, labels=SEV_LABELS,
        files=len({f.file for f in result.findings}), max_rows=MAX_ROWS, notice=NOTICE,
        unit="tables" if "://" in result.target else "fichiers")
    return _display(page)


def _cell(value) -> str:
    """Empeche un nom de fichier d'etre execute comme formule par Excel."""
    text = _display(str(value))
    return "'" + text if text[:1] in "=+-@\t\r" and text else text


def write_reports(result: CardScanResult, output_dir: str | Path, formats: list[str]) -> dict[str, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^\w.-]+", "_", _display(Path(result.target).name)) or "analyse"
    written: dict[str, Path] = {}
    if "html" in formats:
        written["html"] = out / f"{stem}_cartes.html"
        written["html"].write_text(render_html(result), encoding="utf-8")
    if "json" in formats:
        written["json"] = out / f"{stem}_cartes.json"
        written["json"].write_text(json.dumps(to_dict(result), ensure_ascii=False, indent=2), encoding="utf-8")
    if "csv" in formats:
        written["csv"] = out / f"{stem}_cartes.csv"
        with written["csv"].open("w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh, delimiter=";")
            writer.writerow(["Gravité", "Constat", "Réseau", "Fichier", "Ligne", "Emplacement", "Nombre", "Valeur masquée",
                             "Numéro de test", "Exigence", "Conseil"])
            for f in result.findings:
                writer.writerow([_cell(v) for v in (SEV_LABELS[f.severity], f.name, f.brand, f.file, f.line,
                                                    f.where, f.count,
                                                    f.masked, "oui" if f.test_card else "non", f.requirement, f.advice)])
    return written


def append_events(result: CardScanResult, path: str | Path) -> int:
    """Ajoute un evenement JSON par fichier et par type de constat, a surveiller avec Wazuh."""
    groups: dict[tuple, list] = {}
    for f in result.findings:
        groups.setdefault((f.file, f.kind), []).append(f)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with target.open("a", encoding="utf-8") as fh:
        for (file, kind), items in groups.items():
            event = {"module": "donnees_carte", "type": kind, "constat": items[0].name,
                     "gravite": items[0].severity, "fichier": _display(file), "cible": _display(result.target),
                     "nombre": sum(i.count for i in items), "premiere_ligne": min(i.line for i in items),
                     "exemple_masque": items[0].masked, "exigence": items[0].requirement}
            fh.write(json.dumps({"timestamp": now, "cybershield": event}, ensure_ascii=False) + "\n")
    return len(groups)
