"""Rapports HTML, JSON et CSV du module Imprimantes."""

from __future__ import annotations

import csv
import html
import json
from dataclasses import asdict
from pathlib import Path

from cybershield import __version__
from .scanner import MANUAL, Printer, PrinterScan

LABELS = {"ELEVEE": "Élevée", "MOYENNE": "Moyenne", "FAIBLE": "Faible"}
COLORS = {"A": "#15803d", "B": "#4d7c0f", "C": "#a16207", "D": "#c2410c", "F": "#b91c1c"}
NOTICE = ("Contrôle de configuration en lecture seule. Aucun mot de passe n'a été essayé et aucune attaque n'a été lancée. "
          "Ce n'est pas un test d'intrusion, et une bonne note ne garantit pas l'absence de faille.")

STYLE = """*{box-sizing:border-box}body{margin:0;font:15.5px/1.55 "Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:#1c2b3d;background:#f4f7fb}
header{background:#07182f;color:#cfe0f2;padding:34px max(24px,calc((100vw - 1040px)/2))}h1{margin:0 0 8px;color:#fff;font-size:30px;line-height:1.2}
main{max-width:1088px;margin:0 auto;padding:28px 24px 60px}h2{color:#0b2545;font-size:22px;margin:36px 0 12px}h3{color:#0b2545;font-size:19px;margin:0 0 3px}
.resume{font-size:18px;margin:0 0 20px;max-width:70ch}table{width:100%;border-collapse:collapse;background:#fff}th,td{text-align:left;padding:11px 13px;border-bottom:1px solid #d5dfeb;vertical-align:top}th{color:#0b2545;border-bottom:2px solid #0b2545}
.t{overflow-x:auto}.p{background:#fff;border:1px solid #d5dfeb;border-radius:10px;padding:22px 24px;margin:0 0 22px}.tete{display:flex;gap:20px;align-items:center;margin-bottom:14px}.n{flex:none;width:74px;height:74px;border-radius:10px;color:#fff;font-size:42px;font-weight:700;display:grid;place-items:center}
.d{color:#48596e}.ELEVEE{color:#b0290c;font-weight:700}.MOYENNE{color:#815400;font-weight:700}.FAIBLE{color:#1d56a8;font-weight:700}.b{background:#fff6e2;border-left:4px solid #b97900;padding:12px 16px;margin:14px 0 0}
li{margin:5px 0}.c{list-style:none;padding:0}.c li:before{content:"☐";margin-right:10px;font-size:18px}.f{color:#48596e;font-size:14px;margin-top:34px}
@media(max-width:640px){.p{padding:18px 16px}.p tr:first-child{display:none}.p tr{display:block;border-bottom:1px solid #d5dfeb;padding:12px 0}.p td{display:block;border:0;padding:2px 0}.p td:last-child:before{content:"Que faire : ";font-weight:700}}
@media print{body,header{background:#fff;color:#000}h1{color:#000}.p{break-inside:avoid}.n{-webkit-print-color-adjust:exact;print-color-adjust:exact}}"""


def to_dict(r: PrinterScan) -> dict:
    return {"outil": "Cyber Shield 253", "version": __version__, "module": "imprimantes", "reseau": r.targets, "accord": r.consent,
            "date": r.started_at, "adresses": r.hosts, "autres": r.others, "avertissement": NOTICE,
            "imprimantes": [{"adresse": p.host, "marque": p.brand, "modele": p.model, "nom": p.name, "logiciel": p.firmware, "note": p.grade,
                             "score": p.score, "services": p.services, "mot_de_passe_verifie": p.password_checked,
                             "constats": [asdict(f) for f in p.findings], "bulletins": [a[2] for a in p.advisories]} for p in r.printers]}


def _s(n: int) -> str:
    return "s" if n > 1 else ""


def _card(p: Printer) -> str:
    e = html.escape
    details = ", ".join(x for x in (e(p.host), e(p.name), "logiciel interne : " + (e(p.firmware) or "version non communiquée"),
                                    f"{p.score}/100") if x)
    if p.findings:
        body = "<div class=\"t\"><table><tr><th>Gravité</th><th>Constat</th><th>Que faire</th></tr>" + "".join(
            f'<tr><td class="{f.severity}">{LABELS[f.severity]}</td><td><b>{e(f.title)}</b><br>{e(f.risk)}</td><td>{e(f.fix)}</td></tr>'
            for f in p.findings) + "</table></div>"
    else:
        body = "<p>Aucun service dangereux trouvé.</p>"
    for a in p.advisories:
        body += f'<p class="b"><b>À vérifier pour ce modèle : {e(a[2])}.</b> {e(a[3])} <a href="{e(a[4])}">Lire le bulletin</a></p>'
    if not p.password_checked:
        body += '<p class="b">Le mot de passe administrateur n\'a pas été contrôlé. La note ne peut donc pas dépasser B.</p>'
    return (f'<section class="p"><div class="tete"><div class="n" style="background:{COLORS[p.grade]}">{p.grade}</div><div>'
            f'<h3>{e(p.model)}</h3><span class="d">{details}</span></div></div>{body}</section>')


def render_html(r: PrinterScan) -> str:
    """Page autonome. Tout texte venu du reseau passe par html.escape."""
    e, n = html.escape, len(r.printers)
    printers = sorted(r.printers, key=lambda p: p.score)
    if printers:
        high = sum(f.severity == "ELEVEE" for p in printers for f in p.findings)
        body = (f'<p class="resume">{n} imprimante{_s(n)} trouvée{_s(n)} sur {r.hosts} adresse{_s(r.hosts)}. '
                + (f"<b>{high} point{_s(high)} de gravité élevée à corriger en premier.</b>" if high else "Aucun point de gravité élevée.") + "</p>")
        if n > 1:
            body += '<div class="t"><table><tr><th>Note</th><th>Imprimante</th><th>Adresse</th><th>Points à corriger</th></tr>' + "".join(
                f"<tr><td><b>{p.grade}</b></td><td>{e(p.model)}</td><td>{e(p.host)}</td><td>{len(p.findings)}</td></tr>" for p in printers) + "</table></div>"
        body += "<h2>Résultats</h2>" + "".join(_card(p) for p in printers)
    else:
        body = (f'<p class="resume">Aucune imprimante trouvée sur {r.hosts} adresse{_s(r.hosts)}. '
                "Elle peut être éteinte, sur un autre réseau ou protégée par un pare-feu.</p>")
    if r.others:
        body += f"<p>Autres adresses qui partagent une impression, sans doute des ordinateurs : {e(', '.join(r.others))}.</p>"
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Audit des imprimantes</title>
<style>{STYLE}</style></head><body>
<header><h1>Audit des imprimantes</h1>Réseau contrôlé : {e(r.targets)}<br>{e(r.started_at)}, accord donné par : {e(r.consent)}</header><main>
{body}
<h2>À vérifier avec le responsable</h2><ul class="c">{"".join(f"<li>{e(m)}</li>" for m in MANUAL)}</ul>
<p class="f">{e(NOTICE)} Cyber Shield 253 v{__version__}.</p></main></body></html>"""


def write_reports(r: PrinterScan, folder: str | Path, formats: list[str]) -> dict[str, Path]:
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    stem = "imprimantes_" + r.started_at.replace("-", "").replace(":", "").replace(" ", "-")
    written = {}
    for kind in formats:
        path = out / f"{stem}.{kind}"
        if kind == "html":
            path.write_text(render_html(r), encoding="utf-8")
        elif kind == "json":
            path.write_text(json.dumps(to_dict(r), ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            with path.open("w", newline="", encoding="utf-8-sig") as fh:
                w = csv.writer(fh, delimiter=";")
                w.writerow(["Adresse", "Modèle", "Note", "Gravité", "Constat", "Que faire"])
                for p in r.printers:
                    for f in p.findings:
                        model = "'" + p.model if p.model[:1] in "=+-@" else p.model
                        w.writerow([p.host, model, p.grade, LABELS[f.severity], f.title, f.fix])
        written[kind] = path
    return written
