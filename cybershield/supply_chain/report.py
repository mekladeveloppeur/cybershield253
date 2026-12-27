"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : report.py

Generation des rapports : HTML (autonome, imprimable en PDF), JSON, CSV et SBOM.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from jinja2 import Environment, select_autoescape

from cybershield import __version__
from .audit import AuditResult

SEV_COLORS = {"CRITIQUE": "#b91c1c", "ELEVEE": "#ea580c", "MOYENNE": "#ca8a04",
              "FAIBLE": "#2563eb", "INCONNUE": "#6b7280", "MAJEUR": "#ea580c", "MINEUR": "#6b7280"}
GRADE_COLORS = {"?": "#64748b", "A": "#15803d", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "F": "#b91c1c"}
SEV_LABELS = {"CRITIQUE": "Critique", "ELEVEE": "Élevée", "MOYENNE": "Moyenne",
              "FAIBLE": "Faible", "INCONNUE": "Inconnue", "MAJEUR": "Majeur", "MINEUR": "Mineur"}

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport d'audit supply chain - {{ r.project }}</title>
<style>
  :root { --navy:#0b2545; --blue:#1d4ed8; --line:#e5e7eb; --muted:#6b7280; --bg:#f8fafc; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:"Segoe UI",Roboto,Helvetica,Arial,sans-serif; color:#111827; background:var(--bg); font-size:14px; line-height:1.5; }
  header { background:var(--navy); color:#fff; padding:28px 40px; border-bottom:6px solid; border-image:linear-gradient(90deg,#1d4ed8 33%,#0ea5e9 33% 66%,#16a34a 66%) 1; }
  header h1 { margin:0 0 4px; font-size:24px; }
  header .sub { opacity:.8; font-size:13px; }
  main { max-width:1100px; margin:0 auto; padding:28px 40px 60px; }
  .grid { display:grid; grid-template-columns:200px 1fr; gap:20px; margin-bottom:24px; }
  .card { background:#fff; border:1px solid var(--line); border-radius:10px; padding:18px 20px; }
  .grade { text-align:center; }
  .grade .letter { font-size:64px; font-weight:800; line-height:1; color:{{ grade_color }}; }
  .grade .score { font-size:15px; color:var(--muted); margin-top:6px; }
  .kpis { display:grid; grid-template-columns:repeat(5,1fr); gap:12px; }
  .kpi { background:var(--bg); border-radius:8px; padding:12px; }
  .kpi .v { font-size:26px; font-weight:700; color:var(--navy); }
  .kpi .l { font-size:12px; color:var(--muted); }
  h2 { font-size:18px; color:var(--navy); margin:30px 0 12px; padding-bottom:6px; border-bottom:2px solid var(--line); }
  table { width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  th { background:#f1f5f9; text-align:left; font-size:12px; text-transform:uppercase; letter-spacing:.03em; color:#334155; padding:9px 10px; }
  td { padding:9px 10px; border-top:1px solid var(--line); vertical-align:top; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; color:#fff; font-size:11px; font-weight:700; white-space:nowrap; }
  code { font-family:Consolas,Menlo,monospace; font-size:12px; background:#f1f5f9; padding:1px 5px; border-radius:4px; }
  .muted { color:var(--muted); }
  .ok { color:#15803d; font-weight:600; }
  ul.recs li { margin-bottom:6px; }
  .bars { display:flex; height:10px; border-radius:6px; overflow:hidden; background:#e5e7eb; margin-top:14px; }
  .warn { background:#fff7ed; border:1px solid #fed7aa; border-radius:8px; padding:10px 14px; margin:10px 0; font-size:13px; }
  footer { text-align:center; color:var(--muted); font-size:12px; margin-top:40px; }
  a { color:var(--blue); }
  @media print { body { background:#fff; } .card, table { break-inside:avoid; } header { -webkit-print-color-adjust:exact; print-color-adjust:exact; } .badge { -webkit-print-color-adjust:exact; print-color-adjust:exact; } }
  @media (max-width:800px) { .grid { grid-template-columns:1fr; } .kpis { grid-template-columns:repeat(2,1fr); } main, header { padding-left:16px; padding-right:16px; } }
</style>
</head>
<body>
<header>
  <h1>Rapport d'audit de la chaîne d'approvisionnement logicielle</h1>
  <div class="sub">Projet <strong>{{ r.project }}</strong> &middot; {{ r.started_at }} &middot; durée {{ r.duration_s }} s &middot; Cyber Shield 253 v{{ version }}</div>
</header>
<main>
  <div class="grid">
    <div class="card grade">
      <div class="muted">Note de sécurité</div>
      <div class="letter">{{ r.grade }}</div>
      <div class="score">{% if r.not_graded %}Note non attribuée{% else %}{{ r.score }} / 100{% endif %}</div>
    </div>
    <div class="card">
      <div class="kpis">
        <div class="kpi"><div class="v">{{ r.dependencies|length }}</div><div class="l">Dépendances</div></div>
        <div class="kpi"><div class="v">{{ r.vulnerabilities|length }}</div><div class="l">Vulnérabilités</div></div>
        <div class="kpi"><div class="v">{{ r.secrets|length }}</div><div class="l">Secrets exposés</div></div>
        <div class="kpi"><div class="v">{{ r.outdated|length }}</div><div class="l">Obsolètes</div></div>
        <div class="kpi"><div class="v">{{ r.unpinned|length }}</div><div class="l">Versions non figées</div></div>
      </div>
      {% set total = r.vulnerabilities|length %}
      {% if total %}
      <div class="bars">
        {% for sev, n in sev_counts.items() if n %}<div title="{{ labels[sev] }} : {{ n }}" style="width:{{ 100*n/total }}%;background:{{ colors[sev] }}"></div>{% endfor %}
      </div>
      <div class="muted" style="margin-top:6px;font-size:12px">
        {% for sev, n in sev_counts.items() if n %}<span class="badge" style="background:{{ colors[sev] }}">{{ labels[sev] }} {{ n }}</span> {% endfor %}
      </div>
      {% endif %}
    </div>
  </div>

  {% if r.not_graded %}<div class="warn">&#9888; {{ r.not_graded }}</div>
  {% elif r.unpinned and r.checks.get('vulnerabilities') %}<div class="warn">&#9888; {{ r.unpinned|length }} dépendance(s) sur {{ r.dependencies|length }} sans version exacte : leurs failles n'ont pas été cherchées.</div>{% endif %}
  {% for e in blocking_errors %}<div class="warn">&#9888; {{ e }}</div>{% endfor %}

  <h2>Recommandations prioritaires</h2>
  <div class="card"><ul class="recs">{% for rec in r.recommendations() %}<li>{{ rec }}</li>{% endfor %}</ul></div>

  <h2>Vulnérabilités connues ({{ r.vulnerabilities|length }})</h2>
  {% if r.vulnerabilities %}
  <table>
    <tr><th>Gravité</th><th>Identifiant</th><th>Paquet</th><th>Version</th><th>Corrigée en</th><th>Description</th></tr>
    {% for v in r.vulnerabilities %}
    <tr>
      <td><span class="badge" style="background:{{ colors[v.severity] }}">{{ labels[v.severity] }}{% if v.cvss_score is not none %} {{ v.cvss_score }}{% endif %}</span></td>
      <td><a href="https://osv.dev/vulnerability/{{ v.id }}">{{ v.id }}</a>{% if v.cve and v.cve != v.id %}<br><span class="muted">{{ v.cve }}</span>{% endif %}</td>
      <td><code>{{ v.package }}</code><br><span class="muted">{{ v.ecosystem }} &middot; {{ v.source_file }}</span></td>
      <td>{{ v.version }}</td>
      <td>{% if v.fixed_version %}<strong>{{ v.fixed_version }}</strong>{% else %}<span class="muted">aucune</span>{% endif %}</td>
      <td>{{ v.summary }}</td>
    </tr>
    {% endfor %}
  </table>
  {% elif r.checks.get('vulnerabilities') and not r.verified %}<p class="muted">Rien à comparer : aucune version exacte.</p>
  {% elif r.checks.get('vulnerabilities') %}<p class="ok">&#10003; Aucune vulnérabilité connue dans les dépendances analysées.</p>
  {% else %}<p class="muted">Vérification non effectuée.</p>{% endif %}

  <h2>Secrets exposés dans le code ({{ r.secrets|length }})</h2>
  {% if r.secrets %}
  <table>
    <tr><th>Gravité</th><th>Type</th><th>Fichier</th><th>Ligne</th><th>Valeur (masquée)</th></tr>
    {% for s in r.secrets %}
    <tr><td><span class="badge" style="background:{{ colors[s.severity] }}">{{ labels[s.severity] }}</span></td>
      <td>{{ s.name }}</td><td><code>{{ s.file }}</code></td><td>{{ s.line }}</td><td><code>{{ s.masked }}</code></td></tr>
    {% endfor %}
  </table>
  {% elif r.checks.get('secrets') %}<p class="ok">&#10003; Aucun secret détecté.</p>
  {% else %}<p class="muted">Vérification non effectuée.</p>{% endif %}

  <h2>Bibliothèques obsolètes ({{ r.outdated|length }})</h2>
  {% if r.outdated %}
  <table>
    <tr><th>Retard</th><th>Paquet</th><th>Version utilisée</th><th>Dernière version</th><th>Fichier</th></tr>
    {% for o in r.outdated %}
    <tr><td><span class="badge" style="background:{{ colors[o.level] }}">{{ labels[o.level] }}{% if o.major_behind %} +{{ o.major_behind }}{% endif %}</span></td>
      <td><code>{{ o.name }}</code> <span class="muted">{{ o.ecosystem }}</span></td><td>{{ o.current }}</td><td><strong>{{ o.latest }}</strong></td><td class="muted">{{ o.source_file }}</td></tr>
    {% endfor %}
  </table>
  {% elif r.checks.get('outdated') and not r.verified %}<p class="muted">Rien à comparer : aucune version exacte.</p>
  {% elif r.checks.get('outdated') %}<p class="ok">&#10003; Toutes les dépendances figées sont à jour.</p>
  {% else %}<p class="muted">Vérification non effectuée.</p>{% endif %}

  <h2>Inventaire des composants ({{ r.dependencies|length }})</h2>
  {% if r.dependencies %}
  <table>
    <tr><th>Écosystème</th><th>Paquet</th><th>Version</th><th>Type</th><th>Fichier</th></tr>
    {% for d in deps_sorted %}
    <tr><td>{{ d.ecosystem }}</td><td><code>{{ d.name }}</code></td>
      <td>{% if d.version %}{{ d.version }}{% else %}<span class="badge" style="background:#6b7280">non figée</span>{% endif %}</td>
      <td>{{ 'directe' if d.direct else 'transitive' }}</td><td class="muted">{{ d.source_file }}</td></tr>
    {% endfor %}
  </table>
  {% else %}<p class="muted">Aucun fichier de dépendances reconnu (requirements.txt, package-lock.json, composer.lock...).</p>{% endif %}

  {% if r.errors %}
  <h2>Journal technique</h2>
  <div class="card"><ul>{% for e in r.errors %}<li class="muted">{{ e }}</li>{% endfor %}</ul></div>
  {% endif %}

  <footer>
    Généré par <strong>Cyber Shield 253</strong> &middot; Supply Chain Audit v{{ version }} &middot;
    Données de vulnérabilités : OSV.dev &middot; SBOM : CycloneDX 1.5<br>
    Seuls les noms et versions des paquets sont interrogés en ligne : le code source reste sur la machine auditée.
  </footer>
</main>
</body>
</html>
"""


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "projet"


def render_html(result: AuditResult) -> str:
    env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
    template = env.from_string(HTML_TEMPLATE)
    return template.render(
        r=result,
        version=__version__,
        colors=SEV_COLORS,
        labels=SEV_LABELS,
        grade_color=GRADE_COLORS[result.grade],
        sev_counts=result.count_by_severity(result.vulnerabilities),
        deps_sorted=sorted(result.dependencies, key=lambda d: (d.ecosystem, d.name)),
        blocking_errors=[e for e in result.errors if e.startswith("Base OSV injoignable")],
    )


def write_csv(result: AuditResult, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(["categorie", "gravite", "identifiant", "paquet", "ecosysteme",
                         "version", "correctif", "fichier", "ligne", "description"])
        for v in result.vulnerabilities:
            writer.writerow(["vulnerabilite", v.severity, v.id, v.package, v.ecosystem, v.version,
                             v.fixed_version or "", v.source_file, "", v.summary])
        for s in result.secrets:
            writer.writerow(["secret", s.severity, s.rule_id, "", "", "", "", s.file, s.line, s.name])
        for o in result.outdated:
            writer.writerow(["obsolete", o.level, "", o.name, o.ecosystem, o.current, o.latest,
                             o.source_file, "", f"derniere version {o.latest}"])


def write_reports(result: AuditResult, output_dir: str | Path, formats=("html", "json", "csv", "sbom")) -> dict:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = safe_name(result.project)
    written = {}
    if "html" in formats:
        p = out / f"{base}_rapport.html"
        p.write_text(render_html(result), encoding="utf-8")
        written["html"] = p
    if "json" in formats:
        p = out / f"{base}_rapport.json"
        p.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        written["json"] = p
    if "csv" in formats:
        p = out / f"{base}_constats.csv"
        write_csv(result, p)
        written["csv"] = p
    if "sbom" in formats:
        p = out / f"{base}_sbom.cdx.json"
        p.write_text(json.dumps(result.sbom, indent=2, ensure_ascii=False), encoding="utf-8")
        written["sbom"] = p
    return written
