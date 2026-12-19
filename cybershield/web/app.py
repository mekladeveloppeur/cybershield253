"""
Cyber Shield 253 - interface web (acces de test en ligne)
Fichier : app.py

Lancement local :   python -m cybershield.web.app
Production :        gunicorn -w 2 -t 180 -b 0.0.0.0:$PORT cybershield.web.app:app
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import tempfile
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import (Flask, Response, abort, jsonify, redirect, render_template,
                   request, url_for)

from cybershield import __version__
from cybershield.supply_chain.audit import AuditOptions, run_audit
from cybershield.supply_chain.report import render_html
from .sources import SourceError, clone_repo, extract_zip, save_manifests

DEMO_DIR = Path(__file__).resolve().parents[2] / "examples" / "projet-demo-vulnerable"
REPORT_TTL = 24 * 3600            # les rapports sont effaces apres 24 h
RATE_LIMIT = 15                   # audits par adresse IP et par heure
MAX_CONCURRENT = int(os.environ.get("CYBERSHIELD_MAX_SCANS", "2"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024    # envoi limite a 25 Mo

_reports: dict[str, dict] = {}
_reports_lock = threading.Lock()
_scan_slots = threading.BoundedSemaphore(MAX_CONCURRENT)
_hits: dict[str, deque] = defaultdict(deque)
_stats = {"scans": 0, "started": time.time()}


# ------------------------------------------------------------- securite

@app.after_request
def security_headers(resp: Response) -> Response:
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "script-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.headers.get("X-Forwarded-Proto") == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


def client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() or request.remote_addr or "?"


def rate_limited(ip: str) -> bool:
    now, window = time.time(), _hits[ip]
    while window and now - window[0] > 3600:
        window.popleft()
    if len(window) >= RATE_LIMIT:
        return True
    window.append(now)
    return False


def purge_old_reports() -> None:
    limit = time.time() - REPORT_TTL
    with _reports_lock:
        for rid in [r for r, v in _reports.items() if v["created"] < limit]:
            del _reports[rid]


def store_report(result, label: str) -> str:
    rid = secrets.token_urlsafe(12)
    with _reports_lock:
        _reports[rid] = {
            "created": time.time(),
            "label": label,
            "html": render_html(result),
            "json": result.to_dict(),
            "sbom": result.sbom,
            "grade": result.grade,
        }
    return rid


# --------------------------------------------------------------- pages

@app.get("/")
def index():
    return render_template("index.html", version=__version__, error=None)


@app.get("/health")
def health():
    return jsonify(status="ok", version=__version__, scans=_stats["scans"],
                   uptime_s=int(time.time() - _stats["started"]))


@app.get("/demo")
def demo():
    """Audit du projet de demonstration volontairement vulnerable."""
    purge_old_reports()
    with _reports_lock:
        cached = next((rid for rid, v in _reports.items()
                       if v["label"] == "Projet de démonstration" and time.time() - v["created"] < 3600), None)
    if cached:
        return redirect(url_for("report", rid=cached))
    if not _scan_slots.acquire(timeout=120):
        return render_template("index.html", version=__version__,
                               error="Le service est tres sollicite, reessayez dans une minute."), 503
    try:
        result = run_audit(DEMO_DIR, AuditOptions())
        result.project = "projet-demo-vulnerable"
        _stats["scans"] += 1
        rid = store_report(result, "Projet de démonstration")
    finally:
        _scan_slots.release()
    return redirect(url_for("report", rid=rid))


@app.post("/scan")
def scan():
    purge_old_reports()
    if rate_limited(client_ip()):
        return render_template("index.html", version=__version__,
                               error="Limite atteinte : 15 audits par heure. Reessayez plus tard."), 429

    mode = request.form.get("mode", "repo")
    work = Path(tempfile.mkdtemp(prefix="cs253-"))
    try:
        if mode == "repo":
            project_dir, label = clone_repo(request.form.get("repo_url", ""), work)
        elif mode == "zip":
            upload = request.files.get("archive")
            if not upload or not upload.filename:
                raise SourceError("Choisissez une archive .zip a envoyer.")
            zip_path = work / "upload.zip"
            upload.save(zip_path)
            extracted = work / "src"
            extracted.mkdir()
            project_dir = extract_zip(zip_path, extracted)
            zip_path.unlink(missing_ok=True)
            label = Path(upload.filename).stem
        elif mode == "files":
            dest = work / "manifests"
            dest.mkdir()
            project_dir = save_manifests(request.files.getlist("manifests"), dest)
            label = "Fichiers de dependances"
        else:
            raise SourceError("Mode d'audit inconnu.")

        if not _scan_slots.acquire(timeout=120):
            raise SourceError("Le service est tres sollicite, reessayez dans une minute.")
        try:
            result = run_audit(project_dir, AuditOptions())
        finally:
            _scan_slots.release()
        result.project = label.replace("/", "-")
        _stats["scans"] += 1
        rid = store_report(result, label)
        return redirect(url_for("report", rid=rid))
    except SourceError as exc:
        return render_template("index.html", version=__version__, error=str(exc)), 400
    finally:
        shutil.rmtree(work, ignore_errors=True)      # le code audite est supprime immediatement


@app.get("/rapport/<rid>")
def report(rid: str):
    data = _reports.get(rid)
    if not data:
        abort(404)
    bar = render_template("report_bar.html", rid=rid, label=data["label"])
    html = data["html"].replace("<body>", "<body>\n" + bar, 1)
    return Response(html, mimetype="text/html")


@app.get("/rapport/<rid>/json")
def report_json(rid: str):
    data = _reports.get(rid) or abort(404)
    return Response(json.dumps(data["json"], indent=2, ensure_ascii=False), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=cybershield-{rid}.json"})


@app.get("/rapport/<rid>/sbom")
def report_sbom(rid: str):
    data = _reports.get(rid) or abort(404)
    return Response(json.dumps(data["sbom"], indent=2, ensure_ascii=False), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=sbom-{rid}.cdx.json"})


@app.errorhandler(404)
def not_found(_e):
    return render_template("index.html", version=__version__,
                           error="Rapport introuvable ou expire (les rapports sont conserves 24 h)."), 404


@app.errorhandler(413)
def too_large(_e):
    return render_template("index.html", version=__version__,
                           error="Fichier trop volumineux (limite 25 Mo). Envoyez plutot le lien du depot."), 413


def main():
    port = int(os.environ.get("PORT", "8080"))
    print(f"Cyber Shield 253 - interface web : http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
