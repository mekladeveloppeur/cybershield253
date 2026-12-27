"""
Cyber Shield 253 - interface web
Fichier : sources.py

Recuperation securisee du code a auditer :
  - archive ZIP envoyee par l'utilisateur (protection zip-slip, zip-bomb, liens symboliques)
  - fichiers de dependances envoyes un par un
  - depot Git public (GitHub, GitLab, Bitbucket), clone superficiel avec delai maximal
Le code n'est jamais execute : il est seulement lu, puis supprime apres l'audit.
"""

from __future__ import annotations

import lzma
import os
import re
import shutil
import stat
import subprocess
import zipfile
import zlib
from pathlib import Path, PurePosixPath

MAX_UNCOMPRESSED = 150 * 1024 * 1024   # 150 Mo une fois decompresse
MAX_FILES = 20_000
GIT_TIMEOUT = 60                        # secondes
GIT_MAX_SIZE = 200 * 1024 * 1024        # 200 Mo
ALLOWED_MANIFESTS = {
    "requirements.txt", "requirements-dev.txt", "pipfile.lock", "poetry.lock",
    "package-lock.json", "package.json", "composer.lock", "pyproject.toml",
}
REPO_URL = re.compile(
    r"^https://(github\.com|gitlab\.com|bitbucket\.org)/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?/?$"
)


class SourceError(Exception):
    """Erreur affichable a l'utilisateur."""


def _dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def extract_zip(zip_path: Path, dest: Path) -> Path:
    try:
        return _extract_zip(zip_path, dest)
    except SourceError:
        raise
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError, NotImplementedError, ValueError, OSError):
        raise SourceError("Archive illisible : elle est abîmée ou son contenu est anormal.") from None


def _extract_zip(zip_path: Path, dest: Path) -> Path:
    try:
        archive = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        raise SourceError("Le fichier envoyé n'est pas une archive ZIP valide.")
    with archive:
        members = archive.infolist()
        if any(m.flag_bits & 1 for m in members):
            raise SourceError("Archive protégée par un mot de passe : son contenu ne peut pas être vérifié.")
        if len(members) > MAX_FILES:
            raise SourceError(f"Archive trop volumineuse (plus de {MAX_FILES} fichiers).")
        if sum(m.file_size for m in members) > MAX_UNCOMPRESSED:
            raise SourceError("Archive trop volumineuse une fois décompressée (limite 150 Mo).")
        dest_resolved = dest.resolve()
        for m in members:
            name = PurePosixPath(m.filename.replace("\\", "/"))
            if name.is_absolute() or ".." in name.parts:
                raise SourceError("Archive refusée : chemin de fichier dangereux détecté.")
            mode = (m.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                continue                                 # liens symboliques ignores
            target = (dest / name).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise SourceError("Archive refusée : chemin de fichier dangereux détecté.")
            if m.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(m) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, length=1024 * 1024)
    # si l'archive contient un seul dossier racine, on audite ce dossier
    entries = [p for p in dest.iterdir() if not p.name.startswith("__MACOSX")]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest


def save_manifests(files, dest: Path) -> Path:
    saved = 0
    for storage in files:
        name = Path(storage.name or "").name
        lower = name.lower()
        if lower in ALLOWED_MANIFESTS:
            target = lower if lower != "pipfile.lock" else "Pipfile.lock"
        elif "requirements" in lower and lower.endswith(".txt"):
            target = f"requirements-{saved + 1}.txt"     # nom normalise, quel que soit le nom envoye
        else:
            continue
        with open(dest / target, "wb") as sortie:
            shutil.copyfileobj(storage, sortie)
        saved += 1
    if not saved:
        raise SourceError("Aucun fichier de dépendances reconnu (requirements.txt, package-lock.json, "
                          "composer.lock, poetry.lock, Pipfile.lock, pyproject.toml, package.json).")
    return dest


def clone_repo(url: str, dest: Path) -> tuple[Path, str]:
    url = url.strip()
    m = REPO_URL.match(url)
    if not m:
        raise SourceError("Adresse non acceptée. Exemple attendu : https://github.com/proprietaire/depot")
    host, owner, repo = m.groups()
    if owner.startswith(("-", ".")) or repo.startswith(("-", ".")):
        raise SourceError("Adresse non acceptée. Exemple attendu : https://github.com/proprietaire/depot")
    clean_url = f"https://{host}/{owner}/{repo}.git"
    target = dest / repo
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_ASKPASS": "true"}
    try:
        subprocess.run(
            ["git", "-c", "core.symlinks=false", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
             "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet", "--", clean_url, str(target)],
            check=True, timeout=GIT_TIMEOUT, env=env, capture_output=True,
        )
    except subprocess.TimeoutExpired:
        raise SourceError("Le dépôt est trop long à télécharger (plus de 60 secondes).")
    except subprocess.CalledProcessError:
        raise SourceError("Dépôt introuvable ou privé. Seuls les dépôts publics peuvent être audités en ligne.")
    shutil.rmtree(target / ".git", ignore_errors=True)
    if _dir_size(target) > GIT_MAX_SIZE:
        raise SourceError("Dépôt trop volumineux pour l'audit en ligne (limite 200 Mo).")
    return target, f"{owner}/{repo}"
