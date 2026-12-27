"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : parsers.py

Detection et lecture des fichiers de dependances d'un projet.

Ecosystemes pris en charge (noms au format OSV) :
  - PyPI      : requirements*.txt, Pipfile.lock, poetry.lock
  - npm       : package-lock.json (v1, v2, v3), package.json (repli)
  - Packagist : composer.lock (PHP / Laravel)
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, asdict
from pathlib import Path

# Dossiers ignores pendant le parcours du projet
IGNORED_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env",
    "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".idea", ".vscode",
}


@dataclass
class Dependency:
    name: str
    version: str | None      # None si la version n'est pas figee
    ecosystem: str            # "PyPI", "npm", "Packagist"
    source_file: str          # chemin relatif du fichier lu
    direct: bool = True       # dependance directe ou transitive
    pinned: bool = True       # version exacte connue

    def key(self) -> tuple:
        return (self.ecosystem, self.name.lower(), self.version)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- utilitaires

def normalize_pypi_name(name: str) -> str:
    """Normalisation PEP 503 : 'Django_REST.framework' -> 'django-rest-framework'."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


# ------------------------------------------------------------------- PyPI

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)"   # nom du paquet
    r"(\[[^\]]*\])?"                      # extras eventuels [security]
    r"\s*(==|===|>=|<=|~=|!=|>|<)?\s*"    # operateur
    r"([A-Za-z0-9.*+!_-]+)?"              # version
)


def parse_requirements(path: Path, root: Path, _seen: set | None = None) -> list[Dependency]:
    """Lit un requirements.txt, y compris les inclusions '-r autre.txt'."""
    seen = _seen if _seen is not None else set()
    real = path.resolve()
    if real in seen:          # evite les boucles d'inclusion
        return []
    seen.add(real)

    deps: list[Dependency] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ")):
            included = path.parent / line.split(maxsplit=1)[1].strip()
            if included.is_file():
                deps.extend(parse_requirements(included, root, seen))
            continue
        if line.startswith("-") or "://" in line:
            continue          # options pip, URL git, etc.
        line = line.split(";", 1)[0].strip()   # retire les marqueurs d'environnement
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, _extras, op, version = m.groups()
        pinned = op in ("==", "===") and version is not None and "*" not in version
        deps.append(Dependency(
            name=normalize_pypi_name(name),
            version=version if pinned else None,
            ecosystem="PyPI",
            source_file=_rel(path, root),
            direct=True,
            pinned=pinned,
        ))
    return deps


def parse_pipfile_lock(path: Path, root: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = []
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            version = str(info.get("version", "")).lstrip("=") or None
            deps.append(Dependency(normalize_pypi_name(name), version, "PyPI",
                                   _rel(path, root), True, version is not None))
    return deps


def parse_poetry_lock(path: Path, root: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return [
        Dependency(normalize_pypi_name(p["name"]), p.get("version"), "PyPI",
                   _rel(path, root), False, p.get("version") is not None)
        for p in data.get("package", [])
    ]


def parse_pyproject(path: Path, root: Path) -> list[Dependency]:
    """Repli quand il n'y a pas de poetry.lock : [project] (PEP 621) et [tool.poetry]."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project, poetry = data.get("project", {}), data.get("tool", {}).get("poetry", {})
    lines = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        lines += group
    sections = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    sections += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for section in sections:
        for name, spec in section.items():
            spec = spec.get("version", "") if isinstance(spec, dict) else spec
            exact = re.fullmatch(r"=?=?\s*(\d+(?:\.\d+)+[\w.+-]*)", str(spec).strip())
            if name.lower() != "python":
                lines.append(f"{name}=={exact.group(1)}" if exact else name)
    deps = []
    for line in lines:
        m = _REQ_LINE.match(str(line).split(";", 1)[0])
        if m and "://" not in line:
            name, _extras, op, version = m.groups()
            pinned = op in ("==", "===") and version is not None and "*" not in version and "," not in line
            deps.append(Dependency(normalize_pypi_name(name), version if pinned else None, "PyPI", _rel(path, root), True, pinned))
    return deps


# -------------------------------------------------------------------- npm

def parse_package_lock(path: Path, root: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = []
    root_pkg = data.get("packages", {}).get("", {})
    direct_names = set(root_pkg.get("dependencies", {})) | set(root_pkg.get("devDependencies", {}))

    if "packages" in data:                       # lockfile v2 / v3
        for pkg_path, info in data["packages"].items():
            if not pkg_path or info.get("link"):
                continue
            name = info.get("name") or pkg_path.split("node_modules/")[-1]
            version = info.get("version")
            deps.append(Dependency(name, version, "npm", _rel(path, root),
                                   name in direct_names, version is not None))
    else:                                        # lockfile v1
        def walk(tree: dict, direct: bool):
            for name, info in tree.items():
                version = info.get("version")
                deps.append(Dependency(name, version, "npm", _rel(path, root),
                                       direct, version is not None))
                walk(info.get("dependencies", {}), False)
        walk(data.get("dependencies", {}), True)
    return deps


def parse_package_json(path: Path, root: Path) -> list[Dependency]:
    """Repli quand il n'y a pas de package-lock.json : versions souvent non figees."""
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in data.get(section, {}).items():
            exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+[\w.+-]*)", str(spec).strip())
            deps.append(Dependency(name, exact.group(1) if exact else None, "npm",
                                   _rel(path, root), True, bool(exact)))
    return deps


# --------------------------------------------------------------- Packagist

def parse_composer_lock(path: Path, root: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = []
    for section in ("packages", "packages-dev"):
        for p in data.get(section, []):
            version = str(p.get("version", "")).lstrip("v") or None
            deps.append(Dependency(p["name"], version, "Packagist",
                                   _rel(path, root), False, version is not None))
    return deps


# -------------------------------------------------------------- decouverte

def _parser_for(path: Path):
    name = path.name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements
    return {
        "pipfile.lock": parse_pipfile_lock,
        "poetry.lock": parse_poetry_lock,
        "pyproject.toml": parse_pyproject,
        "package-lock.json": parse_package_lock,
        "package.json": parse_package_json,
        "composer.lock": parse_composer_lock,
    }.get(name)


def discover_manifests(root: Path) -> list[Path]:
    """Trouve les fichiers de dependances, en ignorant node_modules, vendor, venv..."""
    found = []
    for path in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.is_file() and _parser_for(path):
            found.append(path)
    # package.json ignore si un package-lock.json existe dans le meme dossier
    lock_dirs = {p.parent for p in found if p.name == "package-lock.json"}
    poetry_dirs = {p.parent for p in found if p.name.lower() == "poetry.lock"}
    return sorted(p for p in found if not (p.name == "package.json" and p.parent in lock_dirs)
                  and not (p.name == "pyproject.toml" and p.parent in poetry_dirs))


def collect_dependencies(project_dir: str | Path) -> tuple[list[Dependency], list[str]]:
    """Point d'entree du module : renvoie (dependances sans doublons, erreurs)."""
    root = Path(project_dir).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Dossier introuvable : {root}")

    deps: dict[tuple, Dependency] = {}
    errors: list[str] = []
    for manifest in discover_manifests(root):
        try:
            for d in _parser_for(manifest)(manifest, root):
                deps.setdefault(d.key(), d)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, KeyError, UnicodeDecodeError) as exc:
            errors.append(f"{_rel(manifest, root)} : lecture impossible ({exc})")
    return list(deps.values()), errors


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    found, errs = collect_dependencies(target)
    for d in found:
        print(f"[{d.ecosystem:9}] {d.name:35} {d.version or '(non figee)':15} <- {d.source_file}")
    print(f"\n{len(found)} dependance(s) trouvee(s).")
    for e in errs:
        print("ERREUR :", e)
