"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : outdated.py

Detection des bibliotheques obsoletes : compare la version utilisee a la derniere
version stable publiee sur PyPI, npm ou Packagist.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from urllib.parse import quote

import requests

from .http import DiskCache, TIMEOUT, make_session
from .parsers import Dependency
from .versions import LooseVersion, is_newer, is_prerelease, major_of


@dataclass
class OutdatedPackage:
    name: str
    ecosystem: str
    current: str
    latest: str
    source_file: str
    major_behind: int

    @property
    def level(self) -> str:
        return "MAJEUR" if self.major_behind > 0 else "MINEUR"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["level"] = self.level
        return d


class RegistryClient:
    def __init__(self, session: requests.Session | None = None, use_cache: bool = True, workers: int = 8):
        self.session = session or make_session()
        self.cache = DiskCache("registry", enabled=use_cache, ttl=12 * 3600)
        self.workers = workers

    def latest_version(self, dep: Dependency) -> str | None:
        key = f"{dep.ecosystem}:{dep.name}"
        cached = self.cache.get(key)
        if cached is not None:
            return cached.get("latest")
        latest = {"PyPI": self._pypi, "npm": self._npm, "Packagist": self._packagist}[dep.ecosystem](dep.name)
        self.cache.set(key, {"latest": latest})
        return latest

    def _pypi(self, name: str) -> str | None:
        resp = self.session.get(f"https://pypi.org/pypi/{quote(name)}/json", timeout=TIMEOUT)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        latest = data["info"]["version"]
        if is_prerelease(latest):
            stable = [v for v, files in data.get("releases", {}).items()
                      if files and not is_prerelease(v)]
            latest = max(stable, key=LooseVersion) if stable else latest
        return latest

    def _npm(self, name: str) -> str | None:
        resp = self.session.get(f"https://registry.npmjs.org/{quote(name, safe='@')}/latest", timeout=TIMEOUT)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json().get("version")

    def _packagist(self, name: str) -> str | None:
        resp = self.session.get(f"https://repo.packagist.org/p2/{name}.json", timeout=TIMEOUT)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        versions = resp.json().get("packages", {}).get(name, [])
        stable = [v["version"].lstrip("v") for v in versions
                  if not is_prerelease(v.get("version", "")) and "dev" not in v.get("version", "")]
        return max(stable, key=LooseVersion) if stable else None

    def scan(self, deps: list[Dependency]) -> tuple[list[OutdatedPackage], list[str]]:
        errors: list[str] = []
        targets = [d for d in deps if d.pinned and d.version and d.ecosystem in ("PyPI", "npm", "Packagist")]
        results: list[OutdatedPackage] = []

        def check(dep: Dependency):
            try:
                latest = self.latest_version(dep)
            except (requests.RequestException, ValueError, KeyError) as exc:
                errors.append(f"Version la plus recente introuvable pour {dep.name} ({dep.ecosystem}) : {exc}")
                return
            if latest and is_newer(latest, dep.version):
                cur_major, new_major = major_of(dep.version), major_of(latest)
                behind = max(0, (new_major or 0) - (cur_major or 0))
                results.append(OutdatedPackage(dep.name, dep.ecosystem, dep.version, latest,
                                               dep.source_file, behind))

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(check, targets))
        results.sort(key=lambda o: (-o.major_behind, o.name))
        return results, errors
