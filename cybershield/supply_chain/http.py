"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : http.py

Session HTTP partagee (relances automatiques, delai maximal) et cache disque.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from cybershield import __version__

TIMEOUT = 20
CACHE_DIR = Path(os.environ.get("CYBERSHIELD_CACHE", Path.home() / ".cache" / "cybershield253"))
CACHE_TTL = 24 * 3600   # 24 heures


def make_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(total=3, backoff_factor=0.8,
                  status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=("GET", "POST"))
    adapter = HTTPAdapter(max_retries=retry, pool_maxsize=16)
    session.mount("https://", adapter)
    session.headers["User-Agent"] = f"CyberShield253/{__version__} (+supply-chain-audit)"
    return session


class DiskCache:
    """Petit cache JSON sur disque, pour eviter de reinterroger les API a chaque scan."""

    def __init__(self, namespace: str, enabled: bool = True, ttl: int = CACHE_TTL):
        self.dir = CACHE_DIR / namespace
        self.enabled = enabled
        self.ttl = ttl
        if enabled:
            try:
                self.dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                self.enabled = False

    def _path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")

    def get(self, key: str):
        if not self.enabled:
            return None
        path = self._path(key)
        try:
            if time.time() - path.stat().st_mtime > self.ttl:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def set(self, key: str, value) -> None:
        if not self.enabled:
            return
        try:
            self._path(key).write_text(json.dumps(value), encoding="utf-8")
        except OSError:
            pass
