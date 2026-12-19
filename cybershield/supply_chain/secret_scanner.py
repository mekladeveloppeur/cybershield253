"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : secret_scanner.py

Detection des secrets oublies dans le code : cles API, jetons, mots de passe,
cles privees, chaines de connexion. Les secrets sont masques dans les rapports.
Pour ignorer une ligne volontairement : ajouter le commentaire  cybershield:ignore
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path

from .parsers import IGNORED_DIRS

MAX_FILE_SIZE = 1_000_000   # 1 Mo
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".pyc", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".sqlite", ".db", ".lock", ".svg", ".webp",
}
SKIP_FILES = {"package-lock.json", "yarn.lock", "composer.lock", "poetry.lock", "pipfile.lock"}
PLACEHOLDERS = re.compile(
    r"(example|exemple|changeme|change_me|your[_-]?|xxxx|\*\*\*\*|<.*>|\$\{|\{\{|dummy|placeholder|"
    r"test|fake|sample|redacted|none|null|password$|secret$)", re.I)


@dataclass
class SecretRule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str
    check_entropy: bool = False


RULES = [
    SecretRule("aws-access-key", "Clé d'accès AWS",
               re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), "CRITIQUE"),
    SecretRule("aws-secret-key", "Clé secrète AWS",
               re.compile(r"aws.{0,20}?(?:secret|key).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]", re.I), "CRITIQUE"),
    SecretRule("github-token", "Jeton GitHub",
               re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"), "CRITIQUE"),
    SecretRule("gitlab-token", "Jeton GitLab",
               re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20})\b"), "CRITIQUE"),
    SecretRule("google-api-key", "Clé API Google",
               re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "ELEVEE"),
    SecretRule("slack-token", "Jeton Slack",
               re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"), "ELEVEE"),
    SecretRule("slack-webhook", "Webhook Slack",
               re.compile(r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"), "ELEVEE"),
    SecretRule("stripe-key", "Clé Stripe",
               re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"), "CRITIQUE"),
    SecretRule("openai-key", "Clé API d'IA (OpenAI / Anthropic)",
               re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,})\b"), "ELEVEE"),
    SecretRule("telegram-bot", "Jeton de bot Telegram",
               re.compile(r"\b(\d{8,10}:AA[0-9A-Za-z_\-]{33})\b"), "ELEVEE"),
    SecretRule("private-key", "Clé privée",
               re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"), "CRITIQUE"),
    SecretRule("jwt", "Jeton JWT",
               re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), "MOYENNE"),
    SecretRule("db-url", "Chaîne de connexion avec mot de passe",
               re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/'\"]+:([^@\s'\"]{3,})@[^\s'\"]+)", re.I),
               "ELEVEE"),
    SecretRule("generic-secret", "Mot de passe ou secret en clair",
               re.compile(r"(?i)\b[\w.\-]*(?:password|passwd|pwd|mot_de_passe|secret|api_?key|access_?token|auth_?token|private_?key)[\w.\-]*"
                          r"\s*(?:=|:|=>|:=)\s*['\"]([^'\"\s]{8,})['\"]"),
               "ELEVEE", check_entropy=True),
    SecretRule("env-assignment", "Secret dans un fichier .env",
               re.compile(r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['\"]?([^'\"\s#]{8,})"),
               "ELEVEE", check_entropy=True),
]


@dataclass
class SecretFinding:
    rule_id: str
    name: str
    severity: str
    file: str
    line: int
    masked: str

    def to_dict(self) -> dict:
        return asdict(self)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * min(len(secret) - 6, 20) + secret[-2:]


def _is_text_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXT or path.name.lower() in SKIP_FILES:
        return False
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return False
        with path.open("rb") as fh:
            return b"\x00" not in fh.read(2048)
    except OSError:
        return False


def iter_files(root: Path):
    for path in root.rglob("*"):
        rel_parts = path.relative_to(root).parts
        if any(part in IGNORED_DIRS for part in rel_parts[:-1]):
            continue
        if path.is_file() and not path.is_symlink() and _is_text_file(path):
            yield path


def scan_text(text: str, rel_path: str) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    seen: set[tuple] = set()
    is_env = Path(rel_path).name.startswith(".env") or rel_path.endswith(".env")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "cybershield:ignore" in line or len(line) > 2000:
            continue
        for rule in RULES:
            if rule.id == "env-assignment" and not is_env:
                continue
            for match in rule.pattern.finditer(line):
                secret = match.group(match.lastindex or 0) if rule.id != "db-url" else match.group(2)
                if rule.check_entropy:
                    if PLACEHOLDERS.search(secret) or shannon_entropy(secret) < 3.0:
                        continue
                key = (lineno, secret)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(SecretFinding(rule.id, rule.name, rule.severity, rel_path, lineno, mask(secret)))
    return findings


def scan_secrets(project_dir: str | Path) -> list[SecretFinding]:
    root = Path(project_dir).resolve()
    findings: list[SecretFinding] = []
    for path in iter_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(text, str(path.relative_to(root))))
    order = {"CRITIQUE": 0, "ELEVEE": 1, "MOYENNE": 2, "FAIBLE": 3}
    findings.sort(key=lambda f: (order.get(f.severity, 9), f.file, f.line))
    return findings
