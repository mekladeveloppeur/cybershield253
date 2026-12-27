"""
Cyber Shield 253 - Module Donnees de carte
Fichier : db_watch.py

Surveillance des journaux d'une base pour reperer la sortie de donnees :
  EXPORT               mysqldump, pg_dump, COPY ... TO, SELECT ... INTO OUTFILE
  LECTURE_MASSIVE      une requete qui renvoie beaucoup de lignes d'une table sensible
  LECTURE_FRACTIONNEE  beaucoup de petites lectures qui, additionnees, depassent le seuil
La gravite passe a CRITIQUE pendant la nuit.

Journaux lus :
  MySQL / MariaDB   slow log avec long_query_time = 0
  PostgreSQL        pgaudit avec pgaudit.log_rows = on et
                    log_line_prefix = '%m [%p] user=%u,db=%d,app=%a,client=%h '
"""

from __future__ import annotations

import csv
import json
import os
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from .detector import detect, redact

DEFAULT_TABLES = "carte,card,paiement,payment,transaction"
DEFAULT_ROWS, DEFAULT_NIGHT, DEFAULT_ZONE = 1000, "20:00-06:00", "Africa/Djibouti"
WINDOW = timedelta(minutes=10)
MERGE = timedelta(minutes=5)
LABELS = {"EXPORT": "Export de données sensibles", "LECTURE_MASSIVE": "Lecture massive",
          "LECTURE_FRACTIONNEE": "Lecture massive en plusieurs fois"}

MYSQL_USER = re.compile(r"# User@Host:\s*(\S*?)\[(.*?)\]\s*@\s*(\S*)\s*\[(.*?)\]")
MYSQL_ROWS = re.compile(r"Rows_sent:\s*(\d+)")
PG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)? (\S+) \[\d+\] "
                     r"user=(.*?),db=(.*?),app=(.*?),client=(\S*) LOG:  AUDIT: (.*)$", re.S)
PG_START = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d")
NAME = r"[`\"]?[\w$]+[`\"]?"
TABLE_RE = re.compile(rf"\b(?:from|join|copy|table)\s+(?:only\s+)?({NAME}(?:\s*\.\s*{NAME}){{0,2}})", re.I)
EXPORT_RE = re.compile(r"/\*!40001 SQL_NO_CACHE \*/|\binto\s+(?:outfile|dumpfile)\b|"
                       r"^\s*copy\b.*\bto\s+(?:stdout|program|\?)", re.I | re.S)
STRING_RE = re.compile(r"'(?:[^'\\]|\\.|'')*(?:'|$)", re.S)


@dataclass
class Query:
    when: datetime
    user: str
    client: str
    database: str
    app: str
    sql: str
    rows: int


@dataclass
class Alert:
    kind: str
    severity: str
    when: datetime
    user: str
    client: str
    database: str
    tables: list[str]
    rows: int
    night: bool
    query: str

    def to_event(self) -> dict:
        return {"module": "surveillance_base", "type": self.kind, "constat": LABELS[self.kind],
                "gravite": self.severity, "utilisateur": self.user, "client": self.client, "base": self.database,
                "tables": ",".join(self.tables), "lignes": self.rows, "heure_locale": self.when.isoformat(),
                "nuit": "oui" if self.night else "non", "requete": self.query}


@dataclass
class Hours:
    start: time
    end: time

    @classmethod
    def parse(cls, text: str) -> "Hours":
        m = re.fullmatch(r"(\d{1,2}):(\d\d)-(\d{1,2}):(\d\d)", text.strip())
        try:
            a, b, c, d = map(int, m.groups())
            return cls(time(a, b), time(c, d))
        except (AttributeError, ValueError):
            raise ValueError(f"plage horaire attendue sous la forme 20:00-06:00 : {text}") from None

    def contains(self, moment: datetime) -> bool:
        now = moment.time()
        return self.start <= now < self.end if self.start <= self.end else now >= self.start or now < self.end


@dataclass
class PlannedBackup:
    """Sauvegarde prevue : compte, machine et horaire doivent TOUS correspondre."""
    user: str
    client: str
    hours: Hours

    @classmethod
    def parse(cls, text: str) -> "PlannedBackup":
        m = re.fullmatch(r"([^@=]+)@([^=]+)=(.+)", text.strip())
        if not m:
            raise ValueError(f"exception attendue sous la forme compte@machine=01:00-03:00 : {text}")
        return cls(m[1], m[2], Hours.parse(m[3]))

    def matches(self, q: Query) -> bool:
        return q.user == self.user and q.client == self.client and self.hours.contains(q.when)


@dataclass
class WatchResult:
    alerts: list[Alert] = field(default_factory=list)
    queries: int = 0
    allowed: int = 0
    without_rows: int = 0


def parse_mysql(lines, zone):
    entry: dict | None = None

    def finish():
        if entry and entry["sql"] and entry["when"]:
            sql = "\n".join(entry["sql"]).strip()
            return Query(entry["when"], entry["user"], entry["client"], entry["db"], "", sql, entry["rows"])
        return None

    for line in lines:
        line = line.rstrip("\r\n")
        if line.startswith("# User@Host:") or line.startswith("# Time:"):
            done = finish()
            if done:
                yield done
            entry = None
            m = MYSQL_USER.match(line)
            if m:
                entry = {"user": m[1] or m[2], "client": m[4] or m[3], "db": "", "rows": -1, "when": None, "sql": []}
        elif entry is None:
            continue
        elif not entry["sql"] and line.startswith("# "):
            m = MYSQL_ROWS.search(line)
            if m:
                entry["rows"] = int(m[1])
            m = re.search(r"Schema: (\S+)", line)
            if m and not m[1].startswith("QC_hit"):
                entry["db"] = m[1]
        elif not entry["sql"] and (m := re.match(r"SET timestamp=(\d+)", line)):
            entry["when"] = datetime.fromtimestamp(int(m[1]), zone)
        elif not entry["sql"] and (m := re.match(r"use (.+);$", line, re.I)):
            entry["db"] = m[1].strip("`")
        else:
            entry["sql"].append(line)
    done = finish()
    if done:
        yield done


def _pg_time(stamp: str, name: str, zone) -> datetime:
    moment = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    if name in ("UTC", "GMT", "Z"):
        return moment.replace(tzinfo=timezone.utc).astimezone(zone)
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)?", name)
    if m:
        delta = timedelta(hours=int(m[2]), minutes=int(m[3] or 0)) * (1 if m[1] == "+" else -1)
        return moment.replace(tzinfo=timezone(delta)).astimezone(zone)
    return moment.replace(tzinfo=zone)


def parse_postgres(lines, zone):
    def convert(text):
        m = PG_LINE.match(text)
        if not m:
            return None
        try:
            fields = next(csv.reader([m[7].replace("\n", " ")], strict=False))
        except (csv.Error, StopIteration):
            return None
        if len(fields) < 9:
            return None
        rows = int(fields[-1]) if len(fields) > 9 and fields[-1].strip().isdigit() else -1
        if fields[4] == "COPY":   # pgaudit annonce 0 ligne pour COPY : le vrai nombre est inconnu
            rows = -1
        return Query(_pg_time(m[1], m[2], zone), m[3], m[6], m[4], m[5], fields[7], rows)

    buffer = ""
    for line in lines:
        if PG_START.match(line):
            query = convert(buffer.rstrip("\r\n")) if buffer else None
            if query:
                yield query
            buffer = line
        elif buffer:
            buffer += line
    query = convert(buffer.rstrip("\r\n")) if buffer else None
    if query:
        yield query


def clean_sql(sql: str, mysql: bool) -> str:
    """Requete sans aucune valeur : une condition WHERE peut contenir un numero de carte."""
    text = STRING_RE.sub("?", sql)
    if mysql:
        text = re.sub(r'"(?:[^"\\]|\\.)*(?:"|$)', "?", text)
    text = re.sub(r"\b\d[\d .-]*\d\b|\b\d\b", "?", re.sub(r"\s+", " ", text)).strip()
    return redact(text, detect(text, allow_ignore=False))[:200]


def sensitive_tables(sql: str, words: list[str]) -> list[str]:
    text = re.sub(r"--[^\n]*|/\*.*?\*/", " ", STRING_RE.sub("?", sql), flags=re.S)
    found = []
    for m in TABLE_RE.finditer(text):
        table = re.sub(r"[`\"\s]", "", m[1]).split(".")[-1]
        if table not in found and not table.endswith("_seq") and any(w == "*" or w in table.lower() for w in words):
            found.append(table)
    return found


def watch(queries, zone, tables=DEFAULT_TABLES, max_rows=DEFAULT_ROWS, night=DEFAULT_NIGHT,
          allowed=(), mysql=True) -> WatchResult:
    words = [w.strip().lower() for w in tables.split(",") if w.strip()]
    hours, exceptions = Hours.parse(night), [PlannedBackup.parse(a) for a in allowed]
    result, recent, exports = WatchResult(), {}, {}

    for q in queries:
        result.queries += 1
        names = sensitive_tables(q.sql, words)
        if not names:
            continue
        plain = STRING_RE.sub("?", q.sql)
        export = bool(EXPORT_RE.search(plain)) or q.app in ("pg_dump", "pg_dumpall")
        if q.rows < 0 and not export:
            result.without_rows += 1
        if any(e.matches(q) for e in exceptions):
            result.allowed += 1
            continue
        dark = hours.contains(q.when)
        who = (q.user, q.client, q.database)
        kind, rows = "", max(q.rows, 0)
        if export:
            previous = exports.get(who)
            if previous and q.when - previous.when <= MERGE:   # une sauvegarde = une seule alerte
                previous.tables += [n for n in names if n not in previous.tables]
                previous.rows += rows
                continue
            kind = "EXPORT"
        elif rows >= max_rows:
            kind = "LECTURE_MASSIVE"
        elif rows:
            window = recent.setdefault(who, deque())
            window.append((q.when, rows, names))
            while q.when - window[0][0] > WINDOW:
                window.popleft()
            if sum(r for _, r, _ in window) >= max_rows:
                kind, rows = "LECTURE_FRACTIONNEE", sum(r for _, r, _ in window)
                names = sorted({n for _, _, group in window for n in group})
                window.clear()
        if kind:
            alert = Alert(kind, "CRITIQUE" if dark else "ELEVEE", q.when, q.user, q.client, q.database,
                          list(names), rows, dark, clean_sql(q.sql, mysql))
            result.alerts.append(alert)
            if kind == "EXPORT":
                exports[who] = alert
    return result


def read_new_lines(path: Path, state_file: Path | None) -> tuple[list[str], dict]:
    """Lit la suite du journal depuis le dernier passage. Repart de zero apres une rotation."""
    state = {}
    if state_file and state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}
    key, info = str(path.resolve()), path.stat()
    seen = state.get(key, {})
    offset = seen.get("offset", 0) if seen.get("inode") == info.st_ino else 0
    if offset > info.st_size:
        offset = 0
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read()
    data = data[:data.rfind(b"\n") + 1]   # une ligne en cours d'ecriture sera lue au prochain passage
    state[key] = {"inode": info.st_ino, "offset": offset + len(data)}
    return data.decode("utf-8", "replace").splitlines(keepends=True), state


def save_state(state_file: Path, state: dict) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    temp = state_file.with_suffix(state_file.suffix + ".tmp")
    temp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(temp, state_file)


def guess_format(lines: list[str]) -> str:
    for line in lines:
        if line.startswith("# User@Host:"):
            return "mysql"
        if " LOG:  AUDIT: " in line:
            return "postgresql"
    return ""


def watch_log(path: str | Path, kind="auto", zone=DEFAULT_ZONE, state_file: str | Path | None = None,
              **options) -> tuple[WatchResult, dict]:
    lines, state = read_new_lines(Path(path), Path(state_file) if state_file else None)
    try:
        tz = ZoneInfo(zone)
    except Exception:
        raise ValueError(f"fuseau horaire inconnu : {zone}") from None
    kind = guess_format(lines) if kind == "auto" else kind
    parser = parse_mysql if kind == "mysql" else parse_postgres
    return watch(parser(lines, tz) if kind else [], tz, mysql=kind == "mysql", **options), state


def append_alerts(result: WatchResult, path: str | Path) -> int:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with target.open("a", encoding="utf-8") as fh:
        for alert in result.alerts:
            fh.write(json.dumps({"timestamp": now, "cybershield": alert.to_event()}, ensure_ascii=False) + "\n")
    return len(result.alerts)
