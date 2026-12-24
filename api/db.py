#!/usr/bin/env python3
"""
api/db.py: Unified Database Adapter for Signet (Turso libSQL HTTP + Local SQLite Fallback)

When TURSO_DATABASE_URL and TURSO_AUTH_TOKEN are set, queries execute against
Turso's Hrana v2 HTTP Pipeline API (/v2/pipeline) with zero native dependencies.
When unset, falls back cleanly to local SQLite (audit_cache.db).
"""

import os
import re
import json
import sqlite3
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    import httpx
except ImportError:
    httpx = None

DEFAULT_SQLITE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "audit_cache.db")
)

_NAMED_PARAM_RE = re.compile(r":([a-zA-Z_][a-zA-Z0-9_]*)")


def _turso_config() -> Tuple[Optional[str], Optional[str]]:
    url = os.getenv("TURSO_DATABASE_URL", "").strip()
    token = os.getenv("TURSO_AUTH_TOKEN", "").strip()
    if not url or not token:
        return None, None
    if url.startswith("libsql://"):
        url = "https://" + url[len("libsql://"):]
    return url.rstrip("/"), token


def is_turso_enabled() -> bool:
    url, token = _turso_config()
    return bool(url and token)


def _encode_arg(val: Any) -> Dict[str, Any]:
    if val is None:
        return {"type": "null"}
    if isinstance(val, bool):
        return {"type": "integer", "value": str(int(val))}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    if isinstance(val, float):
        return {"type": "float", "value": val}
    return {"type": "text", "value": str(val)}


def _decode_cell(cell: Dict[str, Any]) -> Any:
    ctype = cell.get("type")
    if ctype == "null":
        return None
    if ctype == "integer":
        return int(cell["value"])
    if ctype == "float":
        return float(cell["value"])
    if ctype == "blob":
        return cell.get("base64", "")
    return cell.get("value")


def _normalize_sql_and_params(
    sql: str, params: Optional[Union[Sequence[Any], Dict[str, Any]]]
) -> Tuple[str, List[Dict[str, Any]]]:
    if params is None:
        return sql, []
    if isinstance(params, dict):
        ordered: List[Any] = []

        def _repl(match: re.Match) -> str:
            key = match.group(1)
            if key not in params:
                raise KeyError(f"Missing SQL parameter :{key}")
            ordered.append(params[key])
            return "?"

        new_sql = _NAMED_PARAM_RE.sub(_repl, sql)
        return new_sql, [_encode_arg(v) for v in ordered]
    return sql, [_encode_arg(v) for v in params]


class TursoCursor:
    def __init__(self, conn: "TursoConnection"):
        self._conn = conn
        self._rows: List[Tuple[Any, ...]] = []
        self._idx = 0
        self.rowcount = 0

    def execute(
        self, sql: str, params: Optional[Union[Sequence[Any], Dict[str, Any]]] = None
    ) -> "TursoCursor":
        sql_stripped = sql.strip().upper()
        # Ignore SQLite-only PRAGMA statements on remote Turso HTTP
        if sql_stripped.startswith("PRAGMA "):
            self._rows = []
            self._idx = 0
            return self

        norm_sql, args = _normalize_sql_and_params(sql, params)
        res = self._conn._execute_single(norm_sql, args)
        raw_rows = res.get("rows", [])
        self._rows = [tuple(_decode_cell(c) for c in row) for row in raw_rows]
        self._idx = 0
        self.rowcount = res.get("affected_row_count", len(self._rows))
        return self

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> List[Tuple[Any, ...]]:
        if self._idx >= len(self._rows):
            return []
        rest = self._rows[self._idx :]
        self._idx = len(self._rows)
        return rest


class TursoConnection:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self.token = token
        self._headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        self._client = (
            httpx.Client(headers=self._headers, timeout=15.0)
            if httpx is not None
            else None
        )

    def cursor(self) -> TursoCursor:
        return TursoCursor(self)

    def execute(
        self, sql: str, params: Optional[Union[Sequence[Any], Dict[str, Any]]] = None
    ) -> TursoCursor:
        return self.cursor().execute(sql, params)

    def _execute_single(self, sql: str, args: List[Dict[str, Any]]) -> Dict[str, Any]:
        stmt: Dict[str, Any] = {"sql": sql}
        if args:
            stmt["args"] = args
        payload = {"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}

        if self._client is not None:
            resp = self._client.post(f"{self.url}/v2/pipeline", json=payload)
            resp.raise_for_status()
            data = resp.json()
        else:
            req = urllib.request.Request(
                f"{self.url}/v2/pipeline",
                data=json.dumps(payload).encode("utf-8"),
                headers=self._headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                data = json.loads(r.read().decode("utf-8"))

        results = data.get("results", [])
        if not results:
            return {}
        first = results[0]
        if first.get("type") == "error":
            err = first.get("error", {})
            raise RuntimeError(f"Turso SQL error: {err.get('message', first)}")
        return first.get("response", {}).get("result", {})

    def commit(self) -> None:
        # Each HTTP pipeline execute autocommits
        pass

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None


def get_db(
    db_path: Optional[str] = None, readonly: bool = False
) -> Union[TursoConnection, sqlite3.Connection]:
    """Returns a TursoConnection if configured, otherwise a local sqlite3.Connection."""
    url, token = _turso_config()
    if url and token:
        return TursoConnection(url, token)

    path = db_path or DEFAULT_SQLITE_PATH
    if readonly:
        if not os.path.exists(path):
            raise FileNotFoundError(f"SQLite database not found: {path}")
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    else:
        conn = sqlite3.connect(path)
    conn.execute("PRAGMA busy_timeout = 3000;")
    return conn


def db_available(db_path: Optional[str] = None) -> bool:
    if is_turso_enabled():
        return True
    return os.path.exists(db_path or DEFAULT_SQLITE_PATH)


SCHEMA_DDL: List[str] = [
    """CREATE TABLE IF NOT EXISTS token_queue (
        address TEXT PRIMARY KEY,
        symbol TEXT,
        market_cap_usd REAL,
        liquidity_usd REAL,
        source TEXT,
        discovered_at TEXT,
        status TEXT DEFAULT 'PENDING'
    )""",
    """CREATE TABLE IF NOT EXISTS api_budget (
        date_str TEXT PRIMARY KEY,
        request_count INTEGER DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS source_cache (
        address TEXT,
        block_number INTEGER DEFAULT 0,
        source_hash TEXT,
        raw_json TEXT,
        PRIMARY KEY (address, block_number)
    )""",
    """CREATE TABLE IF NOT EXISTS ingest_state (
        key TEXT PRIMARY KEY,
        value INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS discovered_pairs (
        pair_address TEXT PRIMARY KEY,
        pair_index INTEGER,
        token0 TEXT,
        token1 TEXT,
        target_token TEXT,
        discovered_at TEXT,
        quote_symbol TEXT,
        is_canonical INTEGER DEFAULT 1,
        confirmation_block INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS ingest_telemetry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        pairs_discovered INTEGER,
        canonical_ratio REAL,
        tier2_evaluated INTEGER,
        tier2_triggered INTEGER,
        tier2_trigger_rate REAL,
        hourly_discovery_rate REAL
    )""",
    """CREATE TABLE IF NOT EXISTS api_keys (
        key TEXT PRIMARY KEY,
        tier TEXT NOT NULL DEFAULT 'sandbox',
        label TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        expires_at TEXT,
        requests_total INTEGER NOT NULL DEFAULT 0,
        last_used_at TEXT,
        created_at TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS scan_cache (
        address TEXT PRIMARY KEY,
        report_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_discovered_pairs_feed ON discovered_pairs (is_canonical, pair_index DESC)",
    "CREATE INDEX IF NOT EXISTS idx_discovered_pairs_idx ON discovered_pairs (pair_index DESC)",
]


def ensure_schema(conn: Optional[Union[TursoConnection, sqlite3.Connection]] = None) -> None:
    owns = conn is None
    if conn is None:
        conn = get_db(readonly=False)
    try:
        for ddl in SCHEMA_DDL:
            conn.execute(ddl)
        conn.commit()
    finally:
        if owns:
            conn.close()
