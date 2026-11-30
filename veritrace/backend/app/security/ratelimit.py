"""Sliding-window rate limiter kept in SQLite (WAL), so the limits hold across worker processes and restarts."""
import sqlite3
import time

from .. import config


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(config.base_dir() / "ratelimit.db", timeout=5, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=OFF")
    c.execute("CREATE TABLE IF NOT EXISTS hits (key TEXT NOT NULL, ts REAL NOT NULL)")
    c.execute("CREATE INDEX IF NOT EXISTS hits_key ON hits (key, ts)")
    return c


def hit(key: str, limit: int, window: float = 60.0) -> float:
    """Record one request. Returns 0 if allowed, else the seconds to wait."""
    now = time.time()
    c = _conn()
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM hits WHERE key = ? AND ts <= ?", (key, now - window))
        n, oldest = c.execute("SELECT COUNT(*), MIN(ts) FROM hits WHERE key = ?", (key,)).fetchone()
        if n >= limit:
            c.execute("COMMIT")
            return max(1.0, window - (now - oldest))
        c.execute("INSERT INTO hits (key, ts) VALUES (?, ?)", (key, now))
        c.execute("COMMIT")
        return 0.0
    except sqlite3.OperationalError:
        # if the limiter database is briefly locked, fail closed for this request rather than open
        return 1.0
    finally:
        c.close()


def purge() -> None:
    """Drop entries older than any window in use (called now and then)."""
    c = _conn()
    try:
        c.execute("DELETE FROM hits WHERE ts <= ?", (time.time() - 3600,))
    finally:
        c.close()


def reset() -> None:
    c = _conn()
    try:
        c.execute("DELETE FROM hits")
    finally:
        c.close()
