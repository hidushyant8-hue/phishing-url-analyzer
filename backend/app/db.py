"""SQLite persistence layer for PhishGuard scan history and telemetry stats."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import aiosqlite

from app.schemas import HistoryItem, ScanReport, StatsResponse

logger = logging.getLogger(__name__)

CREATE_SCANS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    hostname TEXT NOT NULL,
    safety_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    phishing_probability REAL NOT NULL,
    cache_hit INTEGER NOT NULL,
    scan_time_ms REAL NOT NULL,
    scanned_at TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_url_hash ON scans(url_hash);
"""


class DatabaseService:
    """Async SQLite repository backed by aiosqlite."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        path = Path(self._db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(CREATE_SCANS_TABLE_SQL)
        await self._conn.commit()
        logger.info("SQLite database ready at %s", path)

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def save_scan(self, report: ScanReport) -> None:
        if self._conn is None:
            return
        await self._conn.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id, url, normalized_url, url_hash, hostname,
                safety_score, verdict, phishing_probability,
                cache_hit, scan_time_ms, scanned_at, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.scan_id,
                report.url,
                report.normalized_url,
                report.url_hash,
                report.hostname,
                report.safety_score,
                report.verdict,
                report.ml.phishing_probability,
                1 if report.cache_hit else 0,
                report.scan_time_ms,
                report.scanned_at,
                report.model_dump_json(),
            ),
        )
        await self._conn.commit()

    async def get_history(self, limit: int = 20) -> list[HistoryItem]:
        if self._conn is None:
            return []
        safe_limit = max(1, min(limit, 100))
        cursor = await self._conn.execute(
            """
            SELECT scan_id, url, normalized_url, hostname, safety_score,
                   verdict, phishing_probability, cache_hit, scan_time_ms,
                   scanned_at, report_json
            FROM scans
            ORDER BY scanned_at DESC
            LIMIT ?
            """,
            (safe_limit,),
        )
        rows = await cursor.fetchall()
        items: list[HistoryItem] = []
        for row in rows:
            report_obj: ScanReport | None = None
            try:
                report_obj = ScanReport.model_validate(json.loads(row["report_json"]))
            except Exception:
                report_obj = None

            items.append(
                HistoryItem(
                    scan_id=row["scan_id"],
                    url=row["url"],
                    normalized_url=row["normalized_url"],
                    hostname=row["hostname"],
                    safety_score=int(row["safety_score"]),
                    verdict=row["verdict"],
                    phishing_probability=float(row["phishing_probability"]),
                    cache_hit=bool(row["cache_hit"]),
                    scan_time_ms=float(row["scan_time_ms"]),
                    scanned_at=row["scanned_at"],
                    report=report_obj,
                )
            )
        return items

    async def get_stats(self) -> StatsResponse:
        if self._conn is None:
            return StatsResponse(
                total_scanned=0,
                safe_count=0,
                suspicious_count=0,
                malicious_count=0,
                cache_hits=0,
                cache_hit_rate=0.0,
                avg_scan_time_ms=0.0,
            )

        cursor = await self._conn.execute(
            """
            SELECT
                COUNT(*) AS total_scanned,
                COALESCE(SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_count,
                COALESCE(SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END), 0) AS suspicious_count,
                COALESCE(SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END), 0) AS malicious_count,
                COALESCE(SUM(cache_hit), 0) AS cache_hits,
                COALESCE(AVG(scan_time_ms), 0.0) AS avg_scan_time_ms
            FROM scans
            """
        )
        row = await cursor.fetchone()
        total = int(row["total_scanned"]) if row else 0
        cache_hits = int(row["cache_hits"]) if row else 0
        hit_rate = round((cache_hits / total) * 100.0, 1) if total > 0 else 0.0

        return StatsResponse(
            total_scanned=total,
            safe_count=int(row["safe_count"]) if row else 0,
            suspicious_count=int(row["suspicious_count"]) if row else 0,
            malicious_count=int(row["malicious_count"]) if row else 0,
            cache_hits=cache_hits,
            cache_hit_rate=hit_rate,
            avg_scan_time_ms=round(float(row["avg_scan_time_ms"]), 1) if row else 0.0,
        )
