from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

import psycopg2
from psycopg2.extras import RealDictCursor

from app.config import get_settings

logger = logging.getLogger(__name__)

MIGRATION_FILE = Path(__file__).resolve().parent.parent / "migrations" / "001_init.sql"


class AuditRepository:
    """Persists migration audits to PostgreSQL (BranchLah) with in-memory fallback."""

    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = (
            database_url if database_url is not None else get_settings().database_url
        )
        self._memory_store: list[dict[str, Any]] = []
        self._next_id = 1
        self.mode = "postgres" if self.database_url else "memory"

    @contextmanager
    def _connect(self) -> Generator[Any, None, None]:
        conn = psycopg2.connect(self.database_url, connect_timeout=8)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> dict[str, Any]:
        if not self.database_url:
            self.mode = "memory"
            return {"mode": "memory", "connected": False}
        try:
            sql = MIGRATION_FILE.read_text(encoding="utf-8")
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(sql)
            self.mode = "postgres"
            return {"mode": "postgres", "connected": True}
        except Exception as exc:
            logger.warning("PostgreSQL unavailable, falling back to memory: %s", exc)
            self.mode = "memory"
            return {"mode": "memory", "connected": False, "error": str(exc)}

    def save_audit(self, title: str, result: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "postgres" and self.database_url:
            try:
                with self._connect() as conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            INSERT INTO migration_audits (
                                title, sql_input, safe_sql_rewrite, blast_score,
                                risk_level, highest_lock_mode, has_lock_timeout,
                                long_query_sec, qps, peak_blocked_queries,
                                outage_window_sec, summary_json
                            ) VALUES (
                                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb
                            )
                            RETURNING id, created_at
                            """,
                            (
                                title,
                                result["sql_input"],
                                result["safe_sql_rewrite"],
                                result["blast_score"],
                                result["risk_level"],
                                result["highest_lock_mode"],
                                result["has_lock_timeout"],
                                result["simulation"]["long_query_sec"],
                                result["simulation"]["qps"],
                                result["simulation"]["unsafe"]["peak_blocked_queries"],
                                result["simulation"]["unsafe"]["outage_window_sec"],
                                json.dumps(result),
                            ),
                        )
                        row = cur.fetchone()
                        audit_id = row["id"]
                        created_at = row["created_at"].isoformat()

                        for stmt in result["statements"]:
                            cur.execute(
                                """
                                INSERT INTO statement_hazards (
                                    audit_id, statement_index, statement_sql, lock_mode,
                                    severity, hazard_code, title, explanation, safe_alternative
                                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                                """,
                                (
                                    audit_id,
                                    stmt["index"],
                                    stmt["sql"],
                                    stmt["lock_mode"],
                                    stmt["severity"],
                                    stmt["hazard_code"],
                                    stmt["title"],
                                    stmt["explanation"],
                                    stmt["safe_alternative"],
                                ),
                            )
                return {
                    "id": audit_id,
                    "title": title,
                    "created_at": created_at,
                    "storage": "postgres",
                }
            except Exception as exc:
                logger.warning("Failed writing audit to PostgreSQL, using memory: %s", exc)
                self.mode = "memory"

        audit_id = self._next_id
        self._next_id += 1
        created_at = datetime.now(timezone.utc).isoformat()
        record = {
            "id": audit_id,
            "title": title,
            "blast_score": result["blast_score"],
            "risk_level": result["risk_level"],
            "highest_lock_mode": result["highest_lock_mode"],
            "has_lock_timeout": result["has_lock_timeout"],
            "peak_blocked_queries": result["simulation"]["unsafe"]["peak_blocked_queries"],
            "outage_window_sec": result["simulation"]["unsafe"]["outage_window_sec"],
            "sql_input": result["sql_input"],
            "summary_json": result,
            "created_at": created_at,
        }
        self._memory_store.insert(0, record)
        return {
            "id": audit_id,
            "title": title,
            "created_at": created_at,
            "storage": "memory",
        }

    def list_audits(self, limit: int = 12) -> list[dict[str, Any]]:
        if self.mode == "postgres" and self.database_url:
            try:
                with self._connect() as conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            """
                            SELECT id, title, blast_score, risk_level, highest_lock_mode,
                                   has_lock_timeout, peak_blocked_queries, outage_window_sec,
                                   sql_input, created_at
                            FROM migration_audits
                            ORDER BY created_at DESC, id DESC
                            LIMIT %s
                            """,
                            (limit,),
                        )
                        rows = cur.fetchall()
                        return [
                            {
                                **dict(r),
                                "created_at": r["created_at"].isoformat(),
                            }
                            for r in rows
                        ]
            except Exception as exc:
                logger.warning("Failed reading audits from PostgreSQL: %s", exc)
                self.mode = "memory"

        return [
            {
                "id": r["id"],
                "title": r["title"],
                "blast_score": r["blast_score"],
                "risk_level": r["risk_level"],
                "highest_lock_mode": r["highest_lock_mode"],
                "has_lock_timeout": r["has_lock_timeout"],
                "peak_blocked_queries": r["peak_blocked_queries"],
                "outage_window_sec": r["outage_window_sec"],
                "sql_input": r["sql_input"],
                "created_at": r["created_at"],
            }
            for r in self._memory_store[:limit]
        ]

    def get_catalog_stats(self) -> dict[str, Any]:
        if self.mode != "postgres" or not self.database_url:
            return {
                "connected": False,
                "mode": self.mode,
                "tables": [],
            }
        try:
            with self._connect() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        """
                        SELECT
                            c.relname AS table_name,
                            COALESCE(s.n_live_tup, 0) AS live_rows,
                            pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
                            pg_total_relation_size(c.oid) AS total_bytes
                        FROM pg_class c
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
                        WHERE c.relkind = 'r' AND n.nspname = 'public'
                        ORDER BY total_bytes DESC, c.relname ASC
                        LIMIT 20
                        """
                    )
                    tables = [dict(row) for row in cur.fetchall()]
                    cur.execute("SELECT version() AS pg_version, current_database() AS db_name")
                    meta = cur.fetchone()
                    return {
                        "connected": True,
                        "mode": "postgres",
                        "database": meta["db_name"],
                        "version": meta["pg_version"].split(",")[0],
                        "tables": tables,
                    }
        except Exception as exc:
            logger.warning("Catalog stats unavailable: %s", exc)
            return {
                "connected": False,
                "mode": "memory",
                "error": str(exc),
                "tables": [],
            }
