from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

# Official PostgreSQL table-level lock modes ordered by restrictiveness
LOCK_MODES = [
    "ACCESS SHARE",
    "ROW SHARE",
    "ROW EXCLUSIVE",
    "SHARE UPDATE EXCLUSIVE",
    "SHARE",
    "SHARE ROW EXCLUSIVE",
    "EXCLUSIVE",
    "ACCESS EXCLUSIVE",
]

LOCK_RANK = {mode: idx for idx, mode in enumerate(LOCK_MODES)}

# Symmetric conflict matrix from PostgreSQL documentation (Table 13.2)
LOCK_CONFLICTS: dict[str, set[str]] = {
    "ACCESS SHARE": {"ACCESS EXCLUSIVE"},
    "ROW SHARE": {"EXCLUSIVE", "ACCESS EXCLUSIVE"},
    "ROW EXCLUSIVE": {
        "SHARE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE",
    },
    "SHARE UPDATE EXCLUSIVE": {
        "SHARE UPDATE EXCLUSIVE",
        "SHARE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE",
    },
    "SHARE": {
        "ROW EXCLUSIVE",
        "SHARE UPDATE EXCLUSIVE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE",
    },
    "SHARE ROW EXCLUSIVE": {
        "ROW EXCLUSIVE",
        "SHARE UPDATE EXCLUSIVE",
        "SHARE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE",
    },
    "EXCLUSIVE": {
        "ROW SHARE",
        "ROW EXCLUSIVE",
        "SHARE UPDATE EXCLUSIVE",
        "SHARE",
        "SHARE ROW EXCLUSIVE",
        "EXCLUSIVE",
        "ACCESS EXCLUSIVE",
    },
    "ACCESS EXCLUSIVE": set(LOCK_MODES),
}

PRESET_MIGRATIONS: list[dict[str, Any]] = [
    {
        "id": "index-and-type-rewrite",
        "label": "Index + column type change",
        "title": "Orders index & amount precision upgrade",
        "long_query_sec": 5.0,
        "qps": 85,
        "sql": (
            "CREATE INDEX idx_orders_customer_status ON orders (customer_id, status);\n"
            "ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(14, 4);\n"
            "ALTER TABLE orders ADD CONSTRAINT chk_orders_positive CHECK (amount >= 0);"
        ),
    },
    {
        "id": "not-null-and-fk",
        "label": "NOT NULL + foreign key",
        "title": "Invoices strict tenant enforcement",
        "long_query_sec": 4.2,
        "qps": 60,
        "sql": (
            "ALTER TABLE invoices ALTER COLUMN tenant_id SET NOT NULL;\n"
            "ALTER TABLE invoices ADD CONSTRAINT fk_invoices_tenant "
            "FOREIGN KEY (tenant_id) REFERENCES tenants(id);"
        ),
    },
    {
        "id": "volatile-default-column",
        "label": "Volatile default + drop",
        "title": "Users tracking token backfill & cleanup",
        "long_query_sec": 6.0,
        "qps": 110,
        "sql": (
            "ALTER TABLE users ADD COLUMN trace_token UUID NOT NULL DEFAULT gen_random_uuid();\n"
            "ALTER TABLE users DROP COLUMN legacy_referral_code;\n"
            "DROP INDEX idx_users_legacy_referral;"
        ),
    },
    {
        "id": "safe-zero-downtime",
        "label": "Zero-downtime safe pattern",
        "title": "Zero-downtime concurrent index & validated check",
        "long_query_sec": 4.5,
        "qps": 75,
        "sql": (
            "SET lock_timeout = '2s';\n"
            "SET statement_timeout = '30s';\n"
            "CREATE INDEX CONCURRENTLY idx_orders_created_at ON orders (created_at DESC);\n"
            "ALTER TABLE orders ADD CONSTRAINT chk_orders_positive CHECK (amount >= 0) NOT VALID;\n"
            "ALTER TABLE orders VALIDATE CONSTRAINT chk_orders_positive;"
        ),
    },
]


@dataclass
class StatementFinding:
    index: int
    sql: str
    operation: str
    target_table: str
    lock_mode: str
    blocks_reads: bool
    blocks_writes: bool
    table_rewrite: bool
    estimated_ddl_ms: int
    severity: str
    hazard_code: str
    title: str
    explanation: str
    safe_alternative: str


def locks_conflict(mode_a: str, mode_b: str) -> bool:
    return mode_b in LOCK_CONFLICTS.get(mode_a, set())


def split_sql_statements(raw_sql: str) -> list[str]:
    """Split SQL into individual statements while respecting quotes and comments."""
    statements: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False
    i = 0
    length = len(raw_sql)

    while i < length:
        ch = raw_sql[i]
        nxt = raw_sql[i + 1] if i + 1 < length else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                buf.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                buf.append(" ")
                i += 2
            else:
                i += 1
            continue

        if not in_single and not in_double:
            if ch == "-" and nxt == "-":
                in_line_comment = True
                i += 2
                continue
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue

        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue

        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if ch == ";" and not in_single and not in_double:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def _normalize(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


def _extract_table(norm: str) -> str:
    patterns = [
        r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)",
        r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[a-zA-Z0-9_.\"]*\s*ON\s+(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)",
        r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)",
        r"\bTRUNCATE\s+(?:TABLE\s+)?([a-zA-Z0-9_.\"]+)",
        r"\bVACUUM\s+(?:FULL\s+)?([a-zA-Z0-9_.\"]+)",
        r"\bCLUSTER\s+([a-zA-Z0-9_.\"]+)",
    ]
    for pat in patterns:
        match = re.search(pat, norm, re.IGNORECASE)
        if match:
            return match.group(1).strip('"')
    return "session"


def _analyze_statement(idx: int, raw_stmt: str) -> StatementFinding:
    norm = _normalize(raw_stmt)
    upper = norm.upper()
    table = _extract_table(norm)

    # SET lock_timeout / statement_timeout
    if upper.startswith("SET "):
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="SET_CONFIG",
            target_table="session",
            lock_mode="ACCESS SHARE",
            blocks_reads=False,
            blocks_writes=False,
            table_rewrite=False,
            estimated_ddl_ms=2,
            severity="safe",
            hazard_code="SESSION_GUARD",
            title="Session guard configured",
            explanation="Configures session-level timeout or parameter without taking table locks.",
            safe_alternative=norm + ";",
        )

    # CREATE INDEX
    if re.match(r"^CREATE\s+(?:UNIQUE\s+)?INDEX\b", upper):
        if "CONCURRENTLY" in upper:
            return StatementFinding(
                index=idx,
                sql=norm + ";",
                operation="CREATE_INDEX_CONCURRENTLY",
                target_table=table,
                lock_mode="SHARE UPDATE EXCLUSIVE",
                blocks_reads=False,
                blocks_writes=False,
                table_rewrite=False,
                estimated_ddl_ms=900,
                severity="safe",
                hazard_code="SAFE_CONCURRENT_INDEX",
                title="Non-blocking concurrent index build",
                explanation="Acquires SHARE UPDATE EXCLUSIVE, allowing concurrent SELECT, INSERT, UPDATE, and DELETE.",
                safe_alternative=norm + ";",
            )
        rewritten = re.sub(
            r"^(CREATE\s+(?:UNIQUE\s+)?INDEX)\s+",
            r"\1 CONCURRENTLY ",
            norm,
            flags=re.IGNORECASE,
        )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="CREATE_INDEX",
            target_table=table,
            lock_mode="SHARE",
            blocks_reads=False,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=2400,
            severity="high",
            hazard_code="INDEX_BLOCKS_WRITES",
            title="Blocking index build halts all writes",
            explanation=(
                "CREATE INDEX without CONCURRENTLY acquires a SHARE lock for the entire build duration, "
                "blocking all INSERT, UPDATE, and DELETE queries on the table."
            ),
            safe_alternative=rewritten + ";",
        )

    # DROP INDEX
    if re.match(r"^DROP\s+INDEX\b", upper):
        if "CONCURRENTLY" in upper:
            return StatementFinding(
                index=idx,
                sql=norm + ";",
                operation="DROP_INDEX_CONCURRENTLY",
                target_table=table,
                lock_mode="SHARE UPDATE EXCLUSIVE",
                blocks_reads=False,
                blocks_writes=False,
                table_rewrite=False,
                estimated_ddl_ms=150,
                severity="safe",
                hazard_code="SAFE_DROP_INDEX",
                title="Non-blocking concurrent index drop",
                explanation="Drops the index using SHARE UPDATE EXCLUSIVE without blocking normal reads or writes.",
                safe_alternative=norm + ";",
            )
        rewritten = re.sub(
            r"^(DROP\s+INDEX)\s+",
            r"\1 CONCURRENTLY ",
            norm,
            flags=re.IGNORECASE,
        )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="DROP_INDEX",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=250,
            severity="high",
            hazard_code="DROP_INDEX_EXCLUSIVE",
            title="DROP INDEX takes ACCESS EXCLUSIVE lock",
            explanation=(
                "Dropping an index without CONCURRENTLY takes ACCESS EXCLUSIVE on the parent table, "
                "creating a FIFO lock queue hazard behind any long-running read."
            ),
            safe_alternative=rewritten + ";",
        )

    # VALIDATE CONSTRAINT
    if re.search(r"\bVALIDATE\s+CONSTRAINT\b", upper):
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="VALIDATE_CONSTRAINT",
            target_table=table,
            lock_mode="SHARE UPDATE EXCLUSIVE",
            blocks_reads=False,
            blocks_writes=False,
            table_rewrite=False,
            estimated_ddl_ms=650,
            severity="safe",
            hazard_code="SAFE_VALIDATE",
            title="Online constraint validation",
            explanation="Scans the table under SHARE UPDATE EXCLUSIVE, allowing concurrent reads and writes.",
            safe_alternative=norm + ";",
        )

    # ALTER TABLE ... ALTER COLUMN ... TYPE ...
    if re.search(r"\bALTER\s+TABLE\b.*\bALTER\s+(?:COLUMN\s+)?\S+\s+(?:SET\s+DATA\s+)?TYPE\b", upper):
        col_match = re.search(
            r"\bALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+(?:SET\s+DATA\s+)?TYPE\s+(.+)$",
            norm,
            re.IGNORECASE,
        )
        col = col_match.group(1) if col_match else "target_col"
        new_type = col_match.group(2) if col_match else "NEW_TYPE"
        safe_alt = (
            f"-- Expand-and-contract pattern avoids full table rewrite under ACCESS EXCLUSIVE:\n"
            f"ALTER TABLE {table} ADD COLUMN {col}_v2 {new_type};\n"
            f"-- Backfill {col}_v2 in small batches, dual-write in app, then swap columns."
        )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="ALTER_COLUMN_TYPE",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=True,
            estimated_ddl_ms=3600,
            severity="critical",
            hazard_code="TABLE_REWRITE_TYPE_CHANGE",
            title="Column type change triggers full table rewrite",
            explanation=(
                "Changing a column data type acquires ACCESS EXCLUSIVE and rewrites the entire table heap "
                "and dependent indexes, blocking every SELECT and DML statement until complete."
            ),
            safe_alternative=safe_alt,
        )

    # ALTER TABLE ... SET NOT NULL
    if re.search(r"\bALTER\s+TABLE\b.*\bSET\s+NOT\s+NULL\b", upper):
        col_match = re.search(
            r"\bALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+SET\s+NOT\s+NULL",
            norm,
            re.IGNORECASE,
        )
        col = col_match.group(1).strip('"') if col_match else "target_col"
        chk = f"chk_{table}_{col}_not_null"
        safe_alt = (
            f"ALTER TABLE {table} ADD CONSTRAINT {chk} CHECK ({col} IS NOT NULL) NOT VALID;\n"
            f"ALTER TABLE {table} VALIDATE CONSTRAINT {chk};\n"
            f"-- PostgreSQL 12+ can then SET NOT NULL instantly using the validated check."
        )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="SET_NOT_NULL",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=1900,
            severity="critical",
            hazard_code="FULL_SCAN_SET_NOT_NULL",
            title="SET NOT NULL scans entire table under ACCESS EXCLUSIVE",
            explanation=(
                "Unless backed by an already-validated CHECK (col IS NOT NULL) constraint, PostgreSQL "
                "must scan every row while holding ACCESS EXCLUSIVE, stalling all reads and writes."
            ),
            safe_alternative=safe_alt,
        )

    # ALTER TABLE ... ADD CONSTRAINT ...
    if re.search(r"\bALTER\s+TABLE\b.*\bADD\s+CONSTRAINT\b", upper):
        if "NOT VALID" in upper:
            return StatementFinding(
                index=idx,
                sql=norm + ";",
                operation="ADD_CONSTRAINT_NOT_VALID",
                target_table=table,
                lock_mode="SHARE ROW EXCLUSIVE",
                blocks_reads=False,
                blocks_writes=True,
                table_rewrite=False,
                estimated_ddl_ms=40,
                severity="low",
                hazard_code="SAFE_NOT_VALID_CONSTRAINT",
                title="Metadata-only NOT VALID constraint",
                explanation="Skips scanning existing rows, keeping lock hold time to milliseconds. Follow with VALIDATE CONSTRAINT.",
                safe_alternative=norm + ";",
            )
        is_fk = "FOREIGN KEY" in upper
        lock_mode = "SHARE ROW EXCLUSIVE" if is_fk else "ACCESS EXCLUSIVE"
        cname_match = re.search(r"\bADD\s+CONSTRAINT\s+([a-zA-Z0-9_\"]+)", norm, re.IGNORECASE)
        cname = cname_match.group(1) if cname_match else "constraint_name"
        safe_alt = (
            f"{norm} NOT VALID;\n"
            f"ALTER TABLE {table} VALIDATE CONSTRAINT {cname};"
        )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="ADD_CONSTRAINT",
            target_table=table,
            lock_mode=lock_mode,
            blocks_reads=not is_fk,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=2100,
            severity="high" if is_fk else "critical",
            hazard_code="UNVALIDATED_CONSTRAINT_SCAN",
            title="Constraint scan blocks concurrent traffic",
            explanation=(
                "Adding a CHECK or FOREIGN KEY constraint without NOT VALID validates every existing row "
                f"while holding {lock_mode}, blocking concurrent queries during the scan."
            ),
            safe_alternative=safe_alt,
        )

    # ALTER TABLE ... ADD COLUMN ... DEFAULT <volatile>
    if re.search(r"\bALTER\s+TABLE\b.*\bADD\s+(?:COLUMN\s+)?", upper):
        volatile_match = re.search(
            r"\bDEFAULT\s+.*(GEN_RANDOM_UUID|UUID_GENERATE|RANDOM|CLOCK_TIMESTAMP|TIME_OF_DAY)\s*\(",
            upper,
        )
        if volatile_match:
            col_match = re.search(
                r"\bADD\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+([a-zA-Z0-9_(),\s]+?)\s+(?:NOT\s+NULL|DEFAULT)",
                norm,
                re.IGNORECASE,
            )
            col = col_match.group(1) if col_match else "new_col"
            ctype = col_match.group(2).strip() if col_match else "UUID"
            safe_alt = (
                f"ALTER TABLE {table} ADD COLUMN {col} {ctype};\n"
                f"ALTER TABLE {table} ALTER COLUMN {col} SET DEFAULT gen_random_uuid();\n"
                f"-- Backfill existing NULL rows in batches, then add NOT VALID check + validate."
            )
            return StatementFinding(
                index=idx,
                sql=norm + ";",
                operation="ADD_COLUMN_VOLATILE_DEFAULT",
                target_table=table,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                table_rewrite=True,
                estimated_ddl_ms=3200,
                severity="critical",
                hazard_code="VOLATILE_DEFAULT_REWRITE",
                title="Volatile DEFAULT forces full table rewrite",
                explanation=(
                    "PostgreSQL 11+ optimizes constant defaults, but a volatile function like "
                    f"{volatile_match.group(1)}() still triggers a full table rewrite under ACCESS EXCLUSIVE."
                ),
                safe_alternative=safe_alt,
            )
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="ADD_COLUMN",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=35,
            severity="medium",
            hazard_code="FAST_ADD_COLUMN_LOCK_QUEUE",
            title="Fast metadata ADD COLUMN still needs lock_timeout",
            explanation=(
                "Metadata-only ADD COLUMN finishes in milliseconds once granted, but acquiring ACCESS EXCLUSIVE "
                "still queues behind slow reads and blocks incoming SELECTs if lock_timeout is unset."
            ),
            safe_alternative=norm + ";",
        )

    # ALTER TABLE ... DROP COLUMN / RENAME
    if re.search(r"\bALTER\s+TABLE\b.*\b(DROP\s+COLUMN|RENAME\s+COLUMN|RENAME\s+TO)\b", upper):
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="DROP_OR_RENAME",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=False,
            estimated_ddl_ms=90,
            severity="high",
            hazard_code="BREAKING_SCHEMA_CHANGE",
            title="Destructive rename/drop breaks live app instances",
            explanation=(
                "Takes ACCESS EXCLUSIVE and immediately invalidates running application pods still selecting "
                "or writing the old column name during a rolling deploy."
            ),
            safe_alternative=(
                f"-- Deploy app code that stops reading/writing the column first, then run with lock_timeout:\n"
                f"{norm};"
            ),
        )

    # VACUUM FULL / TRUNCATE / CLUSTER / DROP TABLE
    if re.match(r"^(VACUUM\s+FULL|TRUNCATE|CLUSTER|DROP\s+TABLE)\b", upper):
        return StatementFinding(
            index=idx,
            sql=norm + ";",
            operation="DESTRUCTIVE_EXCLUSIVE",
            target_table=table,
            lock_mode="ACCESS EXCLUSIVE",
            blocks_reads=True,
            blocks_writes=True,
            table_rewrite=upper.startswith(("VACUUM", "CLUSTER")),
            estimated_ddl_ms=4000,
            severity="critical",
            hazard_code="HEAVY_ACCESS_EXCLUSIVE",
            title="Heavy ACCESS EXCLUSIVE operation",
            explanation="Holds ACCESS EXCLUSIVE for an extended duration or drops data outright, halting all table access.",
            safe_alternative=f"-- Run during maintenance window or use pg_repack instead of:\n-- {norm};",
        )

    # Default DDL/SQL fallback
    return StatementFinding(
        index=idx,
        sql=norm + ";",
        operation="SQL_STATEMENT",
        target_table=table,
        lock_mode="ROW EXCLUSIVE" if upper.startswith(("INSERT", "UPDATE", "DELETE")) else "ACCESS SHARE",
        blocks_reads=False,
        blocks_writes=False,
        table_rewrite=False,
        estimated_ddl_ms=25,
        severity="safe",
        hazard_code="STANDARD_SQL",
        title="Standard SQL operation",
        explanation="Does not acquire table-blocking DDL locks.",
        safe_alternative=norm + ";",
    )


def _simulate_scenario(
    *,
    highest_lock: str,
    ddl_exec_sec: float,
    has_lock_timeout: bool,
    lock_timeout_sec: float,
    long_query_sec: float,
    qps: int,
) -> dict[str, Any]:
    """Simulate PostgreSQL FIFO lock queue cascade over a 10-second window."""
    ddl_arrive = 1.0
    slow_select_start = 0.0
    slow_select_end = round(long_query_sec, 2)

    conflicts_with_read = locks_conflict(highest_lock, "ACCESS SHARE")
    conflicts_with_write = locks_conflict(highest_lock, "ROW EXCLUSIVE")

    if not conflicts_with_read and not conflicts_with_write:
        return {
            "ddl_aborted": False,
            "ddl_wait_sec": 0.0,
            "ddl_run_start": ddl_arrive,
            "ddl_run_end": round(ddl_arrive + min(ddl_exec_sec, 1.2), 2),
            "outage_window_sec": 0.0,
            "peak_blocked_queries": 0,
            "total_blocked_requests": 0,
            "lanes": [
                {
                    "id": "slow-read",
                    "label": "Analytics SELECT (ACCESS SHARE)",
                    "kind": "read",
                    "segments": [
                        {"start": slow_select_start, "end": slow_select_end, "state": "running"}
                    ],
                },
                {
                    "id": "ddl",
                    "label": f"Migration DDL ({highest_lock})",
                    "kind": "ddl",
                    "segments": [
                        {
                            "start": ddl_arrive,
                            "end": round(ddl_arrive + min(ddl_exec_sec, 1.5), 2),
                            "state": "running",
                        }
                    ],
                },
                {
                    "id": "app-reads",
                    "label": "App SELECT pool (ACCESS SHARE)",
                    "kind": "read",
                    "segments": [{"start": 0.0, "end": 10.0, "state": "running"}],
                },
                {
                    "id": "app-writes",
                    "label": "App INSERT/UPDATE (ROW EXCLUSIVE)",
                    "kind": "write",
                    "segments": [{"start": 0.0, "end": 10.0, "state": "running"}],
                },
            ],
        }

    # Does DDL have to wait behind the running analytics SELECT?
    needs_wait_behind_read = conflicts_with_read and slow_select_end > ddl_arrive
    raw_wait = max(0.0, slow_select_end - ddl_arrive) if needs_wait_behind_read else 0.0

    if has_lock_timeout and raw_wait > lock_timeout_sec:
        # Safe abort! DDL waits only up to lock_timeout_sec, then aborts cleanly
        wait_end = round(ddl_arrive + lock_timeout_sec, 2)
        outage_sec = round(lock_timeout_sec if conflicts_with_read else 0.0, 2)
        blocked_qps = qps if conflicts_with_read else int(qps * 0.3)
        total_blocked = int(round(blocked_qps * outage_sec))
        peak_blocked = min(total_blocked, max(1, int(round(blocked_qps * min(outage_sec, 1.5)))))
        return {
            "ddl_aborted": True,
            "ddl_wait_sec": round(lock_timeout_sec, 2),
            "ddl_run_start": wait_end,
            "ddl_run_end": wait_end,
            "outage_window_sec": outage_sec,
            "peak_blocked_queries": peak_blocked,
            "total_blocked_requests": total_blocked,
            "lanes": [
                {
                    "id": "slow-read",
                    "label": "Analytics SELECT (ACCESS SHARE)",
                    "kind": "read",
                    "segments": [
                        {"start": slow_select_start, "end": slow_select_end, "state": "running"}
                    ],
                },
                {
                    "id": "ddl",
                    "label": f"Migration DDL ({highest_lock})",
                    "kind": "ddl",
                    "segments": [
                        {"start": ddl_arrive, "end": wait_end, "state": "waiting"},
                        {"start": wait_end, "end": round(wait_end + 0.35, 2), "state": "aborted"},
                    ],
                },
                {
                    "id": "app-reads",
                    "label": "App SELECT pool (ACCESS SHARE)",
                    "kind": "read",
                    "segments": [
                        {"start": 0.0, "end": ddl_arrive, "state": "running"},
                        {"start": ddl_arrive, "end": wait_end, "state": "blocked"},
                        {"start": wait_end, "end": 10.0, "state": "running"},
                    ]
                    if conflicts_with_read
                    else [{"start": 0.0, "end": 10.0, "state": "running"}],
                },
                {
                    "id": "app-writes",
                    "label": "App INSERT/UPDATE (ROW EXCLUSIVE)",
                    "kind": "write",
                    "segments": [
                        {"start": 0.0, "end": ddl_arrive, "state": "running"},
                        {"start": ddl_arrive, "end": wait_end, "state": "blocked"},
                        {"start": wait_end, "end": 10.0, "state": "running"},
                    ],
                },
            ],
        }

    # Otherwise DDL waits out slow SELECT (if conflicting) and then executes for ddl_exec_sec
    ddl_run_start = round(ddl_arrive + raw_wait, 2)
    ddl_run_end = round(min(10.0, ddl_run_start + ddl_exec_sec), 2)
    outage_sec = round(max(0.0, ddl_run_end - ddl_arrive), 2)
    blocked_ratio = 1.0 if conflicts_with_read else 0.35
    total_blocked = int(round(qps * blocked_ratio * outage_sec))
    peak_blocked = int(round(qps * blocked_ratio * min(outage_sec, 4.0)))

    ddl_segments = []
    if raw_wait > 0:
        ddl_segments.append({"start": ddl_arrive, "end": ddl_run_start, "state": "waiting"})
    ddl_segments.append({"start": ddl_run_start, "end": ddl_run_end, "state": "running"})

    read_segments = (
        [
            {"start": 0.0, "end": ddl_arrive, "state": "running"},
            {"start": ddl_arrive, "end": ddl_run_end, "state": "blocked"},
            {"start": ddl_run_end, "end": 10.0, "state": "running"},
        ]
        if conflicts_with_read
        else [{"start": 0.0, "end": 10.0, "state": "running"}]
    )

    write_segments = [
        {"start": 0.0, "end": ddl_arrive, "state": "running"},
        {"start": ddl_arrive, "end": ddl_run_end, "state": "blocked"},
        {"start": ddl_run_end, "end": 10.0, "state": "running"},
    ]

    return {
        "ddl_aborted": False,
        "ddl_wait_sec": round(raw_wait, 2),
        "ddl_run_start": ddl_run_start,
        "ddl_run_end": ddl_run_end,
        "outage_window_sec": outage_sec,
        "peak_blocked_queries": peak_blocked,
        "total_blocked_requests": total_blocked,
        "lanes": [
            {
                "id": "slow-read",
                "label": "Analytics SELECT (ACCESS SHARE)",
                "kind": "read",
                "segments": [
                    {"start": slow_select_start, "end": slow_select_end, "state": "running"}
                ],
            },
            {
                "id": "ddl",
                "label": f"Migration DDL ({highest_lock})",
                "kind": "ddl",
                "segments": ddl_segments,
            },
            {
                "id": "app-reads",
                "label": "App SELECT pool (ACCESS SHARE)",
                "kind": "read",
                "segments": read_segments,
            },
            {
                "id": "app-writes",
                "label": "App INSERT/UPDATE (ROW EXCLUSIVE)",
                "kind": "write",
                "segments": write_segments,
            },
        ],
    }


def analyze_migration(
    sql_input: str,
    *,
    long_query_sec: float = 4.5,
    qps: int = 60,
) -> dict[str, Any]:
    statements = split_sql_statements(sql_input)
    if not statements:
        raise ValueError("Provide at least one SQL statement to analyze.")

    findings = [_analyze_statement(i + 1, s) for i, s in enumerate(statements)]

    has_lock_timeout = any(
        "LOCK_TIMEOUT" in f.sql.upper() for f in findings if f.operation == "SET_CONFIG"
    )
    has_statement_timeout = any(
        "STATEMENT_TIMEOUT" in f.sql.upper() for f in findings if f.operation == "SET_CONFIG"
    )

    highest_lock = max(
        (f.lock_mode for f in findings),
        key=lambda m: LOCK_RANK.get(m, 0),
    )
    any_rewrite = any(f.table_rewrite for f in findings)
    total_ddl_sec = round(sum(f.estimated_ddl_ms for f in findings) / 1000.0, 2)

    # Calculate Blast-Radius Score (0-100)
    score = 0
    if highest_lock == "ACCESS EXCLUSIVE":
        score += 40
    elif highest_lock in ("EXCLUSIVE", "SHARE ROW EXCLUSIVE", "SHARE"):
        score += 26
    elif highest_lock == "SHARE UPDATE EXCLUSIVE":
        score += 8

    if any_rewrite:
        score += 28
    if not has_lock_timeout and LOCK_RANK[highest_lock] >= LOCK_RANK["SHARE"]:
        score += 22
    if not has_statement_timeout and LOCK_RANK[highest_lock] >= LOCK_RANK["SHARE"]:
        score += 6
    if any(f.severity == "critical" for f in findings):
        score += 10
    score = min(100, score)

    if score >= 75:
        risk_level = "critical"
    elif score >= 45:
        risk_level = "high"
    elif score >= 20:
        risk_level = "moderate"
    else:
        risk_level = "safe"

    # Build auto-rewritten safe SQL
    safe_lines: list[str] = []
    if not has_lock_timeout:
        safe_lines.append("SET lock_timeout = '2s';")
    if not has_statement_timeout:
        safe_lines.append("SET statement_timeout = '30s';")
    for f in findings:
        safe_lines.append(f.safe_alternative)
    safe_sql_rewrite = "\n\n".join(safe_lines)

    unsafe_sim = _simulate_scenario(
        highest_lock=highest_lock,
        ddl_exec_sec=max(0.2, min(4.5, total_ddl_sec)),
        has_lock_timeout=has_lock_timeout,
        lock_timeout_sec=2.0,
        long_query_sec=long_query_sec,
        qps=qps,
    )

    # Safe simulation uses SHARE UPDATE EXCLUSIVE where possible, or 1.2s lock_timeout cap
    safe_lock = (
        "SHARE UPDATE EXCLUSIVE"
        if all(
            f.operation
            in (
                "SET_CONFIG",
                "CREATE_INDEX",
                "CREATE_INDEX_CONCURRENTLY",
                "DROP_INDEX",
                "DROP_INDEX_CONCURRENTLY",
                "VALIDATE_CONSTRAINT",
                "ADD_CONSTRAINT",
                "ADD_CONSTRAINT_NOT_VALID",
            )
            for f in findings
        )
        else "ACCESS EXCLUSIVE"
    )
    safe_sim = _simulate_scenario(
        highest_lock=safe_lock,
        ddl_exec_sec=0.15,
        has_lock_timeout=True,
        lock_timeout_sec=1.2,
        long_query_sec=long_query_sec,
        qps=qps,
    )

    return {
        "sql_input": sql_input.strip(),
        "safe_sql_rewrite": safe_sql_rewrite,
        "blast_score": score,
        "risk_level": risk_level,
        "highest_lock_mode": highest_lock,
        "has_lock_timeout": has_lock_timeout,
        "has_statement_timeout": has_statement_timeout,
        "table_rewrite_detected": any_rewrite,
        "statement_count": len(findings),
        "statements": [asdict(f) for f in findings],
        "lock_conflicts": {
            "blocks_select": locks_conflict(highest_lock, "ACCESS SHARE"),
            "blocks_insert_update_delete": locks_conflict(highest_lock, "ROW EXCLUSIVE"),
            "blocks_vacuum": locks_conflict(highest_lock, "SHARE UPDATE EXCLUSIVE"),
        },
        "simulation": {
            "window_sec": 10.0,
            "long_query_sec": long_query_sec,
            "qps": qps,
            "unsafe": unsafe_sim,
            "safe": safe_sim,
        },
    }
