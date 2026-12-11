from fastapi.testclient import TestClient

from app.analyzer import analyze_migration, locks_conflict, split_sql_statements
from app.main import app


def test_split_sql_respects_comments_and_quotes():
    sql = """
    -- leading comment; not a split
    ALTER TABLE orders ADD COLUMN note TEXT DEFAULT 'hello;world';
    /* block comment ; ignored */
    CREATE INDEX CONCURRENTLY idx_orders_id ON orders (id);
    """
    stmts = split_sql_statements(sql)
    assert len(stmts) == 2
    assert "hello;world" in stmts[0]
    assert "CONCURRENTLY" in stmts[1]


def test_lock_conflict_matrix_accuracy():
    assert locks_conflict("ACCESS EXCLUSIVE", "ACCESS SHARE") is True
    assert locks_conflict("SHARE", "ACCESS SHARE") is False
    assert locks_conflict("SHARE", "ROW EXCLUSIVE") is True
    assert locks_conflict("SHARE UPDATE EXCLUSIVE", "ROW EXCLUSIVE") is False


def test_unsafe_type_change_triggers_critical_blast_radius():
    result = analyze_migration(
        "ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(14, 4);",
        long_query_sec=5.0,
        qps=80,
    )
    assert result["risk_level"] == "critical"
    assert result["blast_score"] >= 80
    assert result["highest_lock_mode"] == "ACCESS EXCLUSIVE"
    assert result["table_rewrite_detected"] is True
    assert result["simulation"]["unsafe"]["outage_window_sec"] > 4.0
    assert result["simulation"]["unsafe"]["total_blocked_requests"] > 200
    assert "SET lock_timeout" in result["safe_sql_rewrite"]


def test_safe_concurrent_migration_has_zero_outage():
    sql = """
    SET lock_timeout = '2s';
    SET statement_timeout = '30s';
    CREATE INDEX CONCURRENTLY idx_orders_created_at ON orders (created_at);
    """
    result = analyze_migration(sql, long_query_sec=5.0, qps=80)
    assert result["risk_level"] == "safe"
    assert result["highest_lock_mode"] == "SHARE UPDATE EXCLUSIVE"
    assert result["simulation"]["unsafe"]["outage_window_sec"] == 0.0
    assert result["simulation"]["unsafe"]["total_blocked_requests"] == 0


def test_fastapi_endpoints():
    client = TestClient(app)
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    presets = client.get("/api/presets")
    assert presets.status_code == 200
    assert len(presets.json()["presets"]) >= 4

    resp = client.post(
        "/api/analyze",
        json={
            "title": "Test index build",
            "sql": "CREATE INDEX idx_users_email ON users (email);",
            "long_query_sec": 4.0,
            "qps": 50,
            "persist": False,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["analysis"]["highest_lock_mode"] == "SHARE"
    assert "CONCURRENTLY" in body["analysis"]["safe_sql_rewrite"]
