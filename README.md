# PG Blast Radius

Interactive **PostgreSQL DDL Lock-Queue & Blast-Radius Simulator** built with **Python (FastAPI)**, **PostgreSQL (BranchLah)**, and a single-screen engineering workbench UI.

Paste any PostgreSQL migration script to inspect its exact table lock modes (PostgreSQL Table 13.2 conflict matrix), simulate how an unguarded `ACCESS EXCLUSIVE` lock queues behind a slow `SELECT` and cascades into a production outage, and generate an auto-rewritten zero-downtime migration plan.

## Showcase

### Desktop Workbench

![PG Blast Radius Desktop Workbench](docs/images/ui-desktop.png)

### Architecture & FIFO Lock-Queue Flow

![PG Blast Radius Architecture and Logic Flow](docs/images/logic-flow.png)

### Mobile Responsive View

<img src="docs/images/ui-mobile.png" alt="PG Blast Radius Mobile View" width="360" />

## Why This Exists

Most migration linters only emit static warnings. In production PostgreSQL, the real outage trigger is the **FIFO lock wait queue**:

1. A slow reporting query holds `ACCESS SHARE` on `orders` for 5 seconds.
2. An unguarded `ALTER TABLE` requests `ACCESS EXCLUSIVE` at `T=1.0s` and waits behind the reporting query.
3. Because PostgreSQL grants locks in FIFO order, **every subsequent `SELECT`, `INSERT`, and `UPDATE` queues behind the waiting `ALTER TABLE`** — exhausting connection pools even though `SELECT` does not conflict with the original `SELECT`.

**PG Blast Radius** models this exact queue cascade against your configured slow-query duration and traffic QPS, compares your raw migration against an auto-rewritten safe plan (`SET lock_timeout`, `CONCURRENTLY`, `NOT VALID` + `VALIDATE CONSTRAINT`, expand-and-contract), and persists audit runs to PostgreSQL.

## Features

- **Multi-statement SQL DDL parser** preserving comments and quoted string literals.
- **Official PostgreSQL 8-mode lock conflict matrix** (`ACCESS SHARE` through `ACCESS EXCLUSIVE`).
- **Hazard detection**: missing `lock_timeout`, blocking `CREATE/DROP INDEX`, full table rewrites (`ALTER COLUMN TYPE`, volatile `DEFAULT`), unvalidated `CHECK` / `FOREIGN KEY` scans, `SET NOT NULL` full scans, and destructive renames/drops.
- **FIFO Lock-Queue Timeline Simulator** with live comparison between your current script and the auto-rewritten safe plan.
- **BranchLah PostgreSQL persistence & live catalog inspector** (`migration_audits`, `statement_hazards`, plus real `pg_class` and `pg_stat_user_tables` relation stats).

## Project Structure

```text
pg-blast-radius/
├── app/
│   ├── analyzer.py        # PostgreSQL lock conflict matrix & FIFO queue simulator
│   ├── config.py          # Environment configuration loader
│   ├── db.py              # PostgreSQL (BranchLah) repository + memory fallback
│   └── main.py            # FastAPI routes and static workbench server
├── migrations/
│   └── 001_init.sql       # PostgreSQL schema for audits and statement hazards
├── static/
│   ├── index.html         # Single-screen workbench UI
│   ├── styles.css         # Responsive styling
│   └── app.js             # Interactive timeline and API client
├── tests/
│   └── test_analyzer.py   # Pytest suite for analyzer & FastAPI endpoints
├── docs/images/           # UI screenshots & architecture flow diagram
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

## Quick Start (Local)

### 1. Clone & create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env` (if not already present) and set your PostgreSQL `DATABASE_URL`:

```bash
cp .env.example .env
```

| Variable | Required | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | Optional | PostgreSQL connection URL (BranchLah direct session URL recommended for DDL/migrations). Leave blank to run in stateless in-memory mode. |
| `APP_HOST` | No | Bind host (default `0.0.0.0`). |
| `APP_PORT` | No | HTTP port (default `8000`). |
| `DB_POOL_MAX` | No | Maximum DB connections (keep `<= 4` on BranchLah direct session pool). |

### 3. Run the server

On startup, the app automatically applies `migrations/001_init.sql` when `DATABASE_URL` is reachable:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000` in your browser.

### 4. Run automated tests

```bash
pytest -v
```

## Deployment Guide

### Option A: Docker / Docker Compose (Local or VPS)

```bash
docker compose up -d --build
```

The app will be available on `http://<your-server-ip>:8000`. Put Nginx or Caddy in front for automatic HTTPS.

### Option B: Railway / Render

1. Push this repository to GitHub (`.env` is already excluded via `.gitignore`).
2. Create a new Web Service from the repo and select the included `Dockerfile`.
3. Add `DATABASE_URL` (your BranchLah PostgreSQL direct session URL) in the platform's Environment Variables panel.
4. Set health check path to `/api/health` and deploy.

### Option C: Fly.io

```bash
fly launch --no-deploy
fly secrets set DATABASE_URL="postgresql://user:pass@host:7432/blast_radius?sslmode=require"
fly deploy
```

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health and active storage mode (`postgres` or `memory`) |
| `GET` | `/api/presets` | Built-in PostgreSQL migration scenarios |
| `GET` | `/api/lock-matrix` | Full 8x8 PostgreSQL table lock conflict matrix |
| `POST` | `/api/analyze` | Analyze SQL DDL, simulate FIFO lock queue, optionally persist |
| `GET` | `/api/audits` | List recent persisted migration audits |
| `GET` | `/api/catalog` | Live PostgreSQL relation sizes and row estimates from `pg_class` |
