# Money Mule Network Detector

Graph-based detection of multi-hop money mule networks. Transactions form a directed graph—accounts are nodes, transfers are edges. Traditional SQL checks single transactions; graph analysis finds chains and cycles.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

Open http://localhost:8000 for the **analyzer** (upload CSV, view graph, risk table).  
**MuleHunt app:** `/login` → `/dashboard` → `/graph`, `/alerts`, `/config`, `/data`. The analyzer is at `/` and linked from the dashboard as "Run analysis".

## Features

- **Time-based analysis** — Filter by date range, configurable rapid layering window (1–24 hrs)
- **Amount thresholds** — Min/max amount filters, high-value transaction flagging
- **Export reports** — Download risk table as CSV or full report as JSON (with integrity hash)
- **Interactive graph** — Edge thickness by amount, highlight high-risk only, fit to screen

## CSV Format

| Column         | Required | Description                    |
|----------------|----------|--------------------------------|
| sender_id      | Yes      | Sending account                |
| receiver_id    | Yes      | Receiving account              |
| amount         | Yes      | Transaction amount             |
| transaction_id | No       | Unique transaction identifier  |
| timestamp      | No       | For rapid layering & time stats |

## Detection Rules

| Rule | Score | Description |
|------|-------|-------------|
| Cycle | +2 | Part of circular transaction flow |
| High fan-out | +2 | Sends to 5+ accounts quickly |
| Multi-hop chain | +3 | In chain A→B→C→D (3+ hops) |
| Rapid layering | +3 | Money moves across 3+ accounts within time window |
| High-value flows | +1 | Involved in transactions above threshold |

## API

- `POST /api/analyze` — Upload CSV (optional form params: min_amount, max_amount, date_from, date_to, rapid_layering_hours, high_value_threshold)
- `POST /api/export` — Export report (format: csv | json, data: JSON string)
- `GET /api/sample` — Download sample CSV
- `GET /docs` — Swagger UI
