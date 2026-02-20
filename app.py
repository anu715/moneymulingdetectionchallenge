from fastapi import Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from fastapi import FastAPI, UploadFile, File, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from pathlib import Path
from typing import Optional
import pandas as pd
import io
import json
import csv
import hashlib
from datetime import datetime

import muling_detection

app = FastAPI(title="Money Mule Network Detector")

app.add_middleware(
    SessionMiddleware,
    secret_key="super-secret-key-change-this"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

REQUIRED_COLS = ["sender_id", "receiver_id", "amount"]
OPTIONAL_COLS = ["transaction_id", "timestamp"]


def _parse_float(val: Optional[str]) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except ValueError:
        return None


def _parse_int(val: Optional[str]) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except ValueError:
        return None


@app.post("/api/analyze")
@app.post("/analyze")
async def analyze(
    file: UploadFile = File(...),
    min_amount: Optional[str] = Form(None),
    max_amount: Optional[str] = Form(None),
    date_from: Optional[str] = Form(None),
    date_to: Optional[str] = Form(None),
    rapid_layering_hours: Optional[str] = Form(None),
    high_value_threshold: Optional[str] = Form(None),
    fan_out_threshold: Optional[str] = Form(None),
):
    """Upload CSV and run graph-based mule detection analysis."""
    try:
        content = await file.read()
        df = pd.read_csv(io.StringIO(content.decode("utf-8")))

        if not all(col in df.columns for col in REQUIRED_COLS):
            raise HTTPException(
                status_code=400,
                detail=f"CSV must contain: {REQUIRED_COLS}. Optional: {OPTIONAL_COLS}",
            )

        result = muling_detection.analyze_graph(
            df,
            min_amount=_parse_float(min_amount) or 0,
            max_amount=_parse_float(max_amount),
            date_from=date_from or None,
            date_to=date_to or None,
            rapid_layering_hours=_parse_float(rapid_layering_hours) or 1,
            high_value_threshold=_parse_float(high_value_threshold),
            fan_out_threshold=_parse_int(fan_out_threshold) or 5,
        )
        return result

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/export")
async def export_report(
    format: str = Form("csv"),
    data: str = Form(...),
):
    """Export analysis report as JSON or CSV."""
    try:
        payload = json.loads(data)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON data")

    risk_table = payload.get("risk_table", [])
    stats = payload.get("stats", {})
    time_stats = payload.get("time_stats", {})
    amount_stats = payload.get("amount_stats", {})
    filters = payload.get("filters_applied", {})

    report_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["account_id", "risk_score", "risk_level", "reasons"])
        for row in risk_table:
            writer.writerow([
                row.get("account_id", ""),
                row.get("risk_score", 0),
                row.get("risk_level", ""),
                ",".join(row.get("reasons", [])),
            ])
        content = output.getvalue()
        return Response(
            content=content,
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="mule_report_{datetime.now().strftime("%Y%m%d_%H%M")}.csv"',
                "X-Report-Hash": report_hash,
            },
        )

    if format == "json":
        export_data = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "report_hash": report_hash,
            "stats": stats,
            "time_stats": time_stats,
            "amount_stats": amount_stats,
            "filters_applied": filters,
            "risk_table": risk_table,
            "cycles": payload.get("cycles", []),
        }
        content = json.dumps(export_data, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="mule_report_{datetime.now().strftime("%Y%m%d_%H%M")}.json"',
                "X-Report-Hash": report_hash,
            },
        )

    raise HTTPException(status_code=400, detail="Format must be 'csv' or 'json'")


FRONTEND_DIR = Path(__file__).parent / "frontend"


@app.get("/")
def read_root():
    path = FRONTEND_DIR / "login.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Login page not found")


# MuleHunt app pages (also available via /static/<page>.html)
@app.get("/login")
def login_page():
    path = FRONTEND_DIR / "login.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/dashboard")
def dashboard_page():
    path = FRONTEND_DIR / "dashboard.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/graph")
def graph_page():
    path = FRONTEND_DIR / "graph.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/analyzer")
def analyzer_page():
    path = FRONTEND_DIR / "index.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/data")
def data_management_page():
    path = FRONTEND_DIR / "data-management.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/alerts")
def alerts_page():
    path = FRONTEND_DIR / "alerts.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/config")
def config_page():
    path = FRONTEND_DIR / "config.html"
    if path.exists():
        return FileResponse(path)
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/sample")
def download_sample():
    """Download sample CSV for testing."""
    sample_path = Path(__file__).parent / "sample_transactions.csv"
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail="Sample file not found")
    return FileResponse(
        sample_path,
        media_type="text/csv",
        filename="sample_transactions.csv",
    )


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
