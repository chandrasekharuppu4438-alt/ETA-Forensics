# ETA-Forensics Installation and Deployment Guide

## 1. Supported Environment
- **Python:** `3.11+` (verified on Python `3.14.5`)
- **Node.js:** `20+` (verified on Node `v26.13.1`, npm `11.20.0`)
- **Database:** Built-in SQLite (`sqlite3` with WAL mode and `PRAGMA foreign_keys = ON`)

## 2. Installation

```bash
# 1. Python virtual environment & dependencies
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Node.js dependencies
npm install --legacy-peer-deps
```

## 3. Environment Configuration

Copy `.env.example` to `.env` and adjust placeholders locally (never commit `.env` or real secrets):
```bash
cp .env.example .env
```
Key variables in `.env.example`:
- `GEMINI_API_KEY="MY_GEMINI_API_KEY"` (optional; only used when external AI dual-consent is enabled)
- `ETA_ALLOW_EXTERNAL_AI="false"` (default `false` for strict local-only privacy)
- `ETA_DB_PATH="data/eta_forensics.db"`
- `ETA_DATA_DIR="data"`, `ETA_UPLOAD_DIR="data/uploads"`, `ETA_PROCESSED_DIR="data/processed"`, `ETA_SYNTHETIC_DIR="data/synthetic"`
- `ETA_REPORTS_DIR` (optional override; defaults to `data/reports`)

## 4. Database Initialization & Startup

```bash
# Initialize / migrate SQLite to Schema v12 (53 tables)
python -m database --init

# Start Express + React development server (http://localhost:3000)
npm run dev

# Or build React production bundle & run Express
npm run build
npm start

# Launch Streamlit workbench
streamlit run app.py
```

## 5. Verification Commands

```bash
python -m unittest discover -s tests -q
python -m compileall -q app.py config modules database reporting forensic_engine tests
npm run lint
npm run build
```

## 6. Troubleshooting
- **PowerShell `npm.ps1` ExecutionPolicy error:** Use `npm.cmd` (e.g., `npm.cmd run build`).
- **Vite / `esbuild` peer dependency conflict:** Run `npm install --legacy-peer-deps`.
- **Missing `reportlab`:** Install via `pip install "reportlab>=4.2.2,<5.0.0"`.
- **Port 3000 in use:** Set `PORT=3001` before running `npm run dev`.
