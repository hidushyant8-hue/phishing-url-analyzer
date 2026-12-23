# PhishGuard — Smart Phishing & Malicious URL Analyzer

PhishGuard is a full-stack cybersecurity web application that combines **real-time network heuristics**, an **offline-trainable AI/ML phishing classifier**, **async orchestration with Redis/in-memory caching**, and a **high-contrast monochrome industrial dashboard** to score URLs from `0–100` (`SAFE` / `SUSPICIOUS` / `MALICIOUS`).

---

## Architecture Overview

```text
┌───────────────────────────┐        ┌──────────────────────────────────────────┐
│  React + Vite + Tailwind  │  HTTP  │           FastAPI Backend                │
│  TypeScript + Recharts    ├───────►│  /api/health  /api/scan                  │
│  (Monochrome Dashboard)   │◄───────┤  /api/history /api/stats                 │
└───────────────────────────┘  JSON  └───────────────────┬──────────────────────┘
                                                         │
                                     ┌───────────────────┴──────────────────────┐
                                     │       Async Orchestrator (analyzer.py)   │
                                     │  SHA-256 Cache -> asyncio.gather(...)    │
                                     └───┬──────────┬──────────┬──────────┬─────┘
                                         │          │          │          │
                      ┌──────────────────┘          │          │          └──────────────────┐
                      ▼                             ▼          ▼                             ▼
           ┌────────────────────┐     ┌─────────────────┐  ┌──────────────────┐   ┌────────────────────┐
           │ WHOIS / Domain Age │     │ SSL/TLS Inspect │  │ Redirect Tracer  │   │ DNS + ML Classifier│
           │ (<30d / <180d)     │     │ (Expiry/Issuer) │  │ (Max 10 hops)    │   │ RandomForest +     │
           └────────────────────┘     └─────────────────┘  └──────────────────┘   │ Typosquatting      │
                                                                                  └────────────────────┘
                                                         │
                                     ┌───────────────────┴──────────────────────┐
                                     │  Redis Cache (15m TTL) w/ Memory Fallback│
                                     │  SQLite Persistence (aiosqlite)          │
                                     └──────────────────────────────────────────┘
```

---

## The 4 Core Pillars

1. **Cybersecurity Heuristics Engine (`backend/app/services/security_checks.py`)**
   - Strict 4-second timeouts per check and SSRF protection (blocks `localhost`, `127.0.0.1`, private/reserved IP ranges).
   - **WHOIS / Domain Age:** Flags domains younger than 30 days as `HIGH` risk and 30–180 days as `MEDIUM` risk.
   - **SSL/TLS Inspection:** Checks validity, issuer, expiry date, self-signed status, and hostname match.
   - **Redirect Chain Tracer:** Follows HTTP `3xx` redirects (up to 10 hops via `HEAD`/`GET`, never executes JS) and detects suspicious domains crossed.
   - **DNS & Heuristic Signals:** Resolves A/MX records and flags raw IPs, URL shorteners, high-risk TLDs (`.xyz`, `.tk`, `.top`, `.zip`, etc.), and brand typosquatting.

2. **AI/ML Phishing Classifier (`backend/ml/` & `backend/app/services/ml_model.py`)**
   - Extracts 24 lexical URL features (lengths, counts, Shannon entropy, IP literals, HTTPS token inside domain, phishing keywords, and Levenshtein + homoglyph typosquatting similarity against top brands).
   - `train_model.py` generates a deterministic balanced offline dataset (2,800 URLs), trains a `RandomForestClassifier`, prints Accuracy/Precision/Recall/F1, and writes `backend/ml/model.joblib`.
   - Returns phishing probability (`0.0–1.0`) plus the top contributing features explaining *why* the URL was flagged.

3. **Async Orchestration & Caching (`backend/app/services/analyzer.py`)**
   - Executes WHOIS, SSL, Redirect Tracing, DNS, and ML inference concurrently using `asyncio.gather(..., return_exceptions=True)`.
   - Normalizes URLs (lowercase host, strips fragments/trailing slashes) and caches full reports by SHA-256 hash (`redis` with automatic in-memory TTL fallback).
   - Every response reports `cache_hit` and `scan_time_ms`.

4. **Monochrome Industrial Dashboard (`frontend/`)**
   - Hero scan bar with validation, live parallel check loader, and 3 quick demo samples.
   - Recharts radial `0–100` Safety Gauge (Green = `SAFE`, Yellow = `SUSPICIOUS`, Red = `MALICIOUS`).
   - 4-Card breakdown grid (WHOIS, SSL/TLS, Redirect Chain timeline, AI/ML feature chart) + DNS/Heuristic panel.
   - Persistent Recent Scans table pulling from `/api/history` with click-to-reopen.

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health, ML model loaded status/metrics, and active cache backend |
| `POST` | `/api/scan` | Body `{ "url": "..." }` → validates, checks cache, runs async analysis, saves to SQLite |
| `GET` | `/api/history?limit=20` | Returns the last 20 scans persisted in SQLite |
| `GET` | `/api/stats` | Returns total scans, verdict counts, cache hit rate, and average latency |

---

## Quick Start (Local Development)

### 1. Backend (`/backend`)

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Train the offline RandomForest phishing classifier
python ml/train_model.py

# Start FastAPI server (auto-falls back to in-memory cache if Redis isn't running)
uvicorn app.main:app --reload --port 8000
```

API Docs will be live at `http://localhost:8000/docs`.

### 2. Frontend (`/frontend`)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` requests directly to `http://127.0.0.1:8000`.

### 3. Production Build Check

```bash
cd frontend
npm run build
```

---

## Docker Compose (Full Stack + Redis)

```bash
cp .env.example .env
docker compose up --build
```

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000/api/health`
- Redis: `localhost:6379`

---

## Environment Variables

See [`.env.example`](.env.example) for all supported configuration options (`REDIS_URL`, `CACHE_TTL_SECONDS`, `SQLITE_DB_PATH`, `MODEL_PATH`, `CHECK_TIMEOUT_SECONDS`, `MAX_REDIRECTS`, `CORS_ORIGINS`, `VITE_API_BASE_URL`).

---

## Repository Structure

```text
phishing-url-analyzer/
├── backend/
│   ├── app/
│   │   ├── cache.py
│   │   ├── config.py
│   │   ├── db.py
│   │   ├── main.py
│   │   ├── schemas.py
│   │   └── services/
│   │       ├── analyzer.py
│   │       ├── ml_model.py
│   │       ├── security_checks.py
│   │       └── url_utils.py
│   ├── ml/
│   │   ├── features.py
│   │   ├── model.joblib
│   │   └── train_model.py
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── api.ts
│   │   ├── App.tsx
│   │   ├── index.css
│   │   ├── main.tsx
│   │   └── types.ts
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── package.json
│   └── vite.config.ts
├── .env.example
├── .gitignore
├── docker-compose.yml
└── README.md
```
