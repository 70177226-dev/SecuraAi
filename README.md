# SecuraAI — AI-Powered Cybersecurity Monitoring & Mini SOC Platform

SecuraAI is a full-stack Security Operations Center (SOC) monitoring and educational demonstration platform built with **FastAPI**, **SQLAlchemy**, **Scikit-learn**, **OpenAI Responses API**, and **React + TypeScript**.

> **Disclaimer**: SecuraAI is an educational monitoring and demonstration platform, not a replacement for an enterprise SOC. The built-in simulator generates **100% synthetic traffic** using reserved RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and IP blocking is an **application-level simulation** only (it never modifies any host or network firewall).

---

## 1. Project Overview
SecuraAI monitors incoming or simulated server activity, detects suspicious patterns and statistical anomalies, groups related detections into security incidents, provides understandable English & Roman Urdu AI explanations, supports a tool-augmented AI security chatbot, and generates daily security reports.

---

## 2. Architecture
- **`backend/`** (FastAPI Web Service):
  - JWT Authentication & RBAC (`admin` / `analyst`), Alembic + SQLAlchemy ORM (`users`, `events`, `incidents`, `incident_events`, `blocked_ips`, `reports`)
  - Log Parser (`JSON`, Nginx access logs, SSH failed logins) & `X-API-Key` authenticated `/ingest`
  - Live Synthetic Traffic & 6-Attack Simulator (`simulator/generator.py`, `simulator/runner.py`)
  - Two-Layer Detection Engine (`detection/rules.py` + `detection/features.py` + `detection/ml.py` + `detection/engine.py`)
  - Incident Grouping, Severity Scoring, Offline GeoIP, Simulated Blocking, Telegram & UltraMSG WhatsApp Alerts, Bounded SSE `/stream`
  - AI Layer (`llm.py`, `explainer.py`, `chatbot.py`, `analytics.py`, `routers/reports.py`, `routers/stats.py`)
- **`frontend/`** (Static React + TypeScript + Vite SPA):
  - Editorial Burgundy/Alabaster/Vermilion SOC dashboard (`LoginPage`, `DashboardPage`, `IncidentsPage`, `IncidentDetailPage`, `SimulatorPage`, `ReportsPage`, `FloatingChatbot`, `GeoAttackMap`, `ToastContainer`)
  - Centralized Axios API client & `fetch`-based SSE stream client (`VITE_API_URL`, tokens kept strictly in headers, never in URLs)
- **Database**: SQLite for local development/testing; Render PostgreSQL via `DATABASE_URL` in production.

---

## 3. Technologies
- **Backend**: Python 3.11+, FastAPI, Uvicorn, SQLAlchemy 2.0, Alembic, psycopg v3, Pydantic v2, PyJWT, bcrypt, HTTPX, Pytest
- **Machine Learning**: Scikit-learn (`IsolationForest` + `StandardScaler`), Pandas, NumPy, Joblib
- **Generative AI**: Official `openai` Python SDK (`responses.create`) with template fallbacks
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, React Leaflet (OpenStreetMap), Axios, Lucide React, Vitest

---

## 4. Key Features
- Continuous synthetic normal traffic generator (30 synthetic users, configurable rate, deterministic seeds)
- 6 synthetic attack generators (`brute_force`, `sql_injection`, `port_scan`, `xss`, `path_traversal`, `ddos`)
- Authenticated external log ingestion (`POST /ingest` via `X-API-Key`)
- 6 independent rule-based detectors with sliding time windows & duplicate-processing prevention
- Unsupervised `IsolationForest` anomaly scoring over 60-second per-IP behavioral windows
- 5-minute `(source_ip, attack_type)` incident grouping, multi-signal severity (`Low`–`Critical`), and deterministic synthetic GeoIP
- Simulated IP blocking (`blocked_ips`) tagging future events `blocked=True` with audit logging
- Optional Telegram & UltraMSG WhatsApp notifications (with 2-minute per-attack-type WhatsApp cooldown)
- Real-time Server-Sent Events (`GET /stream`) with bounded queues & heartbeats
- AI Incident Explainer (English + Roman Urdu), tool-using Chatbot (with explicit confirmation before blocking), and Daily Security Reports

---

## 5. AI and ML Workflow
1. **Rule-Based Detection (`backend/app/detection/rules.py`)**: Detects known attack signatures and rate thresholds (`brute_force`, `sql_injection`, `port_scan`, `xss`, `path_traversal`, `ddos`).
2. **IsolationForest Anomaly Detection (`backend/app/detection/ml.py`)**:
   - Extracts 7 features per IP over a 60-second window: `requests_per_minute`, `failed_login_ratio`, `distinct_paths`, `distinct_ports`, `http_error_ratio`, `avg_interval_sec`, and `suspicious_char_ratio`.
   - Trained on 6,000 synthetic normal events (`backend/models/isolation_forest.joblib`).
   - *Limitation*: IsolationForest detects statistically unusual behavior (`anomaly`); it does not classify specific named attacks on its own. Rules and ML complement each other in `detection/engine.py`.
3. **OpenAI Responses API (`backend/app/llm.py`)**:
   - Individual logs are **never** sent to an LLM for detection.
   - `ask_llm(system, messages, tools=None, ...)` is used solely for incident explanations, user chatbot questions, and daily report generation, with timeouts, limited retries, and deterministic template fallbacks when `OPENAI_API_KEY` is unavailable.

---

## 6. Local Setup

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend/.env with ADMIN_USERNAME, ADMIN_PASSWORD, JWT_SECRET, INGEST_API_KEY, and optional OPENAI_API_KEY
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend
```powershell
cd frontend
npm install
Copy-Item .env.example .env
# Verify frontend/.env has VITE_API_URL=http://127.0.0.1:8000
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## 7. Environment Variables

### Backend (`backend/.env.example`)
| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `ADMIN_USERNAME` | Yes | Initial admin username seeded on startup |
| `ADMIN_PASSWORD` | Yes | Initial admin password seeded on startup |
| `JWT_SECRET` | Yes | Random secret (`>=32` chars) for signing JWT tokens |
| `JWT_EXPIRE_MINUTES` | No | Session lifetime in minutes (default `480`) |
| `DATABASE_URL` | Yes | SQLite locally (`sqlite:///./secura.db`) or Render PostgreSQL URL |
| `INGEST_API_KEY` | Yes | Secret sent via `X-API-Key` header for `POST /ingest` |
| `OPENAI_API_KEY` | Optional | OpenAI API key (falls back to templates if omitted) |
| `OPENAI_MODEL` | No | OpenAI model name (default `gpt-4o-mini`) |
| `FRONTEND_URL` | Yes | Comma-separated allowed CORS origins |
| `SIM_AUTOSTART` | No | Auto-start normal synthetic traffic (`false` recommended) |
| `SIM_DEFAULT_RATE` | No | Normal synthetic events/sec (default `5.0`) |
| `TELEGRAM_BOT_TOKEN` | Optional | Telegram bot token for High/Critical alerts |
| `TELEGRAM_CHAT_ID` | Optional | Telegram chat ID for alerts |
| `ULTRAMSG_INSTANCE_ID` | Optional | UltraMSG instance ID for WhatsApp alerts |
| `ULTRAMSG_TOKEN` | Optional | UltraMSG API token |
| `MY_WHATSAPP_TO` | Optional | Recipient WhatsApp phone number (`+...`) |

### Frontend (`frontend/.env.example`)
| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `VITE_API_URL` | Yes | Backend API base URL (`http://127.0.0.1:8000` locally; Render backend URL in prod) |

---

## 8. API Endpoints
- `GET /health` — Health & DB connectivity check
- `POST /auth/login` / `GET /auth/me` — JWT authentication & current user profile
- `POST /ingest` — Ingest 1 or batch of JSON, Nginx, or SSH logs (`X-API-Key`)
- `GET /events` — List normalized & labeled events (JWT)
- `GET /stats` — Aggregated KPIs, 12-bucket timeline, attack breakdown, top attackers, geo markers (JWT)
- `GET /simulator/status` / `POST /simulator/start` / `POST /simulator/stop` / `POST /simulator/attack/{type}` — Simulator control
- `GET /ml/status` / `POST /ml/retrain` — IsolationForest status & admin retraining
- `GET /incidents` / `GET /incidents/{id}` / `POST /incidents/{id}/block` / `POST /incidents/{id}/resolve` / `POST /incidents/{id}/explain` — Incident management
- `GET /blocked-ips` / `DELETE /blocked-ips/{ip}` — Simulated IP blocklist
- `POST /chat` / `POST /chat/confirm-block` — Security chatbot with DB tools & confirmation token
- `GET /report/daily` / `POST /report/generate` — Daily security reports
- `GET /stream` — Authenticated Server-Sent Events stream (via `Authorization: Bearer` header)

---

## 9. Testing Instructions
### Backend Tests (46 tests, isolated temporary SQLite DB & mocked external APIs)
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```
### Frontend Tests & Production Build
```powershell
cd frontend
npm test
npm run build
```

---

## 10. GitHub Setup
Repository: `https://github.com/70177226-dev/SecuraAi`

To commit and push updates safely (never push `.env`, `.db`, `node_modules`, or `.venv`):
```powershell
git status
git add .
git commit -m "Describe your change"
git push origin main
```

---

## 11. Render Deployment (`render.yaml`)
1. Push your latest code to GitHub (`main` branch).
2. Log in to [Render](https://render.com) → **New +** → **Blueprint**, and connect `https://github.com/70177226-dev/SecuraAi`.
3. Render reads [render.yaml](render.yaml) and provisions:
   - `securaai-db` (Render PostgreSQL, free tier)
   - `securaai-api` (Python Web Service in `backend/`, single worker, running `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`)
   - `securaai-web` (Static Site in `frontend/`, publishing `dist/` with SPA rewrite `/* -> /index.html`)
4. During Blueprint setup, enter your `sync: false` secrets on `securaai-api`:
   - `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `INGEST_API_KEY`, `OPENAI_API_KEY` (and optional Telegram / UltraMSG keys).
5. Once `securaai-api` and `securaai-web` get their `.onrender.com` URLs:
   - Set `VITE_API_URL` on `securaai-web` to `https://<your-api-service>.onrender.com` and trigger **Manual Deploy** on `securaai-web` (Vite bakes `VITE_API_URL` at build time).
   - Set `FRONTEND_URL` on `securaai-api` to `https://<your-web-service>.onrender.com`.
6. Verify `https://<your-api-service>.onrender.com/health` returns `{"status":"ok","database":"connected","app":"SecuraAI"}` and open `https://<your-web-service>.onrender.com`.

---

## 12. Manual Demo Checklist (University Presentation)
1. **Login**: Open the frontend URL and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`.
2. **Normal Traffic**: Go to **Simulator** → click **Start Normal Traffic** → return to **Overview** and watch Events/Min and the Live Event Feed update via SSE.
3. **Attack Simulation & Detection**: On **Simulator**, launch **Brute Force** (then optionally **SQL Injection** or **Port Scan**). Confirm a High/Critical Toast notification appears and Open Incidents increases.
4. **AI Explanation & Roman Urdu**: Open **Incidents** → click **Detail** on the brute-force incident → show `What Happened`, `Severity Reason`, `Recommended Actions`, `Roman Urdu Summary`, ML score, and related events.
5. **Simulated IP Blocking**: Click **Block IP (Sim)** on the incident (or Top Attackers table) → verify the IP appears blocked and future ingested events from that IP show `Blocked`.
6. **AI Chatbot & Confirmation**: Open the bottom-right **SOC AI Assistant** → ask `"Which IP attacked the most?"` and `"Abhi kya hua?"`, then `"Request to block the top attacker"` → show that it requires clicking **Confirm Block** before executing.
7. **Daily Report**: Open **Reports** → click **Generate Report** → verify formatted executive brief renders cleanly.

---

## 13. Known Limitations
- **Render Free-Tier Hosting**: Free web services spin down after ~15 minutes of inactivity (causing 30–60s cold starts) and do not guarantee 24/7 uptime. Free PostgreSQL databases expire after Render's free retention period and have limited storage.
- **Single-Worker Architecture**: Because the in-memory simulator and SSE `StreamManager` queues run per process, `securaai-api` runs as a single Uvicorn worker. Multi-worker scaling would require Redis or PostgreSQL `LISTEN/NOTIFY` pub/sub.
- **Browser Token Storage**: For cross-origin static site + API educational deployment, JWT tokens are stored in `localStorage` (tokens are never placed in URLs). Production enterprise deployments should use `HttpOnly` SameSite cookies on a shared domain.
- **Synthetic & Simulated Scope**: Generated traffic uses synthetic RFC 5737 IPs, GeoIP coordinates are deterministic approximations, and IP blocking does not modify host/OS firewalls.
