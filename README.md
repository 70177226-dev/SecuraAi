# SecuraAI — AI-Powered Cybersecurity Monitoring & Mini SOC Platform

SecuraAI is a lightweight Security Operations Center (SOC) monitoring and demonstration platform built with **FastAPI**, **SQLAlchemy**, **Scikit-learn**, **OpenAI**, and **React + TypeScript**.

> **Disclaimer**: SecuraAI is an educational monitoring and demonstration platform, not a replacement for an enterprise SOC. The built-in simulator generates **100% synthetic traffic** using reserved RFC 5737 documentation IP ranges, and IP blocking is an **application-level simulation** only (it never modifies any operating system firewall).

---

## 1. Current Status
Currently completing **Phase 5: React + TypeScript Frontend & Live Editorial SOC Dashboard**.
See [PROJECT_STATUS.md](PROJECT_STATUS.md) for detailed progress across Phases 0–6.

---

## 2. Architecture (Overview)
- **`backend/`**: FastAPI REST & SSE server, SQLAlchemy + Alembic ORM, log parser, synthetic traffic/attack simulator, two-layer detection engine (`detection/rules.py` + `detection/ml.py` + `detection/engine.py`), incident grouping & simulated IP blocking (`incidents.py`, `geo.py`, `alerts.py`, `stream_manager.py`), and AI integration (`llm.py`, `explainer.py`, `chatbot.py`, `analytics.py`, `routers/reports.py`, `routers/stats.py`).
- **`frontend/`**: Standalone React + TypeScript + Vite dashboard (`DashboardPage`, `IncidentsPage`, `IncidentDetailPage`, `SimulatorPage`, `ReportsPage`, `LoginPage`, `FloatingChatbot`, `GeoAttackMap`) using a custom editorial burgundy/alabaster/vermilion design system and centralized Axios + fetch-based SSE integration (`VITE_API_URL`).
- **Database**: SQLite for local development/testing; PostgreSQL via `DATABASE_URL` in production (Render).

---

## 3. Technologies
- **Backend**: Python 3.11+, FastAPI, Uvicorn, SQLAlchemy 2.0, Alembic, Pydantic v2, PyJWT, bcrypt, HTTPX, Pytest
- **ML**: Scikit-learn (`IsolationForest`), Pandas, NumPy, Joblib
- **AI**: OpenAI Python SDK (`openai==1.68.2`) via the OpenAI Responses API (`ask_llm`) with deterministic template fallbacks
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, React Leaflet (OpenStreetMap), Axios, Lucide React, Vitest

---

## 4. AI & ML Workflow (Phases 2 & 4)
1. **Rule-Based Detectors (`backend/app/detection/rules.py`)**: Identify known attack patterns (`brute_force`, `sql_injection`, `port_scan`, `xss`, `path_traversal`, `ddos`) using sliding time windows and pattern signatures.
2. **Unsupervised ML Anomaly Detection (`backend/app/detection/ml.py` & `features.py`)**: Extracts 7 behavioral features per IP over a 60-second window and scores them with a `StandardScaler` + `IsolationForest` pipeline trained on 6,000 normal synthetic events (`backend/models/isolation_forest.joblib`).
   - Individual log events are **never** sent to an LLM for detection.
3. **OpenAI Responses API (`backend/app/llm.py`)**:
   - Isolated behind `ask_llm(system, messages, tools=None, ...)` with configurable timeouts, limited retries, and zero credential exposure.
   - Used exclusively for:
     1. **Incident Explanations (`explainer.py`)**: Structured JSON (`what_happened`, `severity_reason`, `recommended_actions`, `simple_summary`, `urdu_summary` in Roman Urdu) cached on the incident record.
     2. **AI Security Chatbot (`chatbot.py`)**: Uses live DB tools, supports English & Roman Urdu, enforces rate limits, and requires explicit admin confirmation before blocking an IP.
     3. **Daily Security Reports (`routers/reports.py`)**: Aggregates 24h DB statistics and saves reports to `reports`.
   - When `OPENAI_API_KEY` is absent or unavailable, deterministic template-based fallbacks ensure full functionality.

---

## 5. Local Setup (Backend & Frontend)

### Backend Setup
1. Navigate to `backend/` and create/activate a virtual environment:
   ```powershell
   cd backend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. Create `backend/.env` from `backend/.env.example` and fill in your credentials (`ADMIN_USERNAME`, `ADMIN_PASSWORD`, `JWT_SECRET`, `INGEST_API_KEY`, and optionally `OPENAI_API_KEY`):
   ```powershell
   Copy-Item .env.example .env
   ```
3. Apply database migrations and start the API server:
   ```powershell
   alembic upgrade head
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```

### Frontend Setup
1. Navigate to `frontend/` and install dependencies:
   ```powershell
   cd frontend
   npm install
   ```
2. Create `frontend/.env` from `frontend/.env.example` (`VITE_API_URL=http://127.0.0.1:8000`):
   ```powershell
   Copy-Item .env.example .env
   ```
3. Start the Vite development server:
   ```powershell
   npm run dev
   ```
   Open `http://localhost:5173` and sign in using the `ADMIN_USERNAME` and `ADMIN_PASSWORD` configured in `backend/.env`.

---

## 6. Environment Variables

### Backend (`backend/.env.example`)
| Variable | Purpose |
| :--- | :--- |
| `ADMIN_USERNAME` | Initial admin username seeded on startup |
| `ADMIN_PASSWORD` | Initial admin password seeded on startup |
| `JWT_SECRET` | Secret key used to sign JWT tokens |
| `JWT_EXPIRE_MINUTES` | JWT session lifetime in minutes (default `480`) |
| `DATABASE_URL` | SQLite locally (`sqlite:///./secura.db`) or PostgreSQL on Render |
| `INGEST_API_KEY` | API key required in `X-API-Key` header for `POST /ingest` |
| `OPENAI_API_KEY` | OpenAI API key (optional; falls back to templates if omitted) |
| `OPENAI_MODEL` | OpenAI model name (default `gpt-4o-mini`) |
| `TELEGRAM_BOT_TOKEN` | Optional Telegram bot token for High/Critical alerts |
| `TELEGRAM_CHAT_ID` | Optional Telegram chat ID for alerts |
| `FRONTEND_URL` | Comma-separated allowed CORS origins |
| `SIM_AUTOSTART` | Automatically start synthetic normal traffic on startup (`true`/`false`) |
| `SIM_DEFAULT_RATE` | Default normal synthetic events per second |

### Frontend (`frontend/.env.example`)
| Variable | Purpose |
| :--- | :--- |
| `VITE_API_URL` | Base URL of the FastAPI backend (e.g. `http://127.0.0.1:8000` locally or Render backend URL in production) |

---

## 7. Implemented API Endpoints (Phases 1–5)
- `GET /health` — Server and database health check
- `POST /auth/login` / `GET /auth/me` — JWT login and user profile
- `POST /ingest` — Ingest 1 or batch of JSON, Nginx, or SSH logs (`X-API-Key` required)
- `GET /events` — List normalized & labeled events (JWT required)
- `GET /stats` — Live dashboard KPIs, timeline, breakdown, top attackers, and geo markers (JWT required)
- `GET /simulator/status` / `POST /simulator/start` / `POST /simulator/stop` / `POST /simulator/attack/{type}` — Synthetic simulator controls
- `GET /ml/status` / `POST /ml/retrain` — IsolationForest status & admin retraining
- `GET /incidents` / `GET /incidents/{id}` / `POST /incidents/{id}/block` / `POST /incidents/{id}/resolve` / `POST /incidents/{id}/explain` — Incident management & AI explanation
- `GET /blocked-ips` / `DELETE /blocked-ips/{ip}` — Simulated IP blocklist management
- `POST /chat` / `POST /chat/confirm-block` — Tool-using AI security chatbot with IP block confirmation
- `GET /report/daily` / `POST /report/generate` — Daily security report retrieval & generation
- `GET /stream` — Authenticated Server-Sent Events live stream (JWT required via `Authorization` header)

---

## 8. Running Tests & Production Build
- **Backend Tests** (`backend/`):
  ```powershell
  cd backend
  .\.venv\Scripts\pytest -v
  ```
- **Frontend Tests & Build** (`frontend/`):
  ```powershell
  cd frontend
  npm test
  npm run build
  ```

---

## 9. Known Limitations (Current)
- For this university demo, JWT access tokens are stored in `localStorage` so cross-origin Render static site deployment works cleanly; tokens are never placed in URLs, and production enterprise apps should prefer `HttpOnly` SameSite cookies.
- Render deployment blueprint (`render.yaml`) and final end-to-end acceptance audit are scheduled for Phase 6.
- Synthetic traffic and simulated IP blocking are for monitoring demonstration only and do not alter host/network firewalls.
