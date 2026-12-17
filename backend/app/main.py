"""FastAPI application entrypoint, lifecycle management, and core health endpoint."""

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import seed_admin_user
from app.config import settings
from app.db import Base, SessionLocal, engine, get_db
from app.detection.engine import process_events, set_post_detection_hook
from app.detection.ml import ml_detector
from app.explainer import explain_incident_hook
from app.incidents import handle_detection_batch, set_incident_explainer_hook
from app.routers import auth, chat, events, incidents, ingest, ml, reports, simulator, stats, stream
from app.schemas import HealthResponse
from app.simulator.runner import simulator_runner
from app.stream_manager import stream_manager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize schema if unmigrated, seed admin user, load ML model, and manage simulator."""
    stream_manager.bind_loop(asyncio.get_running_loop())

    if not inspect(engine).has_table("users"):
        Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_admin_user(db)
    finally:
        db.close()

    # Load compatible IsolationForest model or initialize safely without crashing startup
    await asyncio.to_thread(ml_detector.load_or_initialize, True)

    # Wire unified detection -> incident manager -> AI explainer -> SSE pipeline
    set_incident_explainer_hook(explain_incident_hook)
    set_post_detection_hook(handle_detection_batch)
    ingest.set_post_ingest_hook(process_events)
    simulator_runner.set_detection_hook(process_events)

    if settings.SIM_AUTOSTART:
        logger.info("SIM_AUTOSTART=true; starting synthetic normal traffic simulator.")
        await simulator_runner.start()

    try:
        yield
    finally:
        await simulator_runner.stop()


app = FastAPI(
    title="SecuraAI API",
    description="AI-Powered Cybersecurity Monitoring & Mini SOC Platform",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

app.include_router(auth.router)
app.include_router(ingest.router)
app.include_router(events.router)
app.include_router(incidents.router)
app.include_router(stats.router)
app.include_router(simulator.router)
app.include_router(ml.router)
app.include_router(chat.router)
app.include_router(reports.router)
app.include_router(stream.router)


@app.get("/health", response_model=HealthResponse, tags=["Core"])
def health_check(db: Session = Depends(get_db)):
    """Verify application and database connectivity."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "error", "database": "unavailable", "app": "SecuraAI"},
        )
    return HealthResponse(status="ok", database="connected")
