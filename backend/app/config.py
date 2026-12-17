"""Application settings loaded from environment variables and optional .env file."""

import logging
import secrets
from pathlib import Path
from typing import List

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


class Settings(BaseSettings):
    """Centralized configuration for SecuraAI backend."""

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE) if _ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Admin bootstrap (never hardcoded; must be supplied via environment to seed)
    ADMIN_USERNAME: str = ""
    ADMIN_PASSWORD: str = ""

    # Authentication
    JWT_SECRET: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480

    # Database
    DATABASE_URL: str = "sqlite:///./secura.db"

    # External log ingestion
    INGEST_API_KEY: str = ""
    MAX_INGEST_BATCH_SIZE: int = 500
    MAX_RAW_LOG_LENGTH: int = 8192

    # OpenAI (optional in Phases 1-3)
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"

    # Optional Telegram notifications
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_CHAT_ID: str = ""

    # Optional UltraMSG WhatsApp notifications
    ULTRAMSG_INSTANCE_ID: str = ""
    ULTRAMSG_TOKEN: str = ""
    MY_WHATSAPP_TO: str = ""
    WHATSAPP_COOLDOWN_SEC: int = 120

    # CORS
    FRONTEND_URL: str = "http://localhost:5173"

    # Simulator
    SIM_AUTOSTART: bool = False
    SIM_DEFAULT_RATE: float = 5.0

    # Rule-based detection thresholds
    BRUTE_FORCE_THRESHOLD: int = 10
    BRUTE_FORCE_WINDOW_SEC: int = 60
    PORT_SCAN_THRESHOLD: int = 15
    PORT_SCAN_WINDOW_SEC: int = 30
    DDOS_MIN_EVENTS: int = 30
    DDOS_MIN_UNIQUE_IPS: int = 8
    DDOS_WINDOW_SEC: int = 15

    # Machine Learning (IsolationForest)
    ML_MODEL_PATH: str = str(
        Path(__file__).resolve().parent.parent / "models" / "isolation_forest.joblib"
    )
    ML_TRAINING_EVENTS: int = 6000
    ML_CONTAMINATION: float = 0.01

    # Incident management & SSE streaming
    INCIDENT_GROUP_WINDOW_SEC: int = 300
    SSE_QUEUE_MAXSIZE: int = 100
    SSE_HEARTBEAT_SEC: float = 15.0

    # LLM & Chatbot settings
    LLM_TIMEOUT_SEC: float = 20.0
    LLM_MAX_RETRIES: int = 2
    CHAT_MAX_HISTORY: int = 10
    CHAT_RATE_LIMIT_PER_MIN: int = 20

    @model_validator(mode="after")
    def _ensure_runtime_jwt_secret(self) -> "Settings":
        if not self.JWT_SECRET:
            # Generate an ephemeral secret per process so no static secret exists in code.
            self.JWT_SECRET = secrets.token_urlsafe(32)
            if not self.DATABASE_URL.startswith("sqlite"):
                logger.error(
                    "JWT_SECRET is not set with a non-SQLite database; "
                    "sessions will break across restarts or workers. Set JWT_SECRET!"
                )
            else:
                logger.warning(
                    "JWT_SECRET is not set; generated an ephemeral runtime secret. "
                    "Set JWT_SECRET in environment variables for persistent sessions."
                )
        return self

    @property
    def cors_origins(self) -> List[str]:
        origins = [
            origin.strip().rstrip("/")
            for origin in self.FRONTEND_URL.split(",")
            if origin.strip()
        ]
        return origins or ["http://localhost:5173"]


settings = Settings()
