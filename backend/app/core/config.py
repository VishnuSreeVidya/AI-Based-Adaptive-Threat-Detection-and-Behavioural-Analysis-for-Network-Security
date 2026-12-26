import math

from pydantic_settings import BaseSettings
from pydantic import Field, field_validator

# Standard Python logging level names. Any other value normalises to INFO so a
# misconfigured LOG_LEVEL can never crash application startup.
_LOG_LEVELS = frozenset({"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"})

# Fallbacks used when an environment value is blank or malformed. Settings() is
# constructed at import time, so a validation error would abort startup; each
# tolerant validator below repairs the value to its documented default instead.
_DEFAULT_MONITORING_WINDOW_INTERVAL = 3.0
_DEFAULT_DEBUG = True
_DEBUG_TRUE_VALUES = frozenset({"1", "true", "t", "yes", "y", "on"})
_DEBUG_FALSE_VALUES = frozenset({"0", "false", "f", "no", "n", "off"})


class Settings(BaseSettings):
    APP_NAME: str = "AI-Adaptive-Threat-Detection"
    APP_ENV: str = "development"
    DEBUG: bool = True
    SECRET_KEY: str = "change-me-in-production"
    ALLOWED_HOSTS: str = "*"
    DATABASE_URL: str = "postgresql+psycopg2://user:password@localhost:5432/threat_detection"
    # Console-only logging level consumed by backend/app/main.py.
    LOG_LEVEL: str = "INFO"
    # Automatic monitoring window production interval (seconds).
    MONITORING_WINDOW_INTERVAL: float = 3.0

    @field_validator("LOG_LEVEL", mode="before")
    @classmethod
    def _normalise_log_level(cls, value: object) -> str:
        text = str(value or "").strip().upper()
        return text if text in _LOG_LEVELS else "INFO"

    @field_validator("MONITORING_WINDOW_INTERVAL", mode="before")
    @classmethod
    def _normalise_monitoring_window_interval(cls, value: object) -> float:
        # Blank, non-numeric or non-finite (nan/inf) values fall back to the
        # documented default. Non-positive values are rejected as well: this
        # value is the automatic-window rate limit, and 0 or a negative number
        # would disable that limit and produce windows on every short tick.
        try:
            interval = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return _DEFAULT_MONITORING_WINDOW_INTERVAL
        if not math.isfinite(interval) or interval <= 0.0:
            return _DEFAULT_MONITORING_WINDOW_INTERVAL
        return interval

    @field_validator("DEBUG", mode="before")
    @classmethod
    def _normalise_debug(cls, value: object) -> bool:
        # Accept the usual boolean spellings; anything unrecognised (including
        # blank) falls back to the declared default instead of raising, so a
        # malformed flag can never abort startup.
        if isinstance(value, bool):
            return value
        text = str(value or "").strip().lower()
        if text in _DEBUG_TRUE_VALUES:
            return True
        if text in _DEBUG_FALSE_VALUES:
            return False
        return _DEFAULT_DEBUG

    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
