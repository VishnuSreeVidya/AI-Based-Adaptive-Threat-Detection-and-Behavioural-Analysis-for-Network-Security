from pydantic_settings import BaseSettings
from pydantic import Field

class Settings(BaseSettings):
    APP_NAME: str = "AI-Adaptive-Threat-Detection"
    APP_ENV: str = "development"
    DEBUG: bool = True
    SECRET_KEY: str = "change-me-in-production"
    ALLOWED_HOSTS: str = "*"
    DATABASE_URL: str = "postgresql+psycopg2://user:password@localhost:5432/threat_detection"

    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
