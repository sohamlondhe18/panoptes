from pathlib import Path
from typing import List
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Centralized application settings loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    APP_NAME: str = "Panoptes"
    APP_VERSION: str = "0.1.0"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Security & Authentication
    JWT_SECRET_KEY: str = "dev-only-insecure-default-override-in-env"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=120, ge=5, le=1440)
    AUTH_REQUIRED_FOR_READS: bool = False
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120
    BOOTSTRAP_ADMIN_USERNAME: str = ""
    BOOTSTRAP_ADMIN_EMAIL: str = ""
    BOOTSTRAP_ADMIN_PASSWORD: str = ""
    PUBLIC_REGISTRATION_ENABLED: bool = False
    AUTH_RATE_LIMIT_REQUESTS_PER_MINUTE: int = Field(default=10, ge=1, le=120)
    REGEX_MATCH_TIMEOUT_SECONDS: float = Field(default=0.025, gt=0.0, le=1.0)
    MAX_USER_REGEX_LENGTH: int = Field(default=512, ge=16, le=4096)
    MAX_CONFIGURED_RULES: int = Field(default=100, ge=1, le=500)
    MAX_RULE_CONFIG_BYTES: int = Field(default=131072, ge=1024, le=1048576)

    # Database (PostgreSQL primary; SQLite fallback for local tests)
    DATABASE_URL: str = f"sqlite:///{(BACKEND_DIR / 'panoptes_dev.db').as_posix()}"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_ENABLED: bool = False

    # Retention & Privacy
    PROMPT_RETENTION_DAYS: int = 30
    STORE_RAW_PROMPT_ENCRYPTED: bool = False
    PROMPT_ENCRYPTION_KEY: str = ""

    # Layer 1: Rules Engine
    RULES_CONFIG_PATH: str = str(BACKEND_DIR / "app" / "services" / "detection" / "rules_config.yaml")

    # Layer 2: BERT Classifier
    BERT_MODEL_NAME: str = "bert-base-uncased"
    BERT_CHECKPOINT_DIR: str = str(BACKEND_DIR.parent / "ml" / "models" / "checkpoints" / "panoptes_bert")
    BERT_ENABLED: bool = True
    BERT_MAX_LENGTH: int = 256

    # Layer 3: Meta Prompt Guard 2
    PROMPT_GUARD_MODEL_ID: str = "meta-llama/Llama-Prompt-Guard-2-86M"
    PROMPT_GUARD_ENABLED: bool = True
    HF_TOKEN: str = ""

    # Layer 4: Security LLM Analysis
    SECURITY_LLM_ENABLED: bool = True
    SECURITY_LLM_PROVIDER: str = "none"  # none | openai_compatible | ollama | huggingface_inference
    SECURITY_LLM_BASE_URL: str = "https://api.openai.com/v1"
    SECURITY_LLM_API_KEY: str = ""
    SECURITY_LLM_MODEL: str = "Qwen/Qwen2.5-7B-Instruct"
    SECURITY_LLM_TIMEOUT_SECONDS: int = 15

    # Target LLM Gateway
    TARGET_LLM_PROVIDER: str = "mock"  # mock | openai_compatible | ollama
    TARGET_LLM_BASE_URL: str = "https://api.openai.com/v1"
    TARGET_LLM_API_KEY: str = ""
    TARGET_LLM_MODEL: str = "mock-target-llm-v1"
    TARGET_LLM_TIMEOUT_SECONDS: int = 20

    # Risk Fusion Thresholds (initial configurable thresholds, not validated scientific thresholds)
    RISK_LOW_MAX: int = Field(default=29, ge=0, le=100)
    RISK_MEDIUM_MAX: int = Field(default=59, ge=0, le=100)
    RISK_HIGH_MAX: int = Field(default=79, ge=0, le=100)
    CONVERSATION_RETENTION_TURNS: int = Field(default=20, ge=1, le=200)

    @model_validator(mode="after")
    def validate_production_security(self):
        if self.STORE_RAW_PROMPT_ENCRYPTED:
            if not self.PROMPT_ENCRYPTION_KEY:
                raise ValueError("Set PROMPT_ENCRYPTION_KEY when STORE_RAW_PROMPT_ENCRYPTED=true.")
            try:
                from cryptography.fernet import Fernet

                Fernet(self.PROMPT_ENCRYPTION_KEY.encode("utf-8"))
            except Exception as exc:
                raise ValueError("PROMPT_ENCRYPTION_KEY must be a valid Fernet key.") from exc
        if self.APP_ENV.lower() == "production":
            if self.JWT_SECRET_KEY == "dev-only-insecure-default-override-in-env":
                raise ValueError("Set a unique JWT_SECRET_KEY when APP_ENV=production.")
            if len(self.JWT_SECRET_KEY.encode("utf-8")) < 32:
                raise ValueError("JWT_SECRET_KEY must be at least 32 bytes when APP_ENV=production.")
            if not (self.BOOTSTRAP_ADMIN_USERNAME and self.BOOTSTRAP_ADMIN_EMAIL and self.BOOTSTRAP_ADMIN_PASSWORD):
                raise ValueError("Set BOOTSTRAP_ADMIN_USERNAME, BOOTSTRAP_ADMIN_EMAIL, and BOOTSTRAP_ADMIN_PASSWORD for the initial production administrator.")
            if len(self.BOOTSTRAP_ADMIN_PASSWORD) < 12:
                raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters in production.")
            if not self.is_postgres:
                raise ValueError("DATABASE_URL must use PostgreSQL when APP_ENV=production.")
            if self.DEBUG:
                raise ValueError("Set DEBUG=false when APP_ENV=production.")
            if "*" in self.cors_origins_list:
                raise ValueError("CORS_ORIGINS must list explicit origins when APP_ENV=production.")
            if self.PUBLIC_REGISTRATION_ENABLED:
                raise ValueError("PUBLIC_REGISTRATION_ENABLED must remain false in production.")
        return self

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def is_postgres(self) -> bool:
        return self.DATABASE_URL.startswith("postgresql")


settings = Settings()
