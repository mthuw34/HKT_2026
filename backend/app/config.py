import logging
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def secret(name):
    value = os.environ.get(name)
    if value:
        return value
    if os.environ.get("APP_ENV", "development").lower() == "production":
        raise RuntimeError(f"{name} is required in production")
    logging.getLogger(__name__).warning("DEMO: generated ephemeral %s", name)
    return secrets.token_urlsafe(32)

@dataclass
class Settings:
    jwt_secret: str = field(default_factory=lambda: secret("JWT_SECRET"))
    indicator_pepper: str = field(default_factory=lambda: secret("INDICATOR_PEPPER"))
    encryption_key: str = field(default_factory=lambda: secret("ENCRYPTION_KEY"))
    db_path: str = field(default_factory=lambda: os.environ.get("DB_PATH", str(ROOT / "var/familyshield.db")))
    llm_model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL", "claude-sonnet-5-5"))
    anthropic_api_key: str | None = field(default_factory=lambda: os.environ.get("ANTHROPIC_API_KEY") or None)
    green_max: int = field(default_factory=lambda: int(os.environ.get("GREEN_MAX", "30")))
    yellow_max: int = field(default_factory=lambda: int(os.environ.get("YELLOW_MAX", "65")))

    def __post_init__(self):
        if not 0 <= self.green_max < self.yellow_max < 100:
            raise ValueError("Invalid risk thresholds")

settings = Settings()
