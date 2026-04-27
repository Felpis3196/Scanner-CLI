"""Global configuration for WebScan."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
WORDLIST_DIR = BASE_DIR / "wordlists"
REPORT_DIR = BASE_DIR / "report"


@dataclass(frozen=True)
class Settings:
    """Runtime settings shared by CLI, API and scanner modules."""

    request_timeout: float = 8.0
    auth_timeout: float = 5.0
    endpoint_timeout: float = 5.0
    max_threads: int = 50
    default_threads: int = 10
    max_auth_attempts: int = 20
    verify_tls: bool = False
    user_agent: str = "WebScan/0.1 (+authorized-security-testing)"


settings = Settings()
