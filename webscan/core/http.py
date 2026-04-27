"""HTTP helpers used by scanner modules."""

from __future__ import annotations

import urllib3
from requests import Session

from webscan.config import settings


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def build_session() -> Session:
    """Create a configured requests session."""

    session = Session()
    session.headers.update(
        {
            "User-Agent": settings.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        }
    )
    return session
