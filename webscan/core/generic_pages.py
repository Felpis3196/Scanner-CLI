"""Helpers for detecting generic not-found pages."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
import re
from typing import Any
from uuid import uuid4

from webscan.config import settings
from webscan.core.http import build_session


REDIRECT_CODES = {301, 302, 303, 307, 308}
SOFT_404_SIMILARITY = 0.92
SOFT_404_SIZE_TOLERANCE = 0.15


@dataclass(frozen=True)
class GenericResponse:
    """Baseline for the target's generic not-found page."""

    status_code: int
    final_url: str
    body: str
    size: int


def fetch_generic_response(base_url: str) -> GenericResponse | None:
    canary_path = f"/.webscan-not-found-{uuid4().hex}"
    target = base_url.rstrip("/") + canary_path
    session = build_session()

    try:
        response = session.get(
            target,
            timeout=settings.endpoint_timeout,
            verify=settings.verify_tls,
            allow_redirects=True,
        )
    except Exception:
        return None

    body = normalize_body(response.text)
    if not body:
        return None

    return GenericResponse(
        status_code=response.status_code,
        final_url=response.url,
        body=body,
        size=len(response.content),
    )


def matches_generic_response(response: Any, generic_response: GenericResponse | None) -> bool:
    if not generic_response:
        return False

    body = normalize_body(response.text)
    if not body:
        return False

    size_delta = abs(len(response.content) - generic_response.size)
    size_limit = max(200, int(generic_response.size * SOFT_404_SIZE_TOLERANCE))
    if size_delta > size_limit:
        return False

    similarity = SequenceMatcher(None, body, generic_response.body).ratio()
    return similarity >= SOFT_404_SIMILARITY


def normalize_body(body: str) -> str:
    normalized = body.lower()
    normalized = re.sub(r"<script\b[^>]*>.*?</script>", " ", normalized, flags=re.DOTALL)
    normalized = re.sub(r"<style\b[^>]*>.*?</style>", " ", normalized, flags=re.DOTALL)
    normalized = re.sub(r"<[^>]+>", " ", normalized)
    normalized = re.sub(r"webscan-not-found-[a-f0-9]+", "webscan-not-found", normalized)
    normalized = re.sub(
        r"\b(para|for|path|url|rota|endereco|endereço)\s*:\s*[/\w.\-?=&%]+",
        r"\1: requested-path",
        normalized,
    )
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized.strip()
