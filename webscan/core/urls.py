"""URL normalization helpers."""

from __future__ import annotations

from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    value = url.strip()
    if not value:
        raise ValueError("URL alvo não pode estar vazia")

    parsed = urlparse(value)
    if not parsed.scheme:
        value = f"https://{value}"
        parsed = urlparse(value)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL alvo deve usar http ou https")
    if not parsed.netloc:
        raise ValueError("URL alvo inválida")

    return value.rstrip("/")


def host_from_url(url: str) -> str:
    return urlparse(normalize_url(url)).netloc
