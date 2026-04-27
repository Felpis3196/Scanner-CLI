"""CORS misconfiguration checks."""

from __future__ import annotations

from rich.console import Console

from webscan.config import settings
from webscan.core.http import build_session
from webscan.core.models import Finding


def scan(url: str, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Verificando configuração CORS...[/]")

    findings: list[Finding] = []
    payloads = ["https://evil.com", "null", f"{url.rstrip('/')}.evil.com"]
    session = build_session()

    for origin in payloads:
        try:
            response = session.get(
                url,
                headers={"Origin": origin},
                timeout=settings.request_timeout,
                verify=settings.verify_tls,
            )
        except Exception:
            continue

        allow_origin = response.headers.get("Access-Control-Allow-Origin", "")
        allow_credentials = response.headers.get("Access-Control-Allow-Credentials", "")
        if allow_origin not in {origin, "*"}:
            continue

        severity = "critical" if allow_credentials.lower() == "true" else "high"
        findings.append(
            Finding(
                module="cors",
                title="CORS permite origem não confiável",
                severity=severity,
                description=f"CORS aceita origem '{origin}'.",
                evidence=f"Access-Control-Allow-Origin: {allow_origin}; Access-Control-Allow-Credentials: {allow_credentials}",
                recommendation="Permitir apenas origens confiáveis e evitar credentials com origem dinâmica ou wildcard.",
                url=url,
                status_code=response.status_code,
            )
        )
        if console:
            console.print(f"  [red][!][/] CORS aceita origem: {origin}")
            if allow_credentials.lower() == "true":
                console.print("  [red][CRÍTICO][/] Allow-Credentials: true — cookies podem ser expostos")

    if console and not findings:
        console.print("  [green][✓][/] CORS configurado corretamente")
    if console:
        console.print(f"  → {len(findings)} problemas encontrados\n")
    return findings
