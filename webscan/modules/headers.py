"""Security header checks."""

from __future__ import annotations

from rich.console import Console

from webscan.config import settings
from webscan.core.http import build_session
from webscan.core.models import Finding


HEADERS_CHECK = {
    "Strict-Transport-Security": {
        "severity": "high",
        "description": "HSTS não configurado; permite downgrade para HTTP.",
        "recommendation": "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "description": "Sem proteção contra clickjacking.",
        "recommendation": "Adicionar X-Frame-Options: DENY ou SAMEORIGIN.",
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "description": "MIME sniffing pode estar habilitado.",
        "recommendation": "Adicionar X-Content-Type-Options: nosniff.",
    },
    "Content-Security-Policy": {
        "severity": "high",
        "description": "Sem Content-Security-Policy para reduzir impacto de XSS.",
        "recommendation": "Configurar CSP compatível com a aplicação.",
    },
    "Permissions-Policy": {
        "severity": "low",
        "description": "Sem controle explícito de permissões do browser.",
        "recommendation": "Adicionar Permissions-Policy restritiva.",
    },
    "Referrer-Policy": {
        "severity": "low",
        "description": "Sem política de envio de referrer.",
        "recommendation": "Adicionar Referrer-Policy: strict-origin-when-cross-origin.",
    },
}

WEAK_HEADERS = {
    "Server": "Versão do servidor exposta",
    "X-Powered-By": "Tecnologia backend exposta",
    "X-AspNet-Version": "Versão ASP.NET exposta",
}


def scan(url: str, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Verificando headers de segurança...[/]")

    session = build_session()
    response = session.get(url, timeout=settings.request_timeout, verify=settings.verify_tls)
    response_headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[Finding] = []

    for header, info in HEADERS_CHECK.items():
        if header.lower() in response_headers:
            if console:
                console.print(f"  [green][✓][/] {header}")
            continue

        findings.append(
            Finding(
                module="headers",
                title=f"Header ausente: {header}",
                severity=info["severity"],
                description=info["description"],
                recommendation=info["recommendation"],
                url=url,
            )
        )
        if console:
            console.print(f"  [red][✗][/] {header} — {info['description']}")

    for header, description in WEAK_HEADERS.items():
        value = response_headers.get(header.lower())
        if not value:
            continue
        findings.append(
            Finding(
                module="headers",
                title=f"Header informativo: {header}",
                severity="medium",
                description=f"{description}: {value}",
                evidence=f"{header}: {value}",
                recommendation=f"Remover ou ofuscar o header {header}.",
                url=url,
            )
        )
        if console:
            console.print(f"  [yellow][!][/] {header}: {value}")

    if console:
        console.print(f"  → {len(findings)} problemas encontrados\n")
    return findings
