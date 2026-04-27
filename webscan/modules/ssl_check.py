"""TLS/SSL configuration checks."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from rich.console import Console

from webscan.config import settings
from webscan.core.models import Finding


def scan(url: str, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Analisando TLS/SSL...[/]")

    parsed = urlparse(url)
    if parsed.scheme != "https":
        finding = Finding(
            module="ssl",
            title="HTTPS não utilizado",
            severity="high",
            description="Alvo usa HTTP sem TLS.",
            recommendation="Publicar aplicação exclusivamente por HTTPS e redirecionar HTTP para HTTPS.",
            url=url,
        )
        if console:
            console.print("  [red][!][/] HTTPS não utilizado\n")
        return [finding]

    host = parsed.hostname
    port = parsed.port or 443
    if not host:
        return []

    findings: list[Finding] = []
    context = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=settings.request_timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
                protocol = tls.version()
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                module="ssl",
                title="Certificado TLS inválido",
                severity="high",
                description="Certificado não passou na validação da cadeia de confiança.",
                evidence=str(exc),
                recommendation="Instalar certificado válido emitido por CA confiável.",
                url=url,
            )
        )
        if console:
            console.print(f"  [red][!][/] Certificado inválido: {exc}\n")
        return findings
    except Exception as exc:
        findings.append(
            Finding(
                module="ssl",
                title="Falha ao validar TLS",
                severity="medium",
                description="Não foi possível estabelecer conexão TLS para validar certificado.",
                evidence=str(exc),
                recommendation="Verificar disponibilidade TLS e configuração de rede.",
                url=url,
            )
        )
        if console:
            console.print(f"  [yellow][!][/] Falha TLS: {exc}\n")
        return findings

    expiry = _parse_cert_expiry(cert.get("notAfter"))
    if expiry:
        days_left = (expiry - datetime.now(timezone.utc)).days
        if days_left < 0:
            findings.append(
                Finding(
                    module="ssl",
                    title="Certificado TLS expirado",
                    severity="critical",
                    description="Certificado TLS está expirado.",
                    evidence=f"Expirou em {expiry.isoformat()}",
                    recommendation="Renovar certificado imediatamente.",
                    url=url,
                )
            )
        elif days_left <= 30:
            findings.append(
                Finding(
                    module="ssl",
                    title="Certificado TLS próximo de expirar",
                    severity="medium",
                    description="Certificado TLS expira em menos de 30 dias.",
                    evidence=f"Expira em {expiry.isoformat()} ({days_left} dias)",
                    recommendation="Renovar certificado antes do vencimento.",
                    url=url,
                )
            )

    if protocol in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                module="ssl",
                title="Protocolo TLS obsoleto",
                severity="high",
                description=f"Servidor negociou protocolo obsoleto: {protocol}.",
                evidence=f"Protocol: {protocol}",
                recommendation="Desabilitar TLS 1.0/1.1 e manter TLS 1.2+.",
                url=url,
            )
        )

    if cipher and ("RC4" in cipher[0] or "3DES" in cipher[0]):
        findings.append(
            Finding(
                module="ssl",
                title="Cipher TLS fraco",
                severity="high",
                description=f"Servidor negociou cipher fraco: {cipher[0]}.",
                evidence=f"Cipher: {cipher}",
                recommendation="Remover ciphers legados e priorizar suites modernas.",
                url=url,
            )
        )

    if console:
        if findings:
            for finding in findings:
                console.print(f"  [yellow][!][/] {finding.description}")
        else:
            console.print("  [green][✓][/] TLS válido")
        console.print(f"  → {len(findings)} problemas encontrados\n")
    return findings


def _parse_cert_expiry(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
    return parsed.replace(tzinfo=timezone.utc)
