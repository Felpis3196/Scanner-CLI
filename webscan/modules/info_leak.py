"""Information disclosure checks."""

from __future__ import annotations

from rich.console import Console

from webscan.config import WORDLIST_DIR, settings
from webscan.core.generic_pages import fetch_generic_response, matches_generic_response
from webscan.core.http import build_session
from webscan.core.models import Finding


SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/config.php",
    "/config.json",
    "/backup.zip",
    "/database.sql",
    "/dump.sql",
    "/debug",
    "/phpinfo.php",
    "/server-status",
    "/.DS_Store",
]

ERROR_SIGNATURES = {
    "traceback (most recent call last)": "Stack trace Python exposto",
    "sql syntax": "Erro SQL exposto",
    "mysql_fetch": "Erro MySQL exposto",
    "postgresql": "Erro PostgreSQL exposto",
    "exception": "Mensagem de exceção exposta",
    "stack trace": "Stack trace exposto",
}


def scan(url: str, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Verificando vazamento de informações...[/]")

    findings = []
    session = build_session()
    generic_response = fetch_generic_response(url)

    for path in load_sensitive_paths():
        target = url.rstrip("/") + path
        try:
            response = session.get(
                target,
                timeout=settings.endpoint_timeout,
                verify=settings.verify_tls,
                allow_redirects=False,
            )
        except Exception:
            continue

        if response.status_code == 200 and matches_generic_response(response, generic_response):
            continue

        if response.status_code == 200 and len(response.content) > 0:
            severity = "critical" if path in {"/.env", "/.git/config", "/database.sql", "/dump.sql"} else "high"
            findings.append(
                Finding(
                    module="info_leak",
                    title=f"Arquivo sensível exposto: {path}",
                    severity=severity,
                    description="Arquivo ou rota sensível acessível publicamente.",
                    evidence=f"HTTP 200; tamanho {len(response.content)} bytes",
                    recommendation="Remover arquivo do webroot ou exigir autenticação forte.",
                    url=target,
                    status_code=response.status_code,
                    metadata={"path": path, "size": len(response.content)},
                )
            )
            if console:
                console.print(f"  [red][!][/] {target} exposto")
            continue

        body = response.text[:5000].lower()
        for signature, description in ERROR_SIGNATURES.items():
            if signature not in body:
                continue
            findings.append(
                Finding(
                    module="info_leak",
                    title=description,
                    severity="medium",
                    description=description,
                    evidence=f"Assinatura encontrada: {signature}",
                    recommendation="Desabilitar mensagens detalhadas em produção e registrar erros apenas em logs internos.",
                    url=target,
                    status_code=response.status_code,
                )
            )
            if console:
                console.print(f"  [yellow][!][/] {description}: {target}")
            break

    if console:
        console.print(f"  → {len(findings)} vazamentos encontrados\n")
    return findings


def load_sensitive_paths() -> list[str]:
    paths = list(SENSITIVE_PATHS)
    wordlist_path = WORDLIST_DIR / "sensitive.txt"

    if wordlist_path.exists():
        paths.extend(
            line.strip()
            for line in wordlist_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        )

    normalized = {path if path.startswith("/") else f"/{path}" for path in paths}
    return sorted(normalized)
