"""Endpoint discovery checks."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.progress import Progress

from webscan.config import WORDLIST_DIR, settings
from webscan.core.generic_pages import (
    GenericResponse,
    REDIRECT_CODES,
    fetch_generic_response,
    matches_generic_response,
)
from webscan.core.http import build_session
from webscan.core.models import Finding


INTERESTING_CODES = {
    200: ("high", "Endpoint acessível publicamente"),
    401: ("medium", "Requer autenticação; endpoint existe"),
    403: ("medium", "Acesso negado; endpoint existe"),
    301: ("info", "Redirecionamento"),
    302: ("info", "Redirecionamento"),
    303: ("info", "Redirecionamento"),
    307: ("info", "Redirecionamento"),
    308: ("info", "Redirecionamento"),
    500: ("high", "Erro interno; pode indicar vulnerabilidade"),
}

HIGH_VALUE_PATHS = [
    "/admin",
    "/admin/config",
    "/admin/deploy",
    "/admin/login",
    "/.env",
    "/.git/config",
    "/config.json",
    "/api/config",
    "/backup",
    "/backup.zip",
    "/db.sqlite",
    "/phpinfo.php",
    "/wp-admin",
    "/wp-config.php",
    "/server-status",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/swagger",
    "/api-docs",
    "/openapi.json",
]

def scan(url: str, threads: int = settings.default_threads, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Descobrindo endpoints...[/]")

    paths = load_wordlist()
    findings: list[Finding] = []
    max_workers = max(1, min(threads, settings.max_threads))
    generic_response = fetch_generic_response(url)

    progress = Progress(console=console) if console else None
    if progress:
        progress.start()
        task = progress.add_task("Scanning...", total=len(paths))
    else:
        task = None

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(check_endpoint, url, path, generic_response): path for path in paths}
            for future in as_completed(futures):
                finding = future.result()
                if progress and task is not None:
                    progress.advance(task)
                if not finding:
                    continue
                findings.append(finding)
                if console:
                    color = "red" if finding.severity in {"critical", "high"} else "yellow"
                    console.print(
                        f"  [{color}][{finding.status_code}][/] {finding.url} "
                        f"({finding.metadata.get('size', 0)}b) — {finding.description}"
                    )
    finally:
        if progress:
            progress.stop()

    if console:
        console.print(f"  → {len(findings)} endpoints interessantes\n")
    return findings


def check_endpoint(base_url: str, path: str, generic_response: GenericResponse | None = None) -> Finding | None:
    target = base_url.rstrip("/") + path
    session = build_session()
    try:
        response = session.get(
            target,
            timeout=settings.endpoint_timeout,
            verify=settings.verify_tls,
            allow_redirects=False,
        )
    except Exception:
        return None

    if response.status_code not in INTERESTING_CODES:
        return None

    comparison_response = response
    if response.status_code in REDIRECT_CODES:
        try:
            comparison_response = session.get(
                target,
                timeout=settings.endpoint_timeout,
                verify=settings.verify_tls,
                allow_redirects=True,
            )
        except Exception:
            comparison_response = response

    if matches_generic_response(comparison_response, generic_response):
        return None

    severity, description = INTERESTING_CODES[response.status_code]
    if path in HIGH_VALUE_PATHS and response.status_code == 200:
        severity = "critical"
        description = "Rota sensível acessível sem autenticação"

    return Finding(
        module="endpoints",
        title=f"Endpoint encontrado: {path}",
        severity=severity,
        description=description,
        evidence=f"HTTP {response.status_code}; tamanho {len(response.content)} bytes",
        recommendation="Validar necessidade do endpoint e exigir autenticação quando aplicável.",
        url=target,
        status_code=response.status_code,
        metadata={"path": path, "size": len(response.content)},
    )


def load_wordlist() -> list[str]:
    paths = list(HIGH_VALUE_PATHS)
    wordlist_path = WORDLIST_DIR / "endpoints.txt"

    if wordlist_path.exists():
        paths.extend(
            line.strip()
            for line in wordlist_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        )

    normalized = {path if path.startswith("/") else f"/{path}" for path in paths}
    return sorted(normalized)
