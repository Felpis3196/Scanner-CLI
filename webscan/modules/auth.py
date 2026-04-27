"""Authentication weakness checks."""

from __future__ import annotations

import time
from collections.abc import Callable

from rich.console import Console

from webscan.config import settings
from webscan.core.http import build_session
from webscan.core.models import Finding
from webscan.core.urls import host_from_url


def scan(url: str, console: Console | None = None) -> list[Finding]:
    if console:
        console.print("[bold]→ Testando falhas de autenticação...[/]")

    findings: list[Finding] = []
    tests: list[tuple[str, Callable[[str], Finding | None]]] = [
        ("User Enumeration", check_user_enumeration),
        ("Timing Attack", check_timing_attack),
        ("Rate Limiting", check_rate_limiting),
    ]

    for name, test_fn in tests:
        if console:
            console.print(f"  Testando {name}...")
        finding = test_fn(url)
        if finding:
            findings.append(finding)
            if console:
                color = "red" if finding.severity == "high" else "yellow"
                console.print(f"  [{color}][!][/] {finding.description}")
                console.print(f"      Evidência: {finding.evidence}")
        elif console:
            console.print(f"  [green][✓][/] {name} — ok")

    if console:
        console.print(f"  → {len(findings)} problemas encontrados\n")
    return findings


def check_user_enumeration(url: str) -> Finding | None:
    endpoints = ["/forgot", "/forget", "/recovery", "/reset-password", "/api/forgot"]
    fake_email = "usuario_inexistente_xyz123@example.invalid"
    candidate_email = f"admin@{host_from_url(url)}"
    session = build_session()

    for endpoint in endpoints:
        target = url.rstrip("/") + endpoint
        try:
            fake_response = session.post(
                target,
                json={"email": fake_email},
                timeout=settings.auth_timeout,
                verify=settings.verify_tls,
            )
            candidate_response = session.post(
                target,
                json={"email": candidate_email},
                timeout=settings.auth_timeout,
                verify=settings.verify_tls,
            )
        except Exception:
            continue

        if _responses_differ(fake_response.status_code, fake_response.text, candidate_response.status_code, candidate_response.text):
            return Finding(
                module="auth",
                title="Possível enumeração de usuários",
                severity="medium",
                description=f"Endpoint {endpoint} retorna respostas diferentes para emails candidatos e inválidos.",
                evidence=(
                    f"Email falso: HTTP {fake_response.status_code}, {len(fake_response.text)} chars | "
                    f"Email candidato: HTTP {candidate_response.status_code}, {len(candidate_response.text)} chars"
                ),
                recommendation="Padronizar status, corpo e tempo de resposta para fluxos de recuperação de conta.",
                url=target,
                status_code=candidate_response.status_code,
            )
    return None


def check_timing_attack(url: str) -> Finding | None:
    target = url.rstrip("/") + "/login"
    session = build_session()
    fake_times: list[float] = []
    candidate_times: list[float] = []

    for _ in range(5):
        try:
            start = time.perf_counter()
            session.post(
                target,
                json={"email": "naoexiste@example.invalid", "password": "senha123"},
                timeout=settings.auth_timeout,
                verify=settings.verify_tls,
            )
            fake_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            session.post(
                target,
                json={"email": f"admin@{host_from_url(url)}", "password": "senha123"},
                timeout=settings.auth_timeout,
                verify=settings.verify_tls,
            )
            candidate_times.append(time.perf_counter() - start)
        except Exception:
            continue

    if not fake_times or not candidate_times:
        return None

    avg_fake = sum(fake_times) / len(fake_times)
    avg_candidate = sum(candidate_times) / len(candidate_times)
    diff = abs(avg_fake - avg_candidate)

    if diff <= 0.2:
        return None

    return Finding(
        module="auth",
        title="Possível timing attack em login",
        severity="low",
        description="Diferença de tempo de resposta pode indicar usuários válidos.",
        evidence=f"Email falso: {avg_fake:.3f}s | Email candidato: {avg_candidate:.3f}s | Diff: {diff:.3f}s",
        recommendation="Executar validações em tempo constante e padronizar respostas de autenticação.",
        url=target,
    )


def check_rate_limiting(url: str) -> Finding | None:
    target = url.rstrip("/") + "/login"
    session = build_session()

    for attempt in range(settings.max_auth_attempts):
        try:
            response = session.post(
                target,
                json={"email": "teste@example.invalid", "password": f"senha{attempt}"},
                timeout=settings.auth_timeout,
                verify=settings.verify_tls,
            )
        except Exception:
            return None

        if response.status_code in {423, 429}:
            return None

    return Finding(
        module="auth",
        title="Sem rate limiting aparente",
        severity="high",
        description="/login não bloqueou múltiplas tentativas consecutivas; risco de brute force.",
        evidence=f"{settings.max_auth_attempts} requisições consecutivas sem bloqueio HTTP 423/429.",
        recommendation="Aplicar rate limiting por IP, conta e janela de tempo; registrar tentativas suspeitas.",
        url=target,
    )


def _responses_differ(fake_status: int, fake_text: str, candidate_status: int, candidate_text: str) -> bool:
    return fake_status != candidate_status or fake_text.strip() != candidate_text.strip()
