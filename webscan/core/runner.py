"""Scan orchestration shared by CLI and API."""

from __future__ import annotations

from datetime import datetime, timezone
from importlib import import_module
from types import ModuleType

from rich.console import Console

from webscan.config import settings
from webscan.core.models import Finding, ScanError, ScanResult
from webscan.core.urls import normalize_url


AVAILABLE_MODULES = ("headers", "endpoints", "auth", "ssl", "info_leak", "cors")
MODULE_IMPORTS = {
    "headers": "webscan.modules.headers",
    "endpoints": "webscan.modules.endpoints",
    "auth": "webscan.modules.auth",
    "ssl": "webscan.modules.ssl_check",
    "info_leak": "webscan.modules.info_leak",
    "cors": "webscan.modules.cors",
}


class ScanRunner:
    """Runs selected modules and returns normalized output."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console

    def run(self, url: str, modules: list[str] | None = None, threads: int = settings.default_threads) -> ScanResult:
        target = normalize_url(url)
        selected_modules = self._resolve_modules(modules)
        safe_threads = max(1, min(threads, settings.max_threads))

        result = ScanResult(
            target=target,
            modules=selected_modules,
            findings_by_module={module: [] for module in selected_modules},
        )
        errors: list[ScanError] = []

        for module_name in selected_modules:
            scanner_module = self._load_module(module_name)
            try:
                findings = self._run_module(scanner_module, module_name, target, safe_threads)
                result.findings_by_module[module_name] = findings
            except Exception as exc:  # Modules should not break whole scan.
                errors.append(ScanError(module=module_name, message=str(exc)))
                if self.console:
                    self.console.print(f"  [red]Erro no módulo {module_name}:[/] {exc}")

        return ScanResult(
            target=result.target,
            modules=result.modules,
            findings_by_module=result.findings_by_module,
            errors=errors,
            started_at=result.started_at,
            finished_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _resolve_modules(modules: list[str] | None) -> list[str]:
        if not modules:
            return list(AVAILABLE_MODULES)

        unknown = [module for module in modules if module not in AVAILABLE_MODULES]
        if unknown:
            raise ValueError(f"Módulos inválidos: {', '.join(unknown)}")
        return modules

    @staticmethod
    def _load_module(module_name: str) -> ModuleType:
        return import_module(MODULE_IMPORTS[module_name])

    def _run_module(self, scanner_module: ModuleType, module_name: str, url: str, threads: int) -> list[Finding]:
        if module_name == "endpoints":
            return scanner_module.scan(url, threads=threads, console=self.console)
        return scanner_module.scan(url, console=self.console)
