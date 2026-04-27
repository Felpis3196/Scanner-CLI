"""Command line entry point for WebScan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from webscan.config import settings
from webscan.core.runner import AVAILABLE_MODULES, ScanRunner
from webscan.report.generator import generate_report


console = Console()


def main() -> int:
    args = parse_args()
    selected_modules = _selected_modules(args)

    console.print(f"\n[bold cyan]WebScan[/] — alvo: [yellow]{args.url}[/]\n")

    try:
        result = ScanRunner(console=console).run(args.url, modules=selected_modules, threads=args.threads)
    except ValueError as exc:
        console.print(f"[red]Erro:[/] {exc}")
        return 2

    _print_summary(result.summary)
    generate_report(result, args.output)
    json_output = Path(args.output).with_suffix(".json")
    console.print(f"\n[green]Relatório salvo em:[/] {args.output}")
    console.print(f"[green]JSON salvo em:[/] {json_output}\n")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="WebScan - Scanner de vulnerabilidades web")
    parser.add_argument("-u", "--url", required=True, help="URL alvo")
    parser.add_argument("--all", action="store_true", help="Rodar todos os módulos")
    parser.add_argument("--headers", action="store_true", help="Checar headers de segurança")
    parser.add_argument("--endpoints", action="store_true", help="Descobrir endpoints")
    parser.add_argument("--auth", action="store_true", help="Testar falhas de autenticação")
    parser.add_argument("--ssl", action="store_true", help="Analisar TLS/SSL")
    parser.add_argument("--info-leak", action="store_true", help="Checar vazamento de informações")
    parser.add_argument("--cors", action="store_true", help="Checar CORS")
    parser.add_argument("-o", "--output", default="report.html", help="Arquivo HTML de saída")
    parser.add_argument("--threads", type=int, default=settings.default_threads, help="Threads para descoberta de endpoints")
    return parser.parse_args()


def _selected_modules(args: argparse.Namespace) -> list[str]:
    if args.all:
        return list(AVAILABLE_MODULES)

    selected = []
    for module in AVAILABLE_MODULES:
        attr = "info_leak" if module == "info_leak" else module
        if getattr(args, attr, False):
            selected.append(module)

    return selected or list(AVAILABLE_MODULES)


def _print_summary(summary: dict[str, int]) -> None:
    table = Table(title="Resumo")
    table.add_column("Severidade")
    table.add_column("Total", justify="right")
    for severity in ("critical", "high", "medium", "low", "info"):
        count = summary.get(severity, 0)
        if count:
            table.add_row(severity.upper(), str(count))
    table.add_row("TOTAL", str(summary.get("total", 0)))
    console.print(table)


if __name__ == "__main__":
    sys.exit(main())
