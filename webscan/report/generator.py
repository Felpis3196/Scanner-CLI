"""HTML and JSON report generation."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from webscan.config import REPORT_DIR
from webscan.core.models import ScanResult


SECTION_NAMES = {
    "headers": "Headers de Segurança",
    "endpoints": "Endpoints Descobertos",
    "auth": "Falhas de Autenticação",
    "ssl": "SSL/TLS",
    "info_leak": "Vazamento de Informações",
    "cors": "Configuração CORS",
}


def generate_report(result: ScanResult, output_path: str) -> None:
    html_path = Path(output_path)
    json_path = html_path.with_suffix(".json")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)

    data = result.to_dict()
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    environment = Environment(
        loader=FileSystemLoader(REPORT_DIR),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = environment.get_template("template.html")
    html = template.render(
        result=data,
        section_names=SECTION_NAMES,
        ordered_severities=["critical", "high", "medium", "low", "info"],
    )
    html_path.write_text(html, encoding="utf-8")
