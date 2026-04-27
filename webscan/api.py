"""HTTP API for WebScan."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from webscan.config import settings
from webscan.core.runner import AVAILABLE_MODULES, ScanRunner


app = FastAPI(
    title="WebScan API",
    description="API para executar scans web autorizados e retornar findings em JSON.",
    version="0.1.0",
)


class ScanRequest(BaseModel):
    url: str = Field(..., examples=["https://example.com"])
    modules: list[str] | None = Field(
        default=None,
        description=f"Módulos disponíveis: {', '.join(AVAILABLE_MODULES)}. Se omitido, roda todos.",
    )
    threads: int = Field(default=settings.default_threads, ge=1, le=settings.max_threads)

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, modules: list[str] | None) -> list[str] | None:
        if modules is None:
            return None
        unknown = [module for module in modules if module not in AVAILABLE_MODULES]
        if unknown:
            raise ValueError(f"Módulos inválidos: {', '.join(unknown)}")
        return modules


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan")
def scan(request: ScanRequest) -> dict:
    try:
        result = ScanRunner().run(request.url, modules=request.modules, threads=request.threads)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return result.to_dict()
