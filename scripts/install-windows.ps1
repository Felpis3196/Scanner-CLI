param(
    [string]$VenvPath = ".venv"
)

$ErrorActionPreference = "Stop"

Write-Host "== Scanner CLI - instalacao Windows =="

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python nao encontrado no PATH. Instale Python 3.11+ antes de continuar."
}

if (-not (Test-Path $VenvPath)) {
    python -m venv $VenvPath
}

$pythonPath = Join-Path $VenvPath "Scripts\python.exe"
& $pythonPath -m pip install --upgrade pip
& $pythonPath -m pip install -r requirements.txt

Write-Host ""
Write-Host "Dependencias Python instaladas."
Write-Host "Ative a venv com:"
Write-Host "  .\$VenvPath\Scripts\Activate.ps1"
Write-Host ""
Write-Host "Ferramentas externas opcionais para PentestScan:"
Write-Host "  nmap, curl, whatweb, nikto, feroxbuster, subfinder, amass"
Write-Host "Quando ausentes, o scanner usa fallback em Python quando possivel."
