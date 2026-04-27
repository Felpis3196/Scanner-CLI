# Instalação no Windows

Este guia prepara o projeto para PowerShell no Windows 10/11.

## Requisitos

- Python 3.11 ou superior.
- PowerShell.
- Git, se for clonar o repositório.

As ferramentas externas do `pentestscan` são opcionais. Quando ausentes, o scanner usa fallback em Python quando possível e registra aviso no relatório.

## Instalação Python

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Se o PowerShell bloquear a ativação da venv, execute:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Script auxiliar

```powershell
.\scripts\install-windows.ps1
```

## Executar WebScan

```powershell
python -m webscan -u https://example.com --all -o reports/webscan.html
```

## Executar PentestScan

Perfil leve, recomendado para validar a instalação:

```powershell
python -m pentestscan -t https://example.com --profile safe -o reports/pentest-safe.html
```

Perfis `default` e `aggressive` exigem confirmação de autorização:

```powershell
python -m pentestscan -t https://example.com --profile default --authorized -o reports/pentest.html
```

## Ferramentas externas opcionais

Instale manualmente e garanta que estejam no `PATH`:

- `nmap`: https://nmap.org/download.html
- `curl`: geralmente já vem no Windows 10/11.
- `feroxbuster`: https://github.com/epi052/feroxbuster
- `subfinder`: https://github.com/projectdiscovery/subfinder
- `amass`: https://github.com/owasp-amass/amass
- `nikto` e `whatweb`: normalmente são mais simples em Linux/Kali.

No Windows, scans avançados com Nmap podem exigir terminal como administrador. Se o `nmap` não estiver disponível ou falhar, o `pentestscan` usa fallback Python quando possível.
