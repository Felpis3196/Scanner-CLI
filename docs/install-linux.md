# Instalação no Linux

Este guia cobre Kali Linux e Ubuntu/Debian.

## Requisitos

- Python 3.11 ou superior.
- `python3-venv` e `python3-pip`.
- `apt`, para instalar ferramentas externas quando disponíveis.

## Instalação Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Scripts auxiliares

Kali:

```bash
bash scripts/install-kali.sh
```

Ubuntu/Debian:

```bash
bash scripts/install-ubuntu.sh
```

## Executar WebScan

```bash
python -m webscan -u https://example.com --all -o reports/webscan.html
```

## Executar PentestScan

Perfil leve:

```bash
python -m pentestscan -t https://example.com --profile safe -o reports/pentest-safe.html
```

Perfil padrão:

```bash
python -m pentestscan -t https://example.com --profile default --authorized -o reports/pentest.html
```

Perfil agressivo:

```bash
sudo python -m pentestscan -t https://example.com --profile aggressive --authorized -o reports/pentest-aggressive.html
```

Use `sudo` apenas quando necessário. O `pentestscan` evita `nmap -sS` quando não parece estar rodando em Linux com root e usa `-sT` ou fallback Python.

## Ferramentas externas

O `pentestscan` detecta automaticamente ferramentas no `PATH`:

- `nmap`
- `curl`
- `whatweb`
- `nikto`
- `feroxbuster`
- `subfinder`
- `amass`

No Kali, a maior parte pode existir nos repositórios. No Ubuntu, algumas ferramentas podem exigir instalação por binário ou Go:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/owasp-amass/amass/v4/...@master
```

Depois de instalar via Go, adicione `~/go/bin` ao `PATH`.
