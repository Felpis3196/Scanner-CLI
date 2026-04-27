#!/usr/bin/env bash
set -euo pipefail

echo "== Scanner CLI - instalacao Kali =="

sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap curl whatweb nikto feroxbuster amass

if ! command -v subfinder >/dev/null 2>&1; then
  echo "subfinder nao encontrado via apt. Instale com Go se precisar:"
  echo "  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
fi

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

echo ""
echo "Instalacao concluida."
echo "Ative a venv com: source .venv/bin/activate"
