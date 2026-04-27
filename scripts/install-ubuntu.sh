#!/usr/bin/env bash
set -euo pipefail

echo "== Scanner CLI - instalacao Ubuntu/Debian =="

sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap curl nikto

for tool in whatweb feroxbuster amass; do
  if apt-cache show "$tool" >/dev/null 2>&1; then
    sudo apt install -y "$tool"
  else
    echo "$tool nao esta disponivel no apt deste sistema. Instale externamente se precisar."
  fi
done

if ! command -v subfinder >/dev/null 2>&1; then
  echo "subfinder normalmente e instalado via Go:"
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
