# Scanner CLI

Conjunto de scanners em Python com CLI, API HTTP e relatórios HTML/JSON.

- `webscan`: scanner de vulnerabilidades web.
- `pentestscan`: scanner de reconhecimento/pentest externo.

Use apenas em ambientes próprios ou com autorização explícita.

## Instalação local

Guias detalhados:

- [Windows](docs/install-windows.md)
- [Linux/Kali/Ubuntu](docs/install-linux.md)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

No Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Scripts auxiliares:

```powershell
.\scripts\install-windows.ps1
```

```bash
bash scripts/install-kali.sh
bash scripts/install-ubuntu.sh
```

## WebScan

Use o `webscan` para checar vulnerabilidades e configurações web da aplicação.

### CLI

Rodar todos os módulos:

```bash
python -m webscan -u https://example.com --all -o reports/example.html
```

Rodar módulos específicos:

```bash
python -m webscan -u https://example.com --headers --cors --ssl
```

Módulos disponíveis:

- `headers`: headers de segurança ausentes ou informativos.
- `endpoints`: descoberta de rotas comuns e sensíveis.
- `auth`: enumeração de usuários, timing e rate limiting.
- `ssl`: certificado, protocolo e cipher TLS.
- `info_leak`: arquivos sensíveis e mensagens de erro expostas.
- `cors`: CORS permissivo.

### API

Subir local:

```bash
uvicorn webscan.api:app --host 0.0.0.0 --port 8000
```

Executar scan:

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com","modules":["headers","cors"],"threads":10}'
```

Resposta:

```json
{
  "target": "https://example.com",
  "modules": ["headers", "cors"],
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 0,
    "info": 0,
    "total": 3
  },
  "findings_by_module": {
    "headers": [],
    "cors": []
  },
  "errors": [],
  "started_at": "2026-04-24T20:00:00+00:00",
  "finished_at": "2026-04-24T20:00:05+00:00"
}
```

## PentestScan

Use o `pentestscan` para reconhecimento de infraestrutura, portas, serviços, tecnologias, diretórios, subdomínios e checks auxiliares.

### CLI

Scan leve com fallbacks em Python:

```bash
python -m pentestscan -t https://example.com --profile safe -o reports/pentest.html
```

Scan padrão com ferramentas externas quando disponíveis:

```bash
python -m pentestscan -t https://example.com --profile default --authorized -o reports/pentest.html
```

Rodar módulos específicos:

```bash
python -m pentestscan -t example.com --profile aggressive --authorized --modules ports,services,technologies
```

Perfis disponíveis:

- `safe`: enumeração leve, sem SYN scan, sem decoy e sem checks pesados.
- `default`: portas comuns, serviços, tecnologias, diretórios, subdomínios e checks moderados.
- `aggressive`: varredura mais ativa, scripts auxiliares e ferramentas como `nikto`/`feroxbuster` quando instaladas.

Módulos disponíveis:

- `ports`: portas abertas via `nmap` ou fallback Python com socket.
- `services`: versões e banners via `nmap -sV` ou fallback básico.
- `technologies`: tecnologias web via `whatweb` ou fallback HTTP.
- `http_headers`: headers via `curl -I` ou fallback HTTP.
- `directories`: paths via `feroxbuster` ou fallback leve.
- `vuln_web`: checks auxiliares via `nikto`.
- `ssh`: métodos SSH via script `ssh-auth-methods` do `nmap`.
- `subdomains`: subdomínios via `subfinder`/`amass` ou fallback DNS simples.

### API

Subir local:

```bash
uvicorn pentestscan.api:app --host 0.0.0.0 --port 8001
```

Executar scan:

```bash
curl -X POST http://localhost:8001/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"https://example.com","profile":"safe"}'
```

Para perfis `default` e `aggressive`, envie `authorized: true`:

```json
{
  "target": "https://example.com",
  "profile": "default",
  "authorized": true,
  "modules": ["ports", "services", "technologies"]
}
```

### Ferramentas externas opcionais

O `pentestscan` usa fallbacks em Python quando possível, mas fica mais completo com ferramentas externas instaladas:

- `nmap`
- `whatweb`
- `curl`
- `feroxbuster`
- `nikto`
- `subfinder`
- `amass`

Esses binários não são instalados pelo `requirements.txt`. Quando uma ferramenta estiver ausente, o relatório exibe um aviso e continua o scan com fallback quando houver.

## Docker

```bash
docker compose up --build
```

API do `webscan` disponível em `http://localhost:8000`.

## Saídas

Os CLIs geram:

- HTML no caminho passado em `--output`.
- JSON no mesmo caminho com extensão `.json`.

## Segurança

Os scanners fazem requisições e conexões contra o alvo. O `webscan` pode executar tentativas repetidas no módulo `auth`; o `pentestscan` pode executar enumeração de portas, diretórios e ferramentas externas conforme o perfil. Execute apenas com autorização e prefira o perfil `safe` para validações iniciais.
