"""Configuração da Central, lida de variáveis de ambiente (ou do arquivo .env)."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env = BASE_DIR / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


# --- Serviço
CENTRAL_NAME = env("CENTRAL_NAME", "Central SOC")       # aparece no painel e nas notificações
WAZUH_URL = env("WAZUH_URL")                            # link do painel do Wazuh no rodapé das mensagens
# Equipamentos que mandam syslog: "IP=Nome,IP=Nome" (ex.: 10.0.0.1=Firewall). Vira "Fonte" na mensagem.
SYSLOG_SOURCES = dict(p.split("=", 1) for p in (x.strip() for x in env("SYSLOG_SOURCES").split(",")) if "=" in p)
CENTRAL_TOKEN = env("CENTRAL_TOKEN")                    # o mesmo api_key do bloco <integration> do Wazuh
DASH_USER = env("CENTRAL_DASH_USER", "soc")
DASH_PASSWORD = env("CENTRAL_DASH_PASSWORD")            # senha do painel web
DATA_DIR = Path(env("CENTRAL_DATA_DIR", str(BASE_DIR / "dados")))
DB_PATH = DATA_DIR / "central.db"
EVENTS_FILE = Path(env("CENTRAL_EVENTS_FILE", "/var/log/central-soc/events.json"))

# --- IA (triagem de alertas)
AI_ENABLED = env("CENTRAL_AI", "1") != "0"
AI_MODEL = env("CENTRAL_AI_MODEL", "claude-opus-5-5")
AI_EFFORT = env("CENTRAL_AI_EFFORT", "medium")
AI_MIN_LEVEL = int(env("CENTRAL_AI_MIN_LEVEL", "10"))

# --- Notificações
NOTIFY_MIN_LEVEL = int(env("CENTRAL_NOTIFY_MIN_LEVEL", "12"))   # abaixo disso fica só no painel
TEAMS_WEBHOOK_URL = env("TEAMS_WEBHOOK_URL")            # Workflow "Post to a channel when a webhook request is received"
SMTP_HOST = env("SMTP_HOST")
SMTP_PORT = int(env("SMTP_PORT", "587"))
SMTP_USER = env("SMTP_USER")
SMTP_PASSWORD = env("SMTP_PASSWORD")
SMTP_FROM = env("SMTP_FROM")
ALERT_EMAILS = [e.strip() for e in env("ALERT_EMAILS").split(",") if e.strip()]
TELEGRAM_BOT_TOKEN = env("TELEGRAM_BOT_TOKEN")          # @BotFather > /newbot
TELEGRAM_CHAT_IDS = [c.strip() for c in env("TELEGRAM_CHAT_IDS").split(",") if c.strip()]  # grupo (id negativo) ou pessoa

# --- Módulo: auditor de e-mail (cPanel)
CPANEL_HOST = env("CPANEL_HOST", "cpanel.example.com.br")
CPANEL_USER = env("CPANEL_USER")
CPANEL_TOKEN = env("CPANEL_TOKEN")                      # cPanel > Security > Manage API Tokens
COMPANY_DOMAINS = [d.strip().lower() for d in env("COMPANY_DOMAINS", "example.com.br").split(",") if d.strip()]
# Destinos externos autorizados para encaminhamento (ex.: contador@escritorio.com.br)
EMAIL_FORWARD_ALLOWLIST = [d.strip().lower() for d in env("EMAIL_FORWARD_ALLOWLIST").split(",") if d.strip()]

# --- Módulo: monitor de domínios parecidos
BRAND_NAME = env("BRAND_NAME", "example")
LEGIT_DOMAINS = [d.strip().lower() for d in env("LEGIT_DOMAINS", "example.com.br").split(",") if d.strip()]
