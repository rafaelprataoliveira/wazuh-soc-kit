"""Notificações da Central: Telegram (bot, HTML), Microsoft Teams (webhook de Workflow) e e-mail (SMTP)."""

from __future__ import annotations

import html
import json
import logging
import smtplib
import urllib.error
import urllib.request
from email.message import EmailMessage

from . import config

log = logging.getLogger("central.notify")

SEV_EMOJI = {"critico": "🔴", "alto": "🟠", "medio": "🟡", "baixo": "🔵", "informativo": "⚪"}


def _level_to_sev(level: int) -> str:
    return "critico" if level >= 14 else "alto" if level >= 12 else "medio" if level >= 10 else "baixo"


def build_message(row: dict, ai: dict | None) -> tuple[str, str]:
    sev = (ai or {}).get("severidade") or _level_to_sev(row["level"])
    title = f"{SEV_EMOJI.get(sev, '')} [{sev.upper()}] {row['description']}"
    lines = [f"Alerta #{row['id']} | regra {row['rule_id']} nível {row['level']} | máquina: {row['agent'] or '-'}"
             + (f" | IP: {row['srcip']}" if row.get("srcip") else "")]
    if ai:
        lines.append(f"\nResumo: {ai['resumo']}")
        if ai.get("provavel_falso_positivo"):
            lines.append("Obs.: a IA considera provável falso positivo.")
        lines.append("\nAções recomendadas:")
        lines += [f"  {i}. {a}" for i, a in enumerate(ai.get("acoes_recomendadas", []), 1)]
        lines.append(f"\nComo confirmar: {ai.get('como_confirmar', '')}")
    else:
        lines.append("\n(Sem triagem da IA. Veja o alerta no painel.)")
    return title, "\n".join(lines)


def _teams(title: str, body: str) -> bool:
    if not config.TEAMS_WEBHOOK_URL:
        return False
    # Formato aceito pelo Workflow do Teams: um Adaptive Card simples.
    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard", "version": "1.4",
                "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True, "size": "Medium"},
                         {"type": "TextBlock", "text": body.replace("\n", "\n\n"), "wrap": True}],
            },
        }],
    }
    req = urllib.request.Request(config.TEAMS_WEBHOOK_URL, data=json.dumps(card).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return 200 <= r.status < 300
    except (urllib.error.URLError, TimeoutError) as e:
        log.error("falha ao notificar Teams: %s", e)
        return False


def _email(title: str, body: str) -> bool:
    if not (config.SMTP_HOST and config.ALERT_EMAILS and config.SMTP_FROM):
        return False
    msg = EmailMessage()
    msg["Subject"] = f"[{config.CENTRAL_NAME}] {title}"
    msg["From"] = config.SMTP_FROM
    msg["To"] = ", ".join(config.ALERT_EMAILS)
    msg.set_content(body)
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=20) as s:
            s.starttls()
            if config.SMTP_USER:
                s.login(config.SMTP_USER, config.SMTP_PASSWORD)
            s.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError) as e:
        log.error("falha ao enviar e-mail de alerta: %s", e)
        return False


SEV_LABEL = {"critico": "CRÍTICO", "alto": "ALTO", "medio": "MÉDIO", "baixo": "BAIXO", "informativo": "INFO"}


def _dig(d: dict, path: str):
    for part in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def _fmt_time(ts: str) -> str:
    # Wazuh: 2026-12-08T14:39:28.123-0300  ->  08/12 14:39:28
    try:
        return f"{ts[8:10]}/{ts[5:7]} {ts[11:19]}"
    except (TypeError, IndexError):
        return ""


def build_telegram_html(row: dict, ai: dict | None) -> str:
    """Mensagem do Telegram em HTML (parse_mode=HTML). Tudo que vem do alerta é escapado."""
    e = html.escape
    try:
        raw = json.loads(row.get("raw") or "{}")
    except (TypeError, json.JSONDecodeError):
        raw = {}
    sev = (ai or {}).get("severidade") or _level_to_sev(row["level"])
    rule = raw.get("rule") or {}
    data = raw.get("data") or {}
    win = _dig(data, "win.eventdata") or {}

    lines = [f"{SEV_EMOJI.get(sev, '⚪')} <b>{SEV_LABEL.get(sev, sev.upper())}</b>  ·  nível {row['level']}",
             "", f"<b>{e(row['description'] or '')}</b>", ""]

    # Logs recebidos por syslog (agente 000 = o próprio servidor do Wazuh) não são "daquela máquina":
    # mostrar quem mandou o log (location = IP do remetente) ou o módulo da Central.
    agent_id = _dig(raw, "agent.id")
    location = str(raw.get("location") or "")
    if agent_id == "000" and location in config.SYSLOG_SOURCES:
        fonte = ("📡", "Fonte", f"{config.SYSLOG_SOURCES[location]} (log recebido pelo SOC)")
    elif agent_id == "000" and "central-soc" in location:
        fonte = ("📡", "Fonte", f"Central ({data.get('soc_module', 'módulo')})")
    elif agent_id == "000" and location.replace(".", "").isdigit():
        fonte = ("📡", "Fonte", f"syslog de {location}")
    else:
        fonte = ("🖥", "Máquina", row.get("agent"))

    campos = [
        fonte,
        ("🌐", "Origem", row.get("srcip") or data.get("srcip")),
        ("👤", "Usuário", data.get("srcuser") or data.get("dstuser") or win.get("targetUserName")),
        ("🛠", "Feito por", win.get("subjectUserName")),
        ("🔗", "Site", data.get("dstname")),
        ("🏷", "Categoria", data.get("Category")),
        ("📁", "Alvo", data.get("soc_target")),
        ("🕒", "Quando", _fmt_time(raw.get("timestamp", ""))),
    ]
    for icon, label, value in campos:
        if value and str(value).strip() not in ("", "-"):
            lines.append(f"{icon} {label}: <code>{e(str(value))[:120]}</code>")

    tecnicas = (rule.get("mitre") or {}).get("technique") or []
    ids = (rule.get("mitre") or {}).get("id") or []
    if tecnicas:
        lines.append("🎯 Técnica: " + e(", ".join(f"{i} {t}" for i, t in zip(ids, tecnicas))[:150]))

    if ai:
        lines += ["", f"🤖 <b>Análise da IA:</b> {e(ai.get('resumo', ''))}"]
        if ai.get("provavel_falso_positivo"):
            lines.append("⚠️ <i>A IA considera provável falso positivo.</i>")
        acoes = ai.get("acoes_recomendadas") or []
        if acoes:
            lines.append("<b>O que fazer:</b>")
            lines += [f"  {i}. {e(a)}" for i, a in enumerate(acoes, 1)]
        if ai.get("como_confirmar"):
            lines.append(f"<b>Como confirmar:</b> {e(ai['como_confirmar'])}")

    log_txt = raw.get("full_log") or data.get("soc_detail") or ""
    if log_txt:
        lines += ["", f"<pre>{e(str(log_txt).strip()[:600])}</pre>"]

    rodape = f"Alerta #{row['id']} · regra {e(str(row['rule_id']))}"
    if config.WAZUH_URL:
        rodape += f" · Wazuh: {e(config.WAZUH_URL)}"
    lines.append(f"<i>{rodape}</i>")
    return "\n".join(lines)


def _telegram(title: str, body: str, html_text: str | None = None) -> bool:
    if not (config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_IDS):
        return False
    if html_text:
        text, mode = html_text, "HTML"
    else:
        text, mode = f"{title}\n\n{body}", None
    if len(text) > 4000:  # limite do Telegram: 4096 caracteres
        text, mode = f"{title}\n\n{body}"[:3990] + "\n[...]", None  # cortar HTML quebraria as tags
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    ok = False
    plain = f"{title}\n\n{body}"[:3990]

    def post(chat_id, msg, parse_mode):
        payload = {"chat_id": chat_id, "text": msg, "disable_web_page_preview": True}
        if parse_mode:
            payload["parse_mode"] = parse_mode
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            return 200 <= r.status < 300

    for chat_id in config.TELEGRAM_CHAT_IDS:
        try:
            ok = post(chat_id, text, mode) or ok
        except urllib.error.HTTPError as e:
            # 400 com HTML = o Telegram não aceitou a formatação: manda em texto puro.
            if e.code == 400 and mode:
                log.warning("Telegram recusou o HTML (chat %s); reenviando em texto puro", chat_id)
                try:
                    ok = post(chat_id, plain, None) or ok
                except (urllib.error.URLError, TimeoutError) as e2:
                    log.error("falha ao notificar Telegram (chat %s): %s", chat_id, getattr(e2, "reason", e2))
            else:
                log.error("falha ao notificar Telegram (chat %s): HTTP %s", chat_id, e.code)
        except (urllib.error.URLError, TimeoutError) as e:
            # Não registrar a URL: ela contém o token do bot.
            log.error("falha ao notificar Telegram (chat %s): %s", chat_id, getattr(e, "reason", e))
    return ok


def send(row: dict, ai: dict | None) -> bool:
    title, body = build_message(row, ai)
    sent_teams = _teams(title, body)
    sent_email = _email(title, body)
    try:
        html_text = build_telegram_html(row, ai)
    except Exception as e:  # formatação nunca pode impedir o alerta de sair
        log.error("falha ao formatar mensagem do Telegram: %s", e)
        html_text = None
    sent_telegram = _telegram(title, body, html_text)
    if not (sent_teams or sent_email or sent_telegram):
        log.warning("nenhum canal de notificação configurado/funcionando. Alerta: %s", title)
    return sent_teams or sent_email or sent_telegram
