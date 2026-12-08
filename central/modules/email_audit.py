"""Módulo: auditor diário das caixas de e-mail do cPanel.

Detecta os rastros típicos de conta invadida (fraude de boleto / BEC):
- encaminhamento de e-mail para fora da empresa (por conta ou por domínio inteiro)
- filtros que mandam e-mails para fora, apagam ou escondem mensagens de pagamento/boleto
- contas novas, contas removidas e respondentes automáticos novos

Usa a UAPI do cPanel com token (somente leitura: só funções list_*).
Cada achado novo vira um evento para o Wazuh (regras 100301-100304).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from .. import config, db, events

log = logging.getLogger("central.email_audit")
MODULE = "email_audit"

# Palavras que costumam aparecer em filtros criados por quem invadiu a conta.
SUSPICIOUS_TERMS = re.compile(
    r"boleto|pagament|payment|fatura|invoice|banco|bank|pix|transfer|ted\b|doc\b|nota fiscal|nf-?e|"
    r"cobran|vencid|dep[oó]sito|comprovante|remessa|swift|iban|conta corrente|dados banc|senha|password|"
    r"security|seguran[cç]a|alerta|alert|phishing|hack|invad|fraude",
    re.IGNORECASE,
)
HIDDEN_FOLDERS = re.compile(r"trash|lixeira|lixo|junk|spam|rss|archive|arquiv|conversation history|deleted|excluid",
                            re.IGNORECASE)


class CpanelError(Exception):
    pass


class CpanelClient:
    """Cliente mínimo da UAPI do cPanel (https://host:2083/execute/Modulo/funcao)."""

    def __init__(self, host: str, user: str, token: str, port: int = 2083) -> None:
        if not token:
            raise CpanelError("CPANEL_TOKEN não configurado (cPanel > Segurança > Manage API Tokens).")
        self.base = f"https://{host}:{port}/execute"
        self.auth = f"cpanel {user}:{token}"
        self.ctx = ssl.create_default_context()

    def call(self, module: str, func: str, **params) -> object:
        url = f"{self.base}/{module}/{func}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(req, timeout=30, context=self.ctx) as r:
                body = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise CpanelError(f"{module}::{func} HTTP {e.code} (token ou usuário incorretos?)") from e
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            raise CpanelError(f"{module}::{func} falhou: {e}") from e
        if not body.get("status"):
            raise CpanelError(f"{module}::{func} erro: {body.get('errors')}")
        return body.get("data")


# ------------------------------------------------------------------ coleta

def collect(client) -> dict:
    """Coleta o inventário atual de e-mail do cPanel."""
    snapshot: dict = {"contas": [], "encaminhadores": [], "encaminhadores_dominio": [], "filtros": {}, "respondentes": []}

    for acc in client.call("Email", "list_pops") or []:
        email = (acc.get("email") or acc.get("login") or "").lower()
        if "@" in email:
            snapshot["contas"].append(email)

    for domain in config.COMPANY_DOMAINS:
        # Na UAPI, 'dest' é o endereço de origem do encaminhador e 'forward' é o destino.
        for fw in client.call("Email", "list_forwarders", domain=domain) or []:
            snapshot["encaminhadores"].append({"origem": (fw.get("dest") or "").lower(),
                                               "destino": (fw.get("forward") or "").lower()})
        for fw in client.call("Email", "list_domain_forwarders", domain=domain) or []:
            snapshot["encaminhadores_dominio"].append({"origem": (fw.get("dest") or domain).lower(),
                                                       "destino": (fw.get("forward") or "").lower()})
        for ar in client.call("Email", "list_auto_responders", domain=domain) or []:
            snapshot["respondentes"].append({"conta": (ar.get("email") or "").lower(),
                                             "assunto": ar.get("subject", "")})

    for email in snapshot["contas"]:
        try:
            filters = client.call("Email", "list_filters", account=email) or []
        except CpanelError as e:
            log.warning("não consegui listar filtros de %s: %s", email, e)
            filters = []
        snapshot["filtros"][email] = [
            {"nome": f.get("filtername", ""), "ativo": bool(int(f.get("enabled", 1) or 0)),
             "regras": [{"parte": r.get("part", ""), "condicao": r.get("match", ""), "valor": r.get("val", "")}
                        for r in f.get("rules") or []],
             "acoes": [{"acao": a.get("action", ""), "destino": a.get("dest", "")} for a in f.get("actions") or []]}
            for f in filters
        ]

    snapshot["contas"].sort()
    return snapshot


# ------------------------------------------------------------------ análise

def _is_external(address: str) -> bool:
    address = address.strip().lower()
    if not address or address.startswith(("|", "/", ":")):  # pipe, arquivo, :fail: etc.
        return False
    domain = address.rsplit("@", 1)[-1]
    if any(domain == d or domain.endswith("." + d) for d in config.COMPANY_DOMAINS):
        return False
    return address not in config.EMAIL_FORWARD_ALLOWLIST and domain not in config.EMAIL_FORWARD_ALLOWLIST


def analyze(snapshot: dict, previous: dict | None) -> list[dict]:
    """Devolve a lista de achados (dicts com event, target, detail)."""
    findings: list[dict] = []

    def add(event: str, target: str, detail: str) -> None:
        findings.append({"event": event, "target": target, "detail": detail})

    for fw in snapshot["encaminhadores"]:
        for dest in re.split(r"[,\s]+", fw["destino"]):
            if _is_external(dest):
                add("email_encaminhamento_externo", fw["origem"], f"encaminha para {dest}")
    for fw in snapshot["encaminhadores_dominio"]:
        if _is_external("x@" + fw["destino"]):
            add("email_encaminhamento_externo", fw["origem"], f"DOMÍNIO INTEIRO encaminhado para {fw['destino']}")

    for account, filters in snapshot["filtros"].items():
        for f in filters:
            if not f["ativo"]:
                continue
            rule_text = " ".join(f"{r['parte']} {r['valor']}" for r in f["regras"])
            name = f["nome"] or "(sem nome)"
            for a in f["acoes"]:
                act, dest = a["acao"].lower(), a["destino"]
                if act in ("deliver", "redirect") and any(_is_external(d) for d in re.split(r"[,\s]+", dest)):
                    add("email_encaminhamento_externo", account, f"filtro '{name}' redireciona para {dest}")
                elif act in ("fail", "finish", "discard") or (act == "save" and HIDDEN_FOLDERS.search(dest or "")):
                    what = "descarta" if act != "save" else f"move para '{dest}'"
                    if SUSPICIOUS_TERMS.search(rule_text) or SUSPICIOUS_TERMS.search(name):
                        add("email_filtro_suspeito", account,
                            f"filtro '{name}' {what} mensagens com: {rule_text[:200]}")
                    elif not rule_text.strip() or re.search(r"\$message_headers|\$header_from:.*@", rule_text):
                        add("email_filtro_suspeito", account,
                            f"filtro '{name}' {what} mensagens de forma ampla ({rule_text[:200] or 'todas'})")
                elif act == "pipe":
                    add("email_filtro_suspeito", account, f"filtro '{name}' envia mensagens para um programa: {dest}")

    if previous:
        old_accounts, new_accounts = set(previous.get("contas", [])), set(snapshot["contas"])
        for acc in sorted(new_accounts - old_accounts):
            add("email_conta_nova", acc, "conta de e-mail criada desde a última auditoria")
        for acc in sorted(old_accounts - new_accounts):
            add("email_conta_removida", acc, "conta de e-mail removida desde a última auditoria")
        old_ar = {r["conta"] for r in previous.get("respondentes", [])}
        for r in snapshot["respondentes"]:
            if r["conta"] not in old_ar:
                add("email_respondente_novo", r["conta"], f"respondente automático novo: '{r['assunto'][:120]}'")
    return findings


def _fingerprint(f: dict) -> str:
    return hashlib.sha256(f"{f['event']}|{f['target']}|{f['detail']}".encode()).hexdigest()[:16]


def run(client=None) -> list[dict]:
    """Executa a auditoria. Só gera evento para achados que ainda não foram reportados."""
    try:
        client = client or CpanelClient(config.CPANEL_HOST, config.CPANEL_USER, config.CPANEL_TOKEN)
        snapshot = collect(client)
    except CpanelError:
        raise  # run_modules registra o erro como evento modulo_erro

    state = db.get_state(MODULE) or {}
    previous = state.get("snapshot")
    reported = set(state.get("reported", []))
    findings = analyze(snapshot, previous)

    current_fps = set()
    new = []
    for f in findings:
        fp = _fingerprint(f)
        current_fps.add(fp)
        if fp not in reported:
            new.append(f)
            events.emit(MODULE, f["event"], f["target"], f["detail"])

    # Guarda só as impressões digitais dos achados que ainda existem: se um encaminhamento
    # for removido e recriado depois, ele volta a alertar.
    db.set_state(MODULE, {"snapshot": snapshot, "reported": sorted(current_fps)})
    log.info("auditoria de e-mail: %d contas, %d achados (%d novos)",
             len(snapshot["contas"]), len(findings), len(new))
    return new
