"""Serviço web da Central SOC.

- POST /api/wazuh/alert  recebe alertas do Wazuh (integração custom-central-soc)
- GET  /                 painel com os alertas (login básico)
- GET  /alerta/{id}      detalhe do alerta + triagem da IA
- GET  /health           verificação de funcionamento

Rodar:  uvicorn central.server:app --host 127.0.0.1 --port 8800
"""

from __future__ import annotations

import html
import json
import logging
import secrets

from fastapi import BackgroundTasks, Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from . import config, db, notify, triage

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("central.server")

app = FastAPI(title="Central SOC", docs_url=None, redoc_url=None)
security = HTTPBasic()

STATUSES = {"novo": "Novo", "em_analise": "Em análise", "resolvido": "Resolvido", "falso_positivo": "Falso positivo"}


# ------------------------------------------------------------------ autenticação

def require_token(x_central_token: str = Header(default="")) -> None:
    if not config.CENTRAL_TOKEN:
        raise HTTPException(500, "CENTRAL_TOKEN não configurado")
    if not secrets.compare_digest(x_central_token, config.CENTRAL_TOKEN):
        raise HTTPException(401, "token inválido")


def require_login(cred: HTTPBasicCredentials = Depends(security)) -> str:
    ok = (config.DASH_PASSWORD
          and secrets.compare_digest(cred.username, config.DASH_USER)
          and secrets.compare_digest(cred.password, config.DASH_PASSWORD))
    if not ok:
        raise HTTPException(401, "login inválido", headers={"WWW-Authenticate": "Basic"})
    return cred.username


# ------------------------------------------------------------------ processamento

def process_alert(alert_id: int, alert: dict) -> None:
    row = db.get_alert(alert_id)
    if row is None:
        return
    ai = triage.triage(alert) if row["level"] >= config.AI_MIN_LEVEL else None
    if ai:
        db.update_alert(alert_id, ai_severity=ai["severidade"], ai_summary=ai["resumo"],
                        ai_json=json.dumps(ai, ensure_ascii=False))

    # Notifica: nível alto pelo Wazuh, ou IA classificou como crítico/alto.
    # Se a IA achar provável falso positivo, só notifica se o nível for muito alto (>= 14).
    sev = (ai or {}).get("severidade")
    should = row["level"] >= config.NOTIFY_MIN_LEVEL or sev in ("critico", "alto")
    if ai and ai.get("provavel_falso_positivo") and row["level"] < 14:
        should = False
    if should and notify.send(row, ai):
        db.update_alert(alert_id, notified=1)


@app.post("/api/wazuh/alert", dependencies=[Depends(require_token)])
async def receive_alert(request: Request, background: BackgroundTasks):
    try:
        alert = await request.json()
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON inválido")
    if not isinstance(alert, dict) or "rule" not in alert:
        raise HTTPException(400, "não parece um alerta do Wazuh")
    alert_id = db.insert_alert(alert)
    background.add_task(process_alert, alert_id, alert)
    return {"ok": True, "id": alert_id}


@app.get("/health")
def health():
    return {"ok": True}


# ------------------------------------------------------------------ painel

E = html.escape
CSS = """
body{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{padding:16px 24px;background:#111827;border-bottom:1px solid #1f2937;display:flex;gap:24px;align-items:baseline}
h1{font-size:20px;margin:0} main{padding:24px} a{color:#93c5fd}
.cards{display:flex;gap:12px;margin-bottom:20px;flex-wrap:wrap}
.card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:12px 16px;min-width:140px}
.card b{font-size:24px;display:block}
table{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid #1f2937;text-align:left;font-size:14px;vertical-align:top}
th{background:#1f2937;font-weight:600}
.sev{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.critico{background:#7f1d1d}.alto{background:#9a3412}.medio{background:#854d0e}.baixo{background:#1e3a8a}.informativo{background:#374151}
pre{background:#020617;padding:12px;border-radius:8px;overflow:auto;font-size:12px;max-height:480px}
.box{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:16px;margin-bottom:16px}
select,button{padding:6px 10px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#e2e8f0}
"""


def _sev_of(r: dict) -> str:
    if r.get("ai_severity"):
        return r["ai_severity"]
    lvl = r["level"] or 0
    return "critico" if lvl >= 14 else "alto" if lvl >= 12 else "medio" if lvl >= 10 else "baixo"


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        f"<!DOCTYPE html><html lang='pt-br'><head><meta charset='utf-8'><title>{E(title)}</title>"
        f"<meta http-equiv='refresh' content='60'><style>{CSS}</style></head><body>"
        f"<header><h1>🛡️ {E(config.CENTRAL_NAME)}</h1><a href='/'>Alertas</a></header>"
        f"<main>{body}</main></body></html>")


@app.get("/", response_class=HTMLResponse)
def dashboard(user: str = Depends(require_login)):
    rows = db.list_alerts(300)
    counts = {s: 0 for s in ("critico", "alto", "medio", "baixo")}
    open_count = 0
    for r in rows:
        if r["status"] in ("novo", "em_analise"):
            open_count += 1
            s = _sev_of(r)
            if s in counts:
                counts[s] += 1
    cards = (f"<div class='card'>Abertos<b>{open_count}</b></div>"
             + "".join(f"<div class='card'><span class='sev {s}'>{s}</span><b>{n}</b></div>" for s, n in counts.items()))
    trs = "".join(
        f"<tr><td>{r['id']}</td><td>{E(r['received_at'][:19].replace('T', ' '))}</td>"
        f"<td><span class='sev {_sev_of(r)}'>{_sev_of(r)}</span></td>"
        f"<td><a href='/alerta/{r['id']}'>{E(r['description'] or '')}</a>"
        f"<br><small>{E(r['ai_summary'] or '')}</small></td>"
        f"<td>{E(r['agent'] or '')}</td><td>{E(r['srcip'] or '')}</td>"
        f"<td>{E(STATUSES.get(r['status'], r['status']))}</td></tr>"
        for r in rows)
    table = ("<table><tr><th>#</th><th>Quando</th><th>Severidade</th><th>Alerta</th><th>Máquina</th>"
             f"<th>IP</th><th>Status</th></tr>{trs or '<tr><td colspan=7>Nenhum alerta ainda.</td></tr>'}</table>")
    return _page("Alertas", f"<div class='cards'>{cards}</div>{table}")


@app.get("/alerta/{alert_id}", response_class=HTMLResponse)
def alert_detail(alert_id: int, user: str = Depends(require_login)):
    r = db.get_alert(alert_id)
    if not r:
        raise HTTPException(404, "alerta não encontrado")
    ai = json.loads(r["ai_json"]) if r["ai_json"] else None
    ai_html = "<p>Sem triagem da IA para este alerta.</p>"
    if ai:
        acoes = "".join(f"<li>{E(a)}</li>" for a in ai.get("acoes_recomendadas", []))
        ai_html = (f"<p><b>Resumo:</b> {E(ai['resumo'])}</p>"
                   f"<p><b>O que aconteceu:</b> {E(ai['o_que_aconteceu'])}</p>"
                   f"<p><b>Provável falso positivo:</b> {'sim' if ai.get('provavel_falso_positivo') else 'não'}</p>"
                   f"<p><b>Como confirmar:</b> {E(ai.get('como_confirmar', ''))}</p>"
                   f"<p><b>Ações recomendadas:</b></p><ol>{acoes}</ol>"
                   f"<p><b>MITRE:</b> {E(ai.get('tecnica_mitre', ''))} <small>({E(ai.get('_modelo', ''))})</small></p>")
    options = "".join(f"<option value='{k}' {'selected' if k == r['status'] else ''}>{v}</option>"
                      for k, v in STATUSES.items())
    raw = json.dumps(json.loads(r["raw"]), ensure_ascii=False, indent=2)
    body = (f"<h2>#{r['id']} <span class='sev {_sev_of(r)}'>{_sev_of(r)}</span> {E(r['description'] or '')}</h2>"
            f"<div class='box'>Regra {E(r['rule_id'])} · nível {r['level']} · máquina {E(r['agent'] or '-')} · "
            f"IP {E(r['srcip'] or '-')} · recebido {E(r['received_at'])} · notificado: {'sim' if r['notified'] else 'não'}"
            f"<form method='post' action='/alerta/{r['id']}/status' style='margin-top:12px'>"
            f"Status: <select name='status'>{options}</select> <button>Salvar</button></form></div>"
            f"<div class='box'><h3>Triagem da IA</h3>{ai_html}</div>"
            f"<div class='box'><h3>Alerta original (Wazuh)</h3><pre>{E(raw)}</pre></div>")
    return _page(f"Alerta {alert_id}", body)


@app.post("/alerta/{alert_id}/status")
def set_status(alert_id: int, status: str = Form(...), user: str = Depends(require_login)):
    if status not in STATUSES:
        raise HTTPException(400, "status inválido")
    db.update_alert(alert_id, status=status)
    log.info("alerta %s marcado como %s por %s", alert_id, status, user)
    return RedirectResponse(f"/alerta/{alert_id}", status_code=303)
