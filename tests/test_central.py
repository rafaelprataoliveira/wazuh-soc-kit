"""Testes offline da Central (sem cPanel real, sem IA, sem rede)."""
import json, os, sys, tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp())
os.environ.update(CENTRAL_DATA_DIR=str(TMP), CENTRAL_EVENTS_FILE=str(TMP / "events.json"),
                  CENTRAL_TOKEN="tok-teste", CENTRAL_DASH_PASSWORD="senha-teste", CENTRAL_AI="0", SYSLOG_SOURCES="10.0.0.1=Firewall", WAZUH_URL="https://10.0.0.50",
                  COMPANY_DOMAINS="contoso.com.br", LEGIT_DOMAINS="contoso.com.br", EMAIL_FORWARD_ALLOWLIST="contabilidade-parceira.com.br")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from central.modules import email_audit, domain_monitor  # noqa: E402
from central import db  # noqa: E402


class FakeCpanel:
    def __init__(self, extra_account=False):
        self.extra = extra_account
    def call(self, module, func, **p):
        if func == "list_pops":
            accs = [{"email": "compras@contoso.com.br"}, {"email": "financeiro@contoso.com.br"}]
            if self.extra: accs.append({"email": "suporte2@contoso.com.br"})
            return accs
        if func == "list_forwarders":
            return [{"dest": "financeiro@contoso.com.br", "forward": "financeiro.contoso@gmail.com"},
                    {"dest": "vendas@contoso.com.br", "forward": "compras@contoso.com.br"},
                    {"dest": "nf@contoso.com.br", "forward": "fiscal@contabilidade-parceira.com.br"}]
        if func == "list_domain_forwarders": return []
        if func == "list_auto_responders": return []
        if func == "list_filters":
            if p["account"] == "compras@contoso.com.br":
                return [{"filtername": "regra1", "enabled": 1,
                         "rules": [{"part": "$header_subject:", "match": "contains", "val": "boleto"}],
                         "actions": [{"action": "save", "dest": "INBOX.Trash"}]},
                        {"filtername": "newsletter", "enabled": 1,
                         "rules": [{"part": "$header_from:", "match": "contains", "val": "news@loja.com"}],
                         "actions": [{"action": "save", "dest": "INBOX.Promocoes"}]}]
            return []
        raise AssertionError(func)


def test_email_audit():
    new = email_audit.run(FakeCpanel())
    evs = {(f["event"], f["target"]) for f in new}
    assert ("email_encaminhamento_externo", "financeiro@contoso.com.br") in evs, new
    assert ("email_filtro_suspeito", "compras@contoso.com.br") in evs, new
    assert not any("contabilidade-parceira" in f["detail"] for f in new), "allowlist ignorada"
    assert not any("newsletter" in f["detail"] for f in new), "filtro legítimo marcado"
    assert len(new) == 2, new
    # 2a execução: nada novo (não repete alerta)
    assert email_audit.run(FakeCpanel()) == []
    # conta nova aparece
    new3 = email_audit.run(FakeCpanel(extra_account=True))
    assert [f["event"] for f in new3] == ["email_conta_nova"], new3
    lines = (TMP / "events.json").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and all(json.loads(l)["soc_module"] == "email_audit" for l in lines)
    print("email_audit OK:", *[f"{f['event']} {f['target']}: {f['detail']}" for f in new + new3], sep="\n  ")


def test_domain_variants():
    c = domain_monitor.candidates("contoso")
    for d in ("c0ntoso.com.br", "contso.com.br", "contoso-financeiro.xyz", "conotso.com", "cont0so.com"):
        assert d in c, d
    assert "contoso.com.br" not in c
    print(f"domain_monitor OK: {len(c)} candidatos gerados")


def test_server():
    from fastapi.testclient import TestClient
    from central import server
    client = TestClient(server.app)
    alert = {"id": "1733", "timestamp": "2026-12-07T10:00:00-0300",
             "rule": {"id": "100100", "level": 14, "description": "SOC: login com SUCESSO vindo de um IP que fazia força bruta (185.220.101.47) <script>alert(1)</script>"},
             "agent": {"name": "srv-erp01"}, "data": {"srcip": "185.220.101.47", "srcuser": "suporte"},
             "full_log": "Dec  7 10:00:00 srv-erp01 sshd[3200]: Accepted password for suporte from 185.220.101.47"}
    assert client.post("/api/wazuh/alert", json=alert).status_code == 401
    assert client.post("/api/wazuh/alert", json=alert, headers={"X-Central-Token": "errado"}).status_code == 401
    r = client.post("/api/wazuh/alert", json=alert, headers={"X-Central-Token": "tok-teste"})
    assert r.status_code == 200, r.text
    aid = r.json()["id"]
    assert client.get("/").status_code == 401
    page = client.get("/", auth=("soc", "senha-teste"))
    assert page.status_code == 200 and "srv-erp01" in page.text
    assert "<script>alert(1)</script>" not in page.text, "XSS: conteúdo do alerta não foi escapado"
    det = client.get(f"/alerta/{aid}", auth=("soc", "senha-teste"))
    assert det.status_code == 200 and "185.220.101.47" in det.text
    r = client.post(f"/alerta/{aid}/status", data={"status": "em_analise"}, auth=("soc", "senha-teste"), follow_redirects=False)
    assert r.status_code == 303 and db.get_alert(aid)["status"] == "em_analise"
    print("server OK: recebe alerta com token, painel protegido, conteúdo escapado, status atualizado")


def test_telegram_html():
    from central import notify
    alert = {"timestamp": "2026-12-08T14:39:28.123-0300", "location": "10.0.0.1", "agent": {"id": "000", "name": "wazuh"},
             "rule": {"id": "100431", "level": 12, "mitre": {"id": ["T1110"], "technique": ["Brute Force"]}},
             "data": {"srcip": "203.0.113.9", "srcuser": "<b>x</b>"}, "full_log": "id=firewall m=1585 <i>"}
    row = {"id": 7, "level": 12, "rule_id": "100431", "agent": "wazuh", "srcip": "203.0.113.9",
           "description": "SOC: força bruta & teste", "raw": json.dumps(alert)}
    msg = notify.build_telegram_html(row, None)
    assert "Fonte: <code>Firewall (log recebido pelo SOC)</code>" in msg, msg
    assert "Máquina" not in msg and "&lt;b&gt;x&lt;/b&gt;" in msg and "força bruta &amp; teste" in msg
    assert "T1110 Brute Force" in msg and "https://10.0.0.50" in msg and "<pre>id=firewall m=1585 &lt;i&gt;</pre>" in msg
    print("telegram OK: fonte do syslog identificada, HTML escapado, MITRE e rodapé presentes")


if __name__ == "__main__":
    test_email_audit(); test_domain_variants(); test_server(); test_telegram_html()
    print("\nTODOS OS TESTES PASSARAM")
