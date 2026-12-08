"""Módulo: monitor de domínios parecidos com o da empresa (typosquatting).

Duas fontes:
1. Variações do nome (letra trocada, faltando, duplicada, homóglifos, nome + palavra como
   "suaempresa-financeiro") em vários TLDs, conferindo se o domínio existe no DNS.
2. Certificados SSL emitidos com o nome da marca (Certificate Transparency, via crt.sh).

Domínio novo encontrado vira evento para o Wazuh (regra 100310).
"""

from __future__ import annotations

import json
import logging
import socket
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .. import config, db, events

log = logging.getLogger("central.domain_monitor")
MODULE = "domain_monitor"

TYPO_TLDS = ["com.br", "com", "net", "net.br", "org", "ind.br"]
COMBO_TLDS = ["com.br", "com", "net", "online", "site", "xyz", "top", "info", "app"]
COMBO_WORDS = ["financeiro", "boleto", "boletos", "pagamento", "pagamentos", "fatura", "faturas", "cobranca",
               "nf", "nfe", "rh", "ti", "suporte", "portal", "login", "webmail", "mail", "email", "brasil",
               "br", "compras", "vendas", "fornecedor", "fornecedores", "seguro", "online"]
HOMOGLYPHS = {"m": ["rn", "nn"], "rn": ["m"], "w": ["vv"], "i": ["l", "1"], "l": ["i", "1"], "o": ["0"],
              "e": ["3"], "a": ["4"], "s": ["5"], "x": ["ks"], "t": ["f"]}
KEYBOARD = {"q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok",
            "o": "ipl", "p": "ol", "a": "qsz", "s": "adw", "d": "sfe", "f": "dgr", "g": "fht", "h": "gjy",
            "j": "hku", "k": "jli", "l": "ko", "z": "ax", "x": "zc", "c": "xv", "v": "cb", "b": "vn",
            "n": "bm", "m": "n"}


def name_variants(name: str) -> set[str]:
    out: set[str] = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])                               # letra faltando
        out.add(name[:i] + name[i] + name[i:])                         # letra duplicada
        if i < len(name) - 1:
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])   # letras invertidas
        for k in KEYBOARD.get(name[i], ""):
            out.add(name[:i] + k + name[i + 1:])                       # tecla vizinha
    for src, repls in HOMOGLYPHS.items():
        start = name.find(src)
        while start != -1:
            for r in repls:
                out.add(name[:start] + r + name[start + len(src):])
            start = name.find(src, start + 1)
    for i in range(1, len(name)):
        out.add(name[:i] + "-" + name[i:])                             # hífen no meio
    out.discard(name)
    return {v for v in out if len(v) >= 3}


def candidates(brand: str) -> set[str]:
    doms = {f"{v}.{t}" for v in name_variants(brand) for t in TYPO_TLDS}
    doms |= {f"{brand}.{t}" for t in COMBO_TLDS + TYPO_TLDS}
    for w in COMBO_WORDS:
        for t in COMBO_TLDS:
            doms |= {f"{brand}-{w}.{t}", f"{w}-{brand}.{t}", f"{brand}{w}.{t}"}
    return doms - set(config.LEGIT_DOMAINS)


def _resolves(domain: str) -> str | None:
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        return sorted({i[4][0] for i in infos})[0]
    except (socket.gaierror, UnicodeError, OSError):
        return None


def dns_scan(brand: str) -> dict[str, str]:
    socket.setdefaulttimeout(5)
    found: dict[str, str] = {}
    cands = sorted(candidates(brand))
    with ThreadPoolExecutor(max_workers=32) as pool:
        for dom, ip in zip(cands, pool.map(_resolves, cands)):
            if ip:
                found[dom] = ip
    log.info("DNS: %d candidatos verificados, %d existem", len(cands), len(found))
    return found


def ct_scan(brand: str) -> dict[str, str]:
    """Certificados com a marca no nome (crt.sh). Falha de rede não interrompe o módulo."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%{brand}%", "output": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": "central-seguranca/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode("utf-8") or "[]")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        log.warning("crt.sh indisponível: %s", e)
        return {}
    found: dict[str, str] = {}
    for cert in data:
        for name in str(cert.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not name or brand not in name.replace("-", ""):
                continue
            if any(name == d or name.endswith("." + d) for d in config.LEGIT_DOMAINS):
                continue
            found.setdefault(name, f"certificado emitido em {str(cert.get('not_before', ''))[:10]} "
                                   f"por {str(cert.get('issuer_name', ''))[:80]}")
    log.info("crt.sh: %d nomes suspeitos com certificado", len(found))
    return found


def run() -> list[dict]:
    brand = config.BRAND_NAME.lower()
    state = db.get_state(MODULE) or {}
    known = set(state.get("known", []))

    findings = []
    for dom, ip in dns_scan(brand).items():
        findings.append({"target": dom, "detail": f"domínio ativo no DNS (IP {ip})"})
    for dom, info in ct_scan(brand).items():
        findings.append({"target": dom, "detail": info})

    new = [f for f in findings if f["target"] not in known]
    for f in new:
        events.emit(MODULE, "dominio_parecido", f["target"], f["detail"])
    db.set_state(MODULE, {"known": sorted(known | {f["target"] for f in findings})})
    log.info("monitor de domínios: %d encontrados, %d novos", len(findings), len(new))
    return new
