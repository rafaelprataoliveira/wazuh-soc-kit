"""Eventos dos módulos -> arquivo JSON lido pelo Wazuh (regras 100300+).

Cada linha é um objeto JSON com: soc_module, soc_event, soc_target, soc_detail.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from . import config

log = logging.getLogger("central.events")


def emit(module: str, event: str, target: str, detail: str, **extra) -> dict:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "soc_module": module,
        "soc_event": event,
        "soc_target": target,
        "soc_detail": detail[:900],
        **extra,
    }
    line = json.dumps(record, ensure_ascii=False)
    try:
        config.EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(config.EVENTS_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:
        # Sem o arquivo, o evento não chega ao Wazuh: registra no log do serviço para não perder.
        log.error("não consegui gravar evento em %s: %s | %s", config.EVENTS_FILE, e, line)
    log.info("evento %s/%s: %s - %s", module, event, target, detail[:200])
    return record
