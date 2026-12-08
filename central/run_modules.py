"""Executa os módulos da Central (agendar com systemd timer ou cron).

    python -m central.run_modules email      # auditoria das caixas do cPanel
    python -m central.run_modules dominios   # monitor de domínios parecidos
    python -m central.run_modules todos
"""

from __future__ import annotations

import logging
import sys

from . import events
from .modules import domain_monitor, email_audit

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

MODULES = {"email": email_audit.run, "dominios": domain_monitor.run}


def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "todos"
    targets = MODULES if which == "todos" else {which: MODULES.get(which)}
    if None in targets.values():
        print(f"Módulo desconhecido: {which}. Use: {', '.join(MODULES)} ou todos")
        return 2
    code = 0
    for name, fn in targets.items():
        try:
            new = fn()
            print(f"[{name}] {len(new)} achado(s) novo(s)")
            for f in new:
                print(f"  - {f.get('event', 'dominio_parecido')}: {f['target']} - {f['detail']}")
        except Exception as e:  # um módulo com erro não impede os outros
            logging.exception("módulo %s falhou", name)
            events.emit(name, "modulo_erro", name, str(e))
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(main())
