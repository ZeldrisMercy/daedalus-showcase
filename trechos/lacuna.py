# DAEDALUS · Copyright (c) 2026 Ícaro de Souza Mariano. Todos os direitos reservados / All rights reserved.
# Trecho de tools/convidados_seg.py, commit 6385c20 do repositório privado. Uma função, sem alteração.
"""An answer that arrives cut never becomes "approved": it becomes a gap with a reason, and the report shows it.

The script that runs inside the Linux guest prints FIM as its last line. Without it, `completo` stays False.
"""


def linux_gap(sec):
    """Why part of the Linux checks could not be read, or None."""
    if not sec or sec.get("tipo") != "linux" or "completo" not in sec:
        return None
    if not sec.get("completo"):
        return ("a resposta do agente veio cortada; as verificações de configuração do Linux ficaram incompletas. "
                "Rodar de novo com --tempo-max maior")
    if (sec.get("firewall") or {}).get("sem_systemctl") and not sec["firewall"].get("ufw"):
        return "firewall não verificável: o convidado não usa systemd e o DAEDALUS não lista regras para não carregar módulos"
    return None
