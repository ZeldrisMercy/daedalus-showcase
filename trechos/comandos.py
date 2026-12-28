# DAEDALUS · Copyright (c) 2026 Ícaro de Souza Mariano. Todos os direitos reservados / All rights reserved.
# Trecho de tools/coleta.py, commit 6385c20 do repositório privado. Recorte: 4 dos 35 comandos, sem o modo de
# simulação, sem a leitura de arquivos e sem o mascaramento de senha. argv e _done são idênticas ao original.
"""Read-only by construction: every command is an exact argument list from an allowlist, and no shell ever runs.

A field that does not match its pattern is refused before anything starts. A command that fails becomes a recorded
reason, never a silent blank: that is what later fills the Coverage tab of the report.
"""
import re
import string
import subprocess
import time

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
OUTPUT_LIMIT = 8 * 1024 * 1024

# A template field in braces must match its pattern.
FIELDS = {"vmid": r"[0-9]{1,9}", "node": r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}",
          "agent": r"get-osinfo|get-host-name|info", "opt": r"/[A-Za-z0-9/._-]{1,80}"}

PVE = {
    "versao": ("pvesh", "get", "/version", "--output-format", "json"),
    "agente": ("pvesh", "get", "/nodes/{node}/qemu/{vmid}/agent/{agent}", "--output-format", "json"),
}

ESXI = {
    "versao": ("esxcli", "system", "version", "get"),
    "avancado": ("esxcli", "system", "settings", "advanced", "list", "-o", "{opt}"),
}

PLATFORMS = {"pve": PVE, "esxi": ESXI}


class Runner:
    """Runs allowlisted commands and keeps a log of what ran, for how long and why it failed."""

    def __init__(self, platform, timeout=30, budget=900):
        self.allow = PLATFORMS[platform]
        self.fields = dict(FIELDS)
        self.timeout = timeout
        self.deadline = time.monotonic() + budget
        self.log = []

    def argv(self, key, **values):
        template = self.allow[key]
        for name, value in values.items():
            if not re.fullmatch(self.fields[name], str(value)):
                raise ValueError(f"campo {name} fora do padrão")
        needed = {name for part in template for _, name, _, _ in string.Formatter().parse(part) if name}
        if needed - set(values):
            raise ValueError("campo ausente")
        return tuple(part.format(**values) for part in template)

    def run(self, key, timeout=None, **values):
        """Return dict(ok, saida, motivo). Never raises for command failures."""
        started = time.monotonic()
        try:
            argv = self.argv(key, **values)
        except (KeyError, ValueError) as exc:
            return self._done(key, None, False, "", f"recusado pela lista de comandos: {exc}", started)
        return self._run(key, argv, argv, timeout, started)

    def _run(self, key, argv, shown, timeout, started):
        if time.monotonic() > self.deadline:
            return self._done(key, shown, False, "", "tempo total da coleta esgotado", started)
        env = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                                  timeout=timeout or self.timeout, shell=False, check=False)
        except FileNotFoundError:
            return self._done(key, shown, False, "", "comando inexistente neste host", started)
        except PermissionError:
            return self._done(key, shown, False, "", "sem permissão para executar", started)
        except subprocess.TimeoutExpired:
            return self._done(key, shown, False, "", f"sem resposta em {timeout or self.timeout} s", started)
        except OSError as exc:
            return self._done(key, shown, False, "", f"falha do sistema: {exc.strerror}", started)
        text = proc.stdout[:OUTPUT_LIMIT].decode("utf-8", "replace")
        if proc.returncode != 0:
            err = proc.stderr[:2000].decode("utf-8", "replace").strip().splitlines()
            reason = f"código {proc.returncode}" + (f": {err[-1][:300]}" if err else "")
            return self._done(key, shown, False, text, reason, started)
        return self._done(key, shown, True, text, None, started)

    def _done(self, key, argv, ok, text, reason, started):
        self.log.append(dict(etapa=key, comando=" ".join(argv) if argv else None, ok=ok,
                             motivo=reason, segundos=round(time.monotonic() - started, 3)))
        return dict(ok=ok, saida=text, motivo=reason)
