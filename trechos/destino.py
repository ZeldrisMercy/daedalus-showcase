# DAEDALUS · Copyright (c) 2026 Ícaro de Souza Mariano. Todos os direitos reservados / All rights reserved.
# Trecho de tools/remoto.py, commit 6385c20 do repositório privado. Recorte: só a leitura do destino e a montagem do
# comando ssh. O tipo de erro foi simplificado para ValueError; as regras são as mesmas.
"""How the workstation reaches a host. Nothing typed by the user can turn into an ssh option, and a host key that
is new or changed stops the run instead of being accepted in the middle of a collection.
"""
import re


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


DESTINATION = re.compile(r"(?:(?P<user>[A-Za-z0-9._-]+)@)?(?P<host>[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])"
                         r"(?::(?P<port>[0-9]{1,5}))?")


def destination(dest, port=None):
    """(ssh destination, port) from usuario@host, usuario@host:porta, an IPv6 in brackets or an alias of
    ~/.ssh/config. A port written in the destination wins over the port option."""
    m = DESTINATION.fullmatch(dest or "")
    need(m is not None and not (m.group("host").startswith("-")), "destino inválido")
    host = m.group("host").strip("[]")
    if m.group("port"):
        port = int(m.group("port"))
    need(port is None or 0 < int(port) < 65536, "porta inválida")
    return ((m.group("user") + "@" if m.group("user") else "") + host), (int(port) if port else None)


def transport(dest, command, port=None):
    """The user's ~/.ssh/config applies as usual: aliases, User, Port, IdentityFile and ProxyJump."""
    dest, port = destination(dest, port)
    argv = ["ssh", "-T", "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=yes"]
    if port:
        argv += ["-p", str(port)]
    return argv + ["--", dest, command]
