"""Qué pasa justo después del login (compartido por mount y transfer): pedir credenciales de todos los servidores con la
contraseña recién escrita y soltarla."""

from __future__ import annotations

import logging
import threading
from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import build_loading_content, show_dialog
from ..theme import C_WARNING

log = logging.getLogger("bifrost.auth")

_MOTIVOS = {"denied": "MinIO did not accept your password", "unreachable": "could not connect",
            "error": "unexpected error"}


def renovar_todo_y_seguir(page: ft.Page, state: dict, creds: dict, *, show_screen: Callable,
                          despues: Callable[[], None],
                          en_paralelo: Callable[[str, object], None] | None = None) -> None:
    """Pide credenciales de TODOS los servidores con la contraseña recién escrita y la suelta: BIFROST no la guarda
    (`state["credenciales_ldap"]` se queda solo con el usuario y se saca la contraseña de `creds`). Mientras tanto,
    una pantalla de espera sencilla: el usuario solo necesita saber que se está cargando algo. Un servidor que falla no
    impide entrar: queda sin credenciales y se le pedirá la contraseña la primera vez que se use. Al terminar llama a
    `despues` y, si algún servidor falló, avisa de cuáles.

    `en_paralelo(usuario, contrasena)` es una tarea más que necesita la contraseña recién escrita (en transfer, la lista de
    shares de NetApp): se lanza a la vez que las credenciales y `despues` espera a que acabe. Si falla no impide entrar,
    y ella misma apunta lo que haga falta en `state` (p. ej. el motivo)."""
    usuario, contrasena = creds["usuario"], creds.pop("password", None)
    state["credenciales_ldap"] = {"usuario": usuario}
    show_screen(build_loading_content("Signing you in..."))

    def _tarea() -> None:
        try:
            en_paralelo(usuario, contrasena)
        except Exception:
            log.exception("login: the extra task with the password failed")

    def _bg() -> None:
        extra = threading.Thread(target=_tarea, daemon=True) if en_paralelo else None
        if extra:
            extra.start()
        try:
            resultados = backend.renovar_credenciales_de_todos(usuario, contrasena)
        except Exception:
            log.exception("credentials: could not request the credentials of the servers")
            resultados = {}
        if extra:
            extra.join()

        def _seguir() -> None:
            despues()
            fallidos = {s: r for s, r in resultados.items() if r != "ok"}
            if fallidos:
                detalle = "\n".join(f"  • {s}: {_MOTIVOS.get(r, r)}" for s, r in fallidos.items())
                show_dialog(page, "Some servers have no credentials",
                            f"BIFROST could not get credentials from:\n{detalle}\n\nYou can still use the others. "
                            "For these, BIFROST will ask for your password when you choose them.", C_WARNING)

        backend.ui_call(page, _seguir)

    backend.safe_thread(page, _bg).start()
