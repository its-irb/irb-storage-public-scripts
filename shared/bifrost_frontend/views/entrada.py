"""Qué pasa justo después del login (compartido por mount y transfer): pedir credenciales de todos los servidores con la
contraseña recién escrita y soltarla."""

from __future__ import annotations

import logging
from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import build_loading_content, show_dialog
from ..theme import C_WARNING

log = logging.getLogger("bifrost.auth")

_MOTIVOS = {"denied": "MinIO did not accept your password", "unreachable": "could not connect",
            "error": "unexpected error"}


def renovar_todo_y_seguir(page: ft.Page, state: dict, creds: dict, *, show_screen: Callable,
                          despues: Callable[[], None]) -> None:
    """Pide credenciales de TODOS los servidores con la contraseña recién escrita y la suelta: BIFROST no la guarda
    (`state["credenciales_ldap"]` se queda solo con el usuario y se saca la contraseña de `creds`). Un servidor que
    falla no impide entrar: queda sin credenciales y se le pedirá la contraseña la primera vez que se use. Al terminar
    llama a `despues` y, si algún servidor falló, avisa de cuáles."""
    usuario, contrasena = creds["usuario"], creds.pop("password", None)
    state["credenciales_ldap"] = {"usuario": usuario}
    show_screen(build_loading_content("Getting your MinIO credentials..."))

    def _bg() -> None:
        try:
            resultados = backend.renovar_credenciales_de_todos(usuario, contrasena)
        except Exception:
            log.exception("credentials: could not request the credentials of the servers")
            resultados = {}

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
