"""Antes de lanzar algo largo (copia, check): que a las credenciales les quede margen (compartido por mount y transfer).

Un `rclone` en marcha no puede recibir credenciales nuevas: muere cuando caducan las suyas. Por eso, si al lanzar una copia
a las credenciales les quedan menos de `STS_MARGEN_DIAS` (en Open OnDemand, si ya caducaron), se ofrece renovarlas antes,
en un diálogo encima de la pantalla actual (sin perder lo que el usuario tiene escrito).
"""

from __future__ import annotations

from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import btn_primary, open_dialog, show_dialog
from ..theme import C_ERROR, C_PRIMARY, C_TEXT_DIM
from .password_dialog import pedir_contrasena

_FALLOS = {"denied": "MinIO did not accept your password.", "unreachable": "Could not connect to the server.",
           "error": "Unexpected error."}


def asegurar_margen(page: ft.Page, *, perfil: str, endpoint: str, extra_config: dict | None, usuario: str,
                    no_ldap: bool, operacion: str, continuar: Callable[[], None],
                    on_renovado: Callable[[], None] | None = None) -> None:
    """Llama a `continuar` si a las credenciales de `perfil` les queda margen; si no, ofrece renovarlas primero (pide la
    contraseña) o seguir con las que hay ("Continue anyway", solo si todavía valen). Con Cancelar no se lanza nada.
    `on_renovado` se llama tras renovar con éxito, antes de `continuar` (p. ej. para refrescar la caducidad que se ve)."""
    if not backend.hay_que_renovar_credenciales(perfil, usuario):
        continuar()
        return
    info = backend.get_session_info(perfil)
    vigentes = info is not None and info.usuario == usuario and info.remaining is not None and not info.expired
    if vigentes:
        mensaje = (f"The credentials for {perfil} expire in {info.remaining_text()}. A {operacion} that runs longer than "
                   "that would stop when they expire. Type your password to renew them first.")
    else:
        mensaje = f"BIFROST has no valid credentials for {perfil}. Type your password to get new ones."

    def _renovar(contrasena) -> None:
        espera = ft.Row([ft.ProgressRing(width=18, height=18, stroke_width=2, color=C_PRIMARY),
                         ft.Text("Renewing credentials…", size=13, color=C_TEXT_DIM)], spacing=12)
        open_dialog(page, title="Renewing credentials", subtitle=perfil, color=C_PRIMARY, icon=ft.Icons.AUTORENEW,
                    body=[espera], actions=[])

        def _bg() -> None:
            resultado = backend.renovar_perfil(perfil, endpoint, usuario, contrasena, extra_config)

            def _despues() -> None:
                page.pop_dialog()
                if resultado == "ok":
                    if on_renovado:
                        on_renovado()
                    continuar()
                else:
                    show_dialog(page, "Credentials not renewed",
                                f"{_FALLOS.get(resultado, resultado)} The {operacion} was not started.", C_ERROR)

            backend.ui_call(page, _despues)

        backend.safe_thread(page, _bg).start()

    pedir_contrasena(
        page, usuario=usuario, no_ldap=no_ldap,
        title="Credentials expire soon" if vigentes else "Credentials needed",
        message=mensaje, on_ok=_renovar,
        accion_extra=("Continue anyway", continuar) if vigentes else None,
    )
