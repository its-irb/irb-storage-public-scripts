"""Antes de lanzar algo largo (copia, check): que a las credenciales les quede margen (compartido por mount y transfer).

Un `rclone` en marcha no puede recibir credenciales nuevas: muere cuando caducan las suyas. Por eso, si al lanzar una copia
a las credenciales les quedan menos de `STS_MARGEN_DIAS` (en Open OnDemand, si ya caducaron), se ofrece renovarlas antes,
en un diálogo encima de la pantalla actual (sin perder lo que el usuario tiene escrito). El mismo diálogo, con `forzar`,
sirve para reanudar una operación que se cortó porque caducaron.
"""

from __future__ import annotations

from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import open_dialog, show_dialog
from ..theme import C_ERROR, C_PRIMARY, C_TEXT_DIM
from .password_dialog import pedir_contrasena

# Por qué falló la renovación y qué hacer. Un error no se disculpa ni es vago: dice qué pasó y cómo seguir.
FALLOS_RENOVACION = {
    "denied": "MinIO did not accept your password. Try again.",
    "unreachable": "BIFROST could not connect to the server. Check that you are on the IRB network or the VPN.",
    "error": "Something unexpected went wrong. Try again; if it keeps failing, contact ITS.",
}


def asegurar_margen(page: ft.Page, *, perfil: str, endpoint: str, extra_config: dict | None, usuario: str,
                    no_ldap: bool, operacion: str, continuar: Callable[[], None],
                    on_renovado: Callable[[], None] | None = None, forzar: bool = False) -> None:
    """Llama a `continuar` si a las credenciales de `perfil` les queda margen; si no, ofrece renovarlas primero (pide la
    contraseña) o seguir con las que hay ("Continue anyway", solo si todavía valen). Con Cancelar no se lanza nada.
    `on_renovado` se llama tras renovar con éxito, antes de `continuar` (p. ej. para refrescar la caducidad que se ve).

    Con `forzar` no se mira el margen: se renuevan siempre (la operación se cortó porque caducaron) y no se ofrece seguir
    con las que hay."""
    if not forzar and not backend.hay_que_renovar_credenciales(perfil, usuario):
        continuar()
        return
    info = backend.get_session_info(perfil)
    vigentes = (not forzar and info is not None and info.usuario == usuario and info.remaining is not None
                and not info.expired)
    if forzar:
        titulo, boton = "Credentials expired", "Renew and resume"
        if operacion == "copy":
            mensaje = ("The credentials expired while the copy was running. Renew them to start the copy again. Files "
                       "already copied are skipped, but rclone checks them again first, so a big folder can take a while.")
        else:
            mensaje = (f"The credentials expired while the {operacion} was running. Renew them to start the {operacion} "
                       "again from the beginning.")
    elif vigentes:
        titulo, boton = "Credentials expire soon", f"Renew and {operacion}"
        mensaje = (f"The credentials for {perfil} expire in {info.remaining_text()}. A {operacion} that takes longer "
                   "would stop when they expire. Renew them now so it can finish.")
    else:
        titulo, boton = "Credentials needed", f"Renew and {operacion}"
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
                                f"{FALLOS_RENOVACION.get(resultado, resultado)} The {operacion} was not started.", C_ERROR)

            backend.ui_call(page, _despues)

        backend.safe_thread(page, _bg).start()

    pedir_contrasena(
        page, usuario=usuario, no_ldap=no_ldap, title=titulo, message=mensaje, on_ok=_renovar, boton=boton,
        accion_extra=("Continue anyway", continuar) if vigentes else None,
    )
