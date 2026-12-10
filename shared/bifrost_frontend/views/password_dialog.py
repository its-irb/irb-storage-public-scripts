"""Diálogo "escribe tu contraseña" (compartido por mount y transfer).

BIFROST no guarda la contraseña después de entrar: cuando hace falta otra vez (renovar credenciales de un servidor,
montar un share de NetApp) se pide aquí, se comprueba contra LDAP, se entrega a quien la pidió envuelta en una
`Contrasena` y se vacía el campo.
"""

from __future__ import annotations

from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import ErrorBanner, btn_primary, btn_secondary, open_dialog, styled_field
from ..theme import C_PRIMARY, C_TEXT_DIM
from .login import _LDAP_ERRORS


def pedir_contrasena(
    page: ft.Page,
    *,
    usuario: str,
    title: str,
    message: str,
    no_ldap: bool,
    on_ok: Callable[[backend.Contrasena], None],
    on_cancel: Callable[[], None] | None = None,
    accion_extra: tuple[str, Callable[[], None]] | None = None,
    boton: str = "Continue",
) -> None:
    """Pide la contraseña de `usuario`. Si es correcta (con LDAP se comprueba; sin LDAP no se puede), cierra el diálogo y
    llama a `on_ok(Contrasena)`. Con Cancelar llama a `on_cancel`. `accion_extra` añade un tercer botón (texto y
    función) que cierra el diálogo y sigue sin contraseña. `boton` es el texto del botón principal: nombra lo que
    va a pasar ("Renew", "Renew and copy"), no "Continue" cuando se puede evitar."""
    pass_tf, pass_col = styled_field("Password", password=True)
    pass_tf.autofocus = True
    err = ErrorBanner(visible=False)
    busy = ft.ProgressRing(width=16, height=16, stroke_width=2, color=C_PRIMARY, visible=False)
    ok_btn = btn_primary(boton, icon=ft.Icons.CHECK)
    cancel_btn = btn_secondary("Cancel")

    def _set_busy(value: bool) -> None:
        ok_btn.disabled = cancel_btn.disabled = pass_tf.disabled = value
        busy.visible = value

    def _show_error(msg: str) -> None:
        err.value, err.visible = msg, True
        _set_busy(False)
        page.update()

    def submit(e=None) -> None:
        pwd = pass_tf.value or ""
        if not pwd:
            err.value, err.visible = "Password is required.", True
            page.update()
            return
        _set_busy(True)
        err.visible = False
        page.update()

        def _check() -> None:
            if no_ldap:
                ok, motivo = True, None
            else:
                ok, motivo = backend.validar_credenciales_ldap({"usuario": usuario,
                                                                "password": backend.Contrasena(pwd)})
            if ok:
                backend.ui_call(page, lambda: _accept(pwd))
            else:
                msg = _LDAP_ERRORS.get(motivo, ("Wrong password. Please try again.", None))[0]
                backend.ui_call(page, lambda: _show_error(msg))

        backend.safe_thread(page, _check).start()

    def _accept(pwd: str) -> None:
        pass_tf.value = ""            # el campo no se queda con la contraseña
        page.pop_dialog()
        on_ok(backend.Contrasena(pwd))

    def cancel(e=None) -> None:
        pass_tf.value = ""
        page.pop_dialog()
        if on_cancel:
            on_cancel()

    def extra(e=None) -> None:
        pass_tf.value = ""
        page.pop_dialog()
        accion_extra[1]()

    pass_tf.on_submit = submit
    ok_btn.on_click = submit
    cancel_btn.on_click = cancel
    botones = [busy, cancel_btn, ok_btn]       # el indicador de espera junto a los botones, sin hueco extra en el cuerpo
    if accion_extra:
        botones.insert(2, btn_secondary(accion_extra[0], on_click=extra))

    open_dialog(
        page,
        title=title,
        subtitle=f"User {usuario}",
        color=C_PRIMARY,
        icon=ft.Icons.LOCK_OUTLINE,
        body=[
            ft.Text(message, size=13, color=C_TEXT_DIM),
            pass_col,
            err,
        ],
        actions=botones,
    )
