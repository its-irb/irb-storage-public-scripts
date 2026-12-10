"""Vista de renovación de credenciales STS (compartida por mount y transfer)."""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

import flet as ft
from bifrost_backend import backend
from bifrost_backend.common.constants import STS_DURACION_DIAS

from ..components import (
    btn_primary, btn_secondary, build_header, card, error_code_row, issue_reference, nav_bar, section_title, tip_box,
)
from .password_dialog import pedir_contrasena
from ..theme import (
    C_ACCENT, C_BG, C_BORDER, C_ERROR, C_PRIMARY, C_SURFACE2, C_TEXT, C_TEXT_DIM,
    C_WARNING, FONT_MONO, MONO_FALLBACK, tint,
)

log = logging.getLogger("bifrost.auth")

def _duracion_texto(segundos: int) -> str:
    """"7 days", "1 day 2 h", "45 min": cuánto durarán las credenciales que se piden."""
    dias, resto = divmod(segundos, 86400)
    horas = resto // 3600
    if dias:
        return f"{dias} day{'s' if dias != 1 else ''}" + (f" {horas} h" if horas else "")
    return f"{horas} h" if horas else f"{max(resto // 60, 1)} min"


# Estado de la tarjeta de arriba → icono y color
_STATES = {
    "waiting": (ft.Icons.LOCK_OUTLINE, C_PRIMARY),
    "running": (ft.Icons.AUTORENEW, C_PRIMARY),
    "error":   (ft.Icons.ERROR_OUTLINE, C_ERROR),
    "done":    (ft.Icons.CHECK_CIRCLE_OUTLINE, C_ACCENT),
}


def build_credentials_content(
    page: ft.Page,
    perfil_rclone: str,
    endpoint: str,
    credenciales_ldap: dict,
    on_continue: Callable,
    extra_config: dict | None = None,
    duracion_dias: int | None = None,
    on_back: Callable | None = None,
    *,
    no_ldap: bool,
    is_web: bool = False,
    done_message: str,
    on_cancel: Callable | None = None,
    cancel_label: str = "Back",
) -> ft.Control:
    """Renueva las credenciales STS en un hilo, con el progreso en pantalla.

    BIFROST no guarda la contraseña: `credenciales_ldap` trae el usuario y, solo si se acaba de escribir, la contraseña.
    Sin ella, la pantalla la pide en un diálogo antes de renovar (y otra vez si MinIO la rechaza). Tras renovar, se suelta.

    Arriba, una tarjeta con el estado (renovando, error con qué hacer, renovadas); debajo, el log de la renovación.
    Si falla, deja reintentar ("Try again"), salvo cuando es la contraseña sin LDAP (`on_back`: volver al login).
    Con `on_cancel`, un botón (`cancel_label`) arriba a la izquierda sale de la pantalla en cualquier momento sin
    esperar al resultado.
    """
    dias = duracion_dias or STS_DURACION_DIAS
    segundos = backend.duracion_sts_segundos(dias)    # en Open OnDemand, lo que le queda al job
    duracion = _duracion_texto(segundos)
    automatic = duracion_dias is None
    contrasena = credenciales_ldap.get("password")    # None: se pide en el diálogo
    cancelled = False   # tras salir con on_cancel, el hilo que siga en marcha ya no toca la pantalla ni navega

    log_list = ft.ListView(
        expand=True,
        auto_scroll=True,
        spacing=0,
        padding=ft.Padding.all(12),
    )
    log_container = ft.Container(
        content=log_list,
        bgcolor=C_BG,
        border=ft.Border.all(1, C_BORDER),
        border_radius=8,
        height=240,
    )

    # ── Tarjeta de estado ─────────────────────────────────────────────────
    state_icon  = ft.Icon(ft.Icons.AUTORENEW, size=24)
    state_tile  = ft.Container(content=state_icon, width=48, height=48, border_radius=12,
                               alignment=ft.Alignment.CENTER)
    title_text  = ft.Text("", size=16, weight=ft.FontWeight.W_600, color=C_TEXT)
    status_text = ft.Text("", size=13, color=C_TEXT_DIM)
    progress    = ft.ProgressBar(color=C_PRIMARY, bgcolor=C_SURFACE2, bar_height=4, border_radius=2)
    # Si falla: qué hacer y el código del error, con las mismas piezas que los diálogos de error
    hint_box    = ft.Column(spacing=10, tight=True, visible=False)

    back_btn    = btn_secondary("Back to login", icon=ft.Icons.LOGIN)
    back_btn.visible   = False
    back_btn.on_click  = lambda e: on_back() if on_back else None
    retry_btn   = btn_primary("Try again", icon=ft.Icons.REFRESH)
    retry_btn.visible  = False
    actions     = ft.Row([retry_btn, back_btn], spacing=10, wrap=True)

    def _set_state(kind: str, title: str, status: str = "", *, hint: str = "", ref: str = "") -> None:
        """Pinta la tarjeta (desde el hilo de la UI); no llama a page.update()."""
        icon, color = _STATES[kind]
        state_icon.icon, state_icon.color = icon, color
        state_tile.bgcolor = tint(color, 0.13)
        actions.visible    = kind == "error"
        title_text.value   = title
        status_text.value  = status
        status_text.visible = bool(status)
        progress.visible   = kind == "running"
        hint_box.controls  = ([tip_box(hint)] if hint else []) + ([error_code_row(page, ref)] if ref else [])
        hint_box.visible   = bool(hint or ref)

    if contrasena is None:
        _set_state("waiting", "Renew MinIO credentials", "Waiting for your password…")
    else:
        _set_state("running", "Renewing MinIO credentials", "Requesting new credentials from MinIO…")

    def panel(msg: str, color: str = C_TEXT):
        """Una línea del panel RENEWAL LOG (no va al log técnico: allí van líneas de resumen)."""
        def _add():
            log_list.controls.append(
                ft.Text(msg.rstrip("\n"), size=11, color=color,
                        font_family=FONT_MONO, font_family_fallback=MONO_FALLBACK, selectable=True)
            )
        backend.ui_call(page, _add)

    def _fail(title: str, *, retry: bool, hint: str = "", ref: str = "") -> None:
        """Estado de error (desde el hilo): para la barra, dice qué hacer y ofrece reintentar y/o volver."""
        def _show():
            if cancelled:
                return
            _set_state("error", title, hint=hint, ref=ref)
            retry_btn.visible = retry
            back_btn.visible  = on_back is not None
            page.update()
        backend.ui_call(page, _show)

    def _retry(e=None) -> None:
        log.info("credentials: retrying profile=%s", perfil_rclone)
        retry_btn.visible = False
        back_btn.visible  = False
        _set_state("running", "Renewing MinIO credentials", "Trying again…")
        log_list.controls.append(
            ft.Text("\n── Trying again ──", size=11, color=C_TEXT_DIM,
                    font_family=FONT_MONO, font_family_fallback=MONO_FALLBACK)
        )
        page.update()
        _iniciar()

    def _iniciar() -> None:
        """Renueva con la contraseña que haya o, si no hay, la pide antes."""
        if contrasena is not None:
            backend.safe_thread(page, _run).start()
            return
        _set_state("waiting", "Renew MinIO credentials", "Waiting for your password…")
        page.update()

        def _con_contrasena(c) -> None:
            nonlocal contrasena
            contrasena = c
            _set_state("running", "Renewing MinIO credentials", "Requesting new credentials from MinIO…")
            page.update()
            backend.safe_thread(page, _run).start()

        def _sin_contrasena() -> None:
            if cancelled:
                return
            if on_cancel is not None:
                _cancel()                  # sale de la pantalla, como el botón de arriba
                return
            _fail("Password not entered", retry=True,
                  hint="Type your password to renew the credentials, or go back.")

        pedir_contrasena(
            page, usuario=credenciales_ldap["usuario"], no_ldap=no_ldap,
            title="Renew MinIO credentials",
            message=f"Type your password to get new credentials for {perfil_rclone}. "
                    "BIFROST does not keep it: it is used now and then discarded.",
            boton="Renew",
            on_ok=_con_contrasena, on_cancel=_sin_contrasena,
        )

    def _cancel(e=None) -> None:
        nonlocal cancelled
        cancelled = True
        log.info("credentials: renewal of profile=%s left by the user", perfil_rclone)
        on_cancel()

    retry_btn.on_click = _retry

    def _run():
        """Un intento. Un fallo inesperado también deja la pantalla en error, con "Try again", en vez de colgada."""
        try:
            _do_renew()
        except Exception:
            ref = issue_reference(backend.UNEXPECTED, "credentials")
            log.exception("credentials: unexpected error renewing profile=%s ref=%s", perfil_rclone, ref)
            panel(f"\n❌ Unexpected error while renewing the credentials. (Error {ref})", C_ERROR)
            _fail("Renewal failed", retry=True, ref=ref,
                  hint="Something unexpected went wrong. Try again; if it keeps failing, contact ITS with this code.")

    def _do_renew():
        nonlocal contrasena
        info = backend.get_session_info(perfil_rclone)
        if info is None:
            panel("⚠️  No credentials found for this profile.", C_WARNING)
        elif info.remaining is None:
            panel("⚠️  Could not read expiry from current token.", C_WARNING)
        else:
            panel(f"⚠️  Current credentials expire in: {info.remaining_text()}", C_WARNING)
        log.info("credentials: renewing profile=%s endpoint=%s days=%d current=%s", perfil_rclone, endpoint, dias,
                 info.remaining_text() if info else "none")

        panel(f"\n🔄 Requesting new STS credentials ({duracion})...", C_PRIMARY)
        panel(f"   Profile  : {perfil_rclone}", C_TEXT_DIM)
        panel(f"   Endpoint : {endpoint}", C_TEXT_DIM)
        panel(f"   User     : {credenciales_ldap['usuario']}", C_TEXT_DIM)

        try:
            creds = backend.get_credentials(
                endpoint,
                credenciales_ldap["usuario"],
                contrasena,
                segundos,
            )
        except Exception as exc:
            log.warning("credentials: request to MinIO failed: %s", exc)
            issue = backend.issue_for_exception(exc)
            ref = issue_reference(issue, "credentials")
            panel(f"\n❌ Cannot connect to MinIO — {issue.title} (Error {ref})", C_ERROR)
            hint = issue.hint_for(is_web)
            if hint:
                panel(f"   What you can do: {hint}", C_TEXT_DIM)
            _fail(f"Cannot connect to MinIO — {issue.title}", retry=True, hint=hint, ref=ref)
            return

        if creds is None:
            # Sin LDAP (on_back), el login no comprobó la contraseña: es lo más probable. Con LDAP sí la comprobó,
            # así que es otra cosa; la causa está en la línea "sts: …" del log técnico.
            if on_back:
                ref = issue_reference(backend.INVALID_CREDENTIALS, "credentials")
                panel(f"\n❌ Wrong username or password. Please try again. (Error {ref})", C_ERROR)
                # Reintentar con la misma contraseña no sirve: "Try again" la vuelve a pedir.
                contrasena = None
                _fail("Wrong username or password", retry=True, ref=ref,
                      hint="Try again and type your password again, or go back to the login.")
            else:
                ref = issue_reference(backend.UNEXPECTED, "credentials")
                panel(f"\n❌ Failed to obtain credentials. Check your password or contact ITS. (Error {ref})", C_ERROR)
                _fail("Renewal failed", retry=True, ref=ref,
                      hint="MinIO did not give new credentials. Try again; if it keeps failing, contact ITS "
                           "with this code.")
            return

        contrasena = None                      # ya no hace falta: se suelta
        panel("\n✅ Credentials obtained successfully.", C_ACCENT)
        panel("   Keeping them in memory for this session...", C_TEXT_DIM)

        backend.guardar_credenciales_minio(
            creds["AccessKeyId"],
            creds["SecretAccessKey"],
            creds["SessionToken"],
            endpoint,
            perfil_rclone,
            extra_config=extra_config,
        )

        new_info = backend.get_session_info(perfil_rclone)
        if new_info and new_info.remaining is not None:
            panel(f"   New credentials expire in: {new_info.remaining_text()}", C_ACCENT)
            log.info("credentials: renewed profile=%s expiry=%s", perfil_rclone, new_info.remaining_text())
        else:
            panel("⚠️  Could not read the expiry of the new token.", C_WARNING)
            log.warning("credentials: renewed profile=%s, but the expiry of the new token could not be read",
                        perfil_rclone)

        panel(f"\n✅ Done. {done_message}", C_ACCENT)

        def _finish():
            if cancelled:
                return
            _set_state("done", "Credentials renewed", done_message)
            page.update()

        backend.ui_call(page, _finish)
        time.sleep(1.2)
        backend.ui_call(page, lambda: None if cancelled else on_continue())

    nav_row = nav_bar(cancel_label, _cancel if on_cancel is not None else None, usuario=credenciales_ldap["usuario"])

    content = ft.Column(
        [
            build_header(subtitle="MinIO credentials — " + ("Auto renewal" if automatic else "Renewal"),
                         IS_WEB=is_web, no_ldap=no_ldap, page=page),
            ft.Container(
                content=ft.Column(
                    [
                        nav_row,
                        ft.Container(height=12),
                        section_title(f"STS {'AUTO-RENEWAL' if automatic else 'RENEWAL'} — {perfil_rclone.upper()}"),
                        ft.Container(height=12),
                        card(
                            ft.Column(
                                [
                                    ft.Row(
                                        [
                                            state_tile,
                                            ft.Column(
                                                [
                                                    title_text,
                                                    ft.Text(
                                                        ("Automatic renewal" if automatic else "Renewal")
                                                        + f" for {duracion}",
                                                        size=12, color=C_TEXT_DIM,
                                                    ),
                                                ],
                                                spacing=3, tight=True, expand=True,
                                            ),
                                        ],
                                        spacing=14,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    ),
                                    progress,
                                    status_text,
                                    hint_box,
                                    actions,
                                ],
                                spacing=16,
                            ),
                        ),
                        ft.Container(height=20),
                        section_title("RENEWAL LOG"),
                        ft.Container(height=8),
                        log_container,
                    ],
                    spacing=0,
                ),
                expand=True,
                padding=ft.Padding.only(left=24, right=24, top=0, bottom=16),
            ),
        ],
        expand=True,
        spacing=0,
    )

    # El diálogo de contraseña, ya con esta pantalla puesta (el contenido se devuelve antes de mostrarse)
    threading.Timer(0.15, lambda: backend.ui_call(page, _iniciar)).start()
    return content
