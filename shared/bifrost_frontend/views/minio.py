"""Vista de selección de servidor MinIO (la usa bifrost-transfer; bifrost-mount tiene su propia pantalla de servidores)."""

from __future__ import annotations

from typing import Callable

import flet as ft
from bifrost_backend import backend

from ..components import ServerIdentity, btn_primary, build_header, nav_bar, section_title
from ..theme import C_BORDER, C_PRIMARY, C_SURFACE, C_TEXT_DIM, tint
from .entrada import MOTIVO_CORTO, CargaInicial


def build_minio_content(
    page: ft.Page,
    on_continue: Callable,
    *,
    no_ldap: bool,
    is_web: bool = False,
    on_back: Callable | None = None,
    usuario: str | None = None,
    carga: CargaInicial | None = None,
) -> ft.Control:
    """Una tarjeta por servidor, con la caducidad de sus credenciales. Clic = elegir, doble clic = continuar.
    `on_back()` vuelve al login; `usuario` se muestra arriba a la derecha.

    Con `carga`, la pantalla sale nada más entrar y se queda bloqueada (tarjetas apagadas, sin elegir ni continuar) hasta
    que acaban de pedirse las credenciales de todos los servidores; mientras, la etiqueta de cada tarjeta lo dice y
    pasa a su caducidad (o a por qué falló) según va llegando."""
    servers  = list(backend.MINIO_SERVERS.keys())
    selected = {"current": servers[0]}
    habilitado = {"v": carga is None}

    server_cards: dict[str, ft.Container] = {}
    identidades: dict[str, ServerIdentity] = {}
    radios: list[ft.Radio] = []

    def _paint(srv: str) -> None:
        is_sel = srv == selected["current"]
        server_cards[srv].bgcolor = tint(C_PRIMARY, 0.06) if is_sel else C_SURFACE
        server_cards[srv].border  = ft.Border.all(1, C_PRIMARY if is_sel else C_BORDER)
        identidades[srv].resaltar(C_PRIMARY if is_sel else C_TEXT_DIM)

    def _update_card_styles():
        for srv in server_cards:
            _paint(srv)
        page.update()

    def on_radio_change_and_select(srv_name: str):
        if not habilitado["v"]:
            return
        rg.value = srv_name
        selected["current"] = srv_name
        _update_card_styles()

    def _eleccion(srv_name: str) -> dict:
        return {
            "servidor": srv_name,
            "perfil":   backend.MINIO_SERVERS[srv_name]["IRB"]["profile"],
            "endpoint": backend.MINIO_SERVERS[srv_name]["IRB"]["endpoint"],
        }

    def make_server_card(srv_name: str) -> ft.GestureDetector:
        info = backend.MINIO_SERVERS[srv_name]["IRB"]
        identidades[srv_name] = ServerIdentity(srv_name, info["endpoint"], backend.get_session_info(info["profile"]),
                                               ocupar_ancho=True)
        if carga is not None:
            identidades[srv_name].cargando()
        radio = ft.Radio(value=srv_name, active_color=C_PRIMARY, disabled=not habilitado["v"])
        radios.append(radio)
        c = ft.Container(
            content=ft.Row(
                [radio, identidades[srv_name].control],
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=14,
            ),
            opacity=1 if habilitado["v"] else 0.55,
            border_radius=10,
            padding=ft.Padding.only(left=8, right=18, top=14, bottom=14),
        )
        server_cards[srv_name] = c
        _paint(srv_name)
        return ft.GestureDetector(
            content=c,
            on_tap=lambda e, s=srv_name: on_radio_change_and_select(s),
            on_double_tap=lambda e, s=srv_name: on_continue(_eleccion(s)) if habilitado["v"] else None,
            mouse_cursor=ft.MouseCursor.CLICK,
        )

    rg = ft.RadioGroup(
        content=ft.Column([make_server_card(s) for s in servers], spacing=12),
        value=servers[0],
    )

    def on_radio_change(e):
        if not habilitado["v"]:
            return
        selected["current"] = rg.value
        _update_card_styles()

    rg.on_change = on_radio_change

    continuar_btn = btn_primary("Continue", icon=ft.Icons.ARROW_FORWARD, disabled=not habilitado["v"],
                                on_click=lambda e: on_continue(_eleccion(selected["current"])))

    def _al_llegar(servidor: str, resultado: str) -> None:
        """Acabó de pedirse un servidor: su etiqueta pasa a la caducidad, o a por qué falló."""
        if resultado == "ok":
            identidades[servidor].caducidad(backend.get_session_info(backend.MINIO_SERVERS[servidor]["IRB"]["profile"]))
        else:
            identidades[servidor].fallo(MOTIVO_CORTO.get(resultado, resultado))
        page.update()

    def _al_terminar() -> None:
        """Acabaron todos: las tarjetas se activan y se puede continuar."""
        habilitado["v"] = True
        for radio in radios:
            radio.disabled = False
        for tarjeta in server_cards.values():
            tarjeta.opacity = 1
        continuar_btn.disabled = False
        page.update()

    if carga is not None:
        carga.vincular(_al_llegar, _al_terminar)

    content = ft.Column(
        [
            build_header(subtitle="MinIO servers", IS_WEB=is_web, no_ldap=no_ldap, page=page),
            ft.Container(
                content=ft.Column(
                    [
                        nav_bar("Back to login", on_back, usuario=usuario),
                        ft.Container(height=12),
                        section_title("SELECT DESTINATION SERVER"),
                        ft.Container(height=6),
                        ft.Text("Choose the MinIO server you want to copy to. Double-click a server to continue.",
                                size=12, color=C_TEXT_DIM),
                        ft.Container(height=16),
                        rg,
                        ft.Container(height=24),
                        ft.Row([continuar_btn], alignment=ft.MainAxisAlignment.END),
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

    return content
