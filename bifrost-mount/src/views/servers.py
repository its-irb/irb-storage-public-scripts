"""Pantalla principal de bifrost-mount: una tarjeta por servidor MinIO para montarlo entero, abrirlo o desmontarlo."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Callable

import flet as ft

from bifrost_backend import backend
from bifrost_backend.common.constants import NO_LDAP, STS_MARGEN_MONTAJE_DIAS
from bifrost_frontend.frontend import *
from bifrost_frontend.views.entrada import MOTIVO_CORTO
from bifrost_frontend.views.margen import FALLOS_RENOVACION

from views.server_card import ServerCard
from views.winfsp_dialog import prompt_install_winfsp

log = logging.getLogger("bifrost.mount")


def build_servers_content(
    page: ft.Page,
    *,
    usuario: str,
    on_credentials: Callable[[str, int | None], None],
    on_back: Callable[[], None],
    mount_on_load: str | None = None,
    carga: CargaInicial | None = None,
) -> ft.Control:
    """Una tarjeta por servidor de `MINIO_SERVERS`, con su estado leído del backend (no se guarda aparte).

    `on_credentials(servidor, días)` lleva a la pantalla de credenciales: con `días=None`, la renovación automática
    antes de montar (al volver, `main` pasa `mount_on_load=servidor` y se monta); con días, la renovación a mano.
    `on_back()` vuelve al login. "Back to login" cierra la sesión: si hay algo montado, avisa y lo desmonta antes de
    salir (si se confirma), y descarta las credenciales en memoria.

    Con `carga`, la pantalla sale nada más entrar y las tarjetas se quedan sin poder usarse hasta que acaban de pedirse
    las credenciales de todos los servidores; mientras, la etiqueta de cada una lo dice y pasa a su caducidad (o a por qué
    falló) según va llegando.
    """
    servers = {srv: cfg["IRB"] for srv, cfg in backend.MINIO_SERVERS.items()}
    mount_points: dict[str, str | None] = dict.fromkeys(servers)   # dónde está montado cada uno (None: no lo está)
    busy: set[str] = set(servers)                                    # montando, desmontando o comprobando
    pendientes = {"v": carga is not None}                            # las credenciales de entrada aún se están pidiendo
    resueltos: dict[str, str] = {}                                   # servidor → resultado, según va llegando
    cards: dict[str, ServerCard] = {}

    def _profile(srv: str) -> str:
        return servers[srv]["profile"]

    # ── Pintar (solo desde el hilo de la UI) ──────────────────────────────
    def _show(srv: str, status: str = "", color: str = C_TEXT_DIM) -> None:
        resultado = resueltos.get(srv)
        cards[srv].show(mount_point=mount_points[srv], session=backend.get_session_info(_profile(srv)),
                        status=status, status_color=color, busy=srv in busy or pendientes["v"],
                        mount_restante=_restante_del_montaje(srv),
                        cargando_credenciales=pendientes["v"] and srv not in resueltos,
                        fallo=MOTIVO_CORTO.get(resultado, resultado) if resultado and resultado != "ok" else "")
        page.update()

    def _restante_del_montaje(srv: str):
        """Lo que queda a las credenciales con las que se lanzó el montaje de `srv` (None: no está montado o no se sabe)."""
        caduca = backend.mount_expiry(_profile(srv)) if mount_points[srv] else None
        return caduca - datetime.now(timezone.utc) if caduca else None

    def _start(srv: str, status: str) -> None:
        busy.add(srv)
        _show(srv, status)

    def _finish(srv: str, status: str = "", color: str = C_TEXT_DIM) -> None:
        busy.discard(srv)
        _show(srv, status, color)

    # ── Acciones ──────────────────────────────────────────────────────────
    def volver_al_login() -> None:
        """"Back to login" es cerrar sesión: lo montado lleva las credenciales de esta sesión, así que se desmonta (con
        confirmación) y se descartan las credenciales. Sin nada montado, sale directamente."""
        if busy:
            show_dialog(page, "Please wait", "BIFROST is still mounting, unmounting or checking a server. "
                        "Try again in a moment.", C_WARNING)
            return
        montados = [s for s, p in mount_points.items() if p and backend.is_mounted(p)]

        def _salir() -> None:
            backend.olvidar_credenciales()
            on_back()

        if not montados:
            _salir()
            return

        def _confirmar(e=None) -> None:
            page.pop_dialog()
            for s in montados:
                _start(s, "Unmounting...")

            def _do() -> None:
                fallos = []
                for s in montados:
                    log.info("unmount: server=%s (back to login)", s)
                    try:
                        desmontado = backend.unmount_profile(_profile(s))
                    except Exception:
                        log.exception("unmount %s failed", s)
                        desmontado = False
                    if not desmontado:
                        fallos.append(s)

                def _despues() -> None:
                    for s in montados:
                        if s not in fallos:
                            mount_points[s] = None
                        _finish(s)
                    if fallos:     # no se sale: algo sigue montado con las credenciales de esta sesión
                        show_issue(page, backend.UNMOUNT_FAILED, is_web=False, context=", ".join(fallos),
                                   screen="mount")
                    else:
                        _salir()
                backend.ui_call(page, _despues)

            backend.safe_thread(page, _do).start()

        lista = "\n".join(f"  • {s}" for s in montados)
        show_dialog(page, "Unmount before leaving?",
                    f"Going back to the login closes your session, so these will be unmounted:\n{lista}\n\n"
                    "Anything open from them (a file, a copy) will stop.", C_WARNING,
                    actions=[btn_secondary("Cancel", on_click=lambda e: page.pop_dialog()),
                             btn_primary("Unmount and go back", on_click=_confirmar)])

    def mount(srv: str) -> None:
        """Monta el servidor, o abre su carpeta si ya está montado. Antes, renueva las credenciales si hace falta."""
        if srv in busy or pendientes["v"]:
            return
        mount_point = mount_points[srv]
        if mount_point and backend.is_mounted(mount_point):
            log.info("mount: %s is already mounted, opening %s", srv, mount_point)
            backend.open_in_file_browser(_openable(mount_point))
            return
        if backend.hay_que_renovar_credenciales(_profile(srv), usuario, STS_MARGEN_MONTAJE_DIAS):
            on_credentials(srv, None)
            return
        _start(srv, "Mounting...")

        def _do():
            log.info("mount: server=%s profile=%s", srv, _profile(srv))
            mounted_at, error = None, None
            try:
                mounted_at = backend.mount_profile(_profile(srv))
            except backend.WinFspMissingError:
                log.info("mount: WinFsp missing")

                def _ask():
                    _finish(srv)
                    prompt_install_winfsp(page, on_success=lambda: mount(srv))
                backend.ui_call(page, _ask)
                return
            except backend.MountError as ex:
                error = ex
            except Exception as ex:
                log.exception("mount %s failed", srv)
                error = backend.MountError(backend.issue_for_exception(ex))
            else:
                backend.open_in_file_browser(_openable(mounted_at))   # solo ahora: el montaje ya se ha comprobado
            backend.ui_call(page, lambda: _after_mount(srv, mounted_at, error))

        backend.safe_thread(page, _do).start()

    def _after_mount(srv: str, mounted_at: str | None, error) -> None:
        mount_points[srv] = mounted_at
        if error is not None:
            _finish(srv)
            show_issue(page, error.issue, is_web=False, title="Could not mount the server",
                       context=_error_context(srv, error), screen="mount")
            return
        _finish(srv, "Mounted!", C_ACCENT)

        def _clear_status():
            if srv not in busy:
                _show(srv)
        threading.Timer(3, lambda: backend.ui_call(page, _clear_status)).start()

    def unmount(srv: str) -> None:
        if srv in busy or pendientes["v"]:
            return
        _start(srv, "Unmounting...")

        def _do():
            log.info("unmount: server=%s", srv)
            try:
                unmounted = backend.unmount_profile(_profile(srv))
            except Exception:
                log.exception("unmount %s failed", srv)
                unmounted = False

            def _after():
                if unmounted:
                    mount_points[srv] = None
                _finish(srv)
                if not unmounted:
                    show_issue(page, backend.UNMOUNT_FAILED, is_web=False, context=srv, screen="mount")
            backend.ui_call(page, _after)

        backend.safe_thread(page, _do).start()

    def remontar(srv: str) -> None:
        """Renueva las credenciales de `srv` y vuelve a montarlo: un montaje se queda con las credenciales que tenía al
        montarse y muere cuando caducan, así que no basta con renovarlas."""
        if srv in busy or pendientes["v"]:
            return
        pedir_contrasena(
            page, usuario=usuario, no_ldap=NO_LDAP, title=f"Remount {srv}",
            message="Remounting gets new credentials and reconnects the server. Anything open from it will stop.",
            boton="Renew and remount", on_ok=lambda c: _remontar(srv, c))

    def _remontar(srv: str, contrasena) -> None:
        _start(srv, "Renewing credentials...")
        irb = servers[srv]

        def _do() -> None:
            resultado = backend.renovar_perfil(_profile(srv), irb["endpoint"], usuario, contrasena,
                                               irb.get("extra_rclone_config"))
            if resultado != "ok":
                def _fallo() -> None:
                    _finish(srv)
                    show_dialog(page, "Credentials not renewed",
                                f"{FALLOS_RENOVACION.get(resultado, resultado)} {srv} was not remounted.", C_ERROR)
                backend.ui_call(page, _fallo)
                return
            backend.ui_call(page, lambda: _start(srv, "Unmounting..."))
            log.info("remount: server=%s", srv)
            try:
                desmontado = backend.unmount_profile(_profile(srv))
            except Exception:
                log.exception("unmount %s failed", srv)
                desmontado = False

            def _despues() -> None:
                if not desmontado:
                    _finish(srv)
                    show_issue(page, backend.UNMOUNT_FAILED, is_web=False, context=srv, screen="mount")
                    return
                mount_points[srv] = None
                _finish(srv)
                mount(srv)                         # con credenciales nuevas: monta sin volver a pedir nada
            backend.ui_call(page, _despues)

        backend.safe_thread(page, _do).start()

    def renew(srv: str) -> None:
        if pendientes["v"]:                  # las credenciales de entrada aún se están pidiendo
            return
        show_renew_dialog(page, perfil=_profile(srv), usuario=usuario, on_renew=lambda dias: on_credentials(srv, dias))

    def _vigilar_caducidad() -> None:
        """Repinta las tarjetas cada minuto mientras haya algo montado: la caducidad de un montaje avanza sola y el aviso
        tiene que aparecer aunque el usuario no toque nada. Una pantalla nueva sustituye a la anterior."""
        token = object()
        _vigilante["id"] = token

        def _repintar() -> None:
            for s in servers:
                if s not in busy and mount_points[s]:
                    _show(s)

        def _loop() -> None:
            while True:
                time.sleep(60)
                if _vigilante["id"] is not token:
                    return
                try:
                    next(iter(cards.values())).control.page          # RuntimeError: la pantalla ya no está
                except RuntimeError:
                    return
                if any(mount_points.values()):
                    backend.ui_call(page, _repintar)

        threading.Thread(target=_loop, daemon=True).start()

    # ── Estado inicial: dónde está montado cada servidor (también por una sesión anterior u otra ventana) ──
    def _active(srv: str) -> str | None:
        try:
            return backend.active_mount_point(_profile(srv), scan=True)
        except Exception:                  # que un fallo no deje las tarjetas en "Checking..." para siempre
            log.exception("mount: could not check whether %s is mounted", srv)
            return None

    def _load():
        found = {srv: _active(srv) for srv in servers}

        def _show_all():
            for srv, mount_point in found.items():
                mount_points[srv] = mount_point
                if mount_point:
                    log.info("mount: %s is mounted at %s", srv, mount_point)
                _finish(srv)
            if mount_on_load in servers:
                mount(mount_on_load)
        backend.ui_call(page, _show_all)

    for srv, irb in servers.items():
        cards[srv] = ServerCard(srv, irb["endpoint"], on_mount=lambda s=srv: mount(s),
                                on_unmount=lambda s=srv: unmount(s), on_renew=lambda s=srv: renew(s),
                                on_remount=lambda s=srv: remontar(s))
        cards[srv].show(mount_point=None, session=backend.get_session_info(_profile(srv)), status="Checking...",
                        busy=True, cargando_credenciales=carga is not None)

    def _al_llegar(srv: str, resultado: str) -> None:
        resueltos[srv] = resultado
        _show(srv)

    def _al_terminar() -> None:
        pendientes["v"] = False                     # acabaron todos: los botones se activan
        for s in servers:
            _show(s)

    if carga is not None:
        carga.vincular(_al_llegar, _al_terminar)
    backend.safe_thread(page, _load).start()
    _vigilar_caducidad()

    return ft.Column(
        [
            build_header(no_ldap=NO_LDAP, subtitle="MinIO servers", page=page),
            ft.Container(
                content=ft.Column(
                    [
                        nav_bar("Back to login", volver_al_login, usuario=usuario),
                        ft.Container(height=12),
                        section_title("MINIO SERVERS"),
                        ft.Container(height=6),
                        ft.Text("Each server is mounted whole, with its buckets as folders. "
                                "Double-click a server to mount it, or to open it if it is already mounted.",
                                size=12, color=C_TEXT_DIM),
                        ft.Container(height=16),
                        ft.Column([card.control for card in cards.values()], spacing=12),
                        ft.Container(height=16),
                    ],
                    spacing=0,
                ),
                padding=ft.Padding.only(left=24, right=24, top=0, bottom=8),
            ),
        ],
        spacing=0,
        scroll=ft.ScrollMode.AUTO,
    )


_vigilante: dict = {"id": None}   # el repintado periódico de la pantalla en uso (ver _vigilar_caducidad)


def _openable(mount_point: str) -> str:
    """Lo que se abre en el explorador: en Windows, la raíz de la unidad ("X:" sería la carpeta actual de X:)."""
    return mount_point + "\\" if len(mount_point) == 2 and mount_point[1] == ":" else mount_point


def _error_context(srv: str, error) -> str:
    """El servidor y, si quedan montajes por bucket de la versión anterior en uso, cuáles."""
    if isinstance(error, backend.BucketMountsBusyError):
        return f"{srv}: {', '.join(error.buckets)} (folders mounted by the previous version of Bifrost mount)"
    return srv
