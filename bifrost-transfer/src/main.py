from __future__ import annotations

"""
IRB MinIO Rclone Data Transfer Tool — FRONTEND (Flet)
=====================================================

Migración de tkinter a Flet.
Soporta modo desktop y modo web (--web).

Uso:
    python bifrost.py          # desktop
    python bifrost.py --web    # Open OnDemand / cluster (Rocky Linux)

Flujo de vistas (Mac / Windows / Web):
    view_update → view_login → view_minio → view_credentials (auto) → view_copy

    Cada pantalla vuelve a la anterior con el botón de arriba a la izquierda: view_minio → login,
    view_credentials → view_minio (o a view_copy si se renovó a mano), view_copy → view_minio,
    Tag Manager y NetApp → view_copy. Si la renovación falla, "Try again" la repite.

Flujo de vistas (Linux cluster):
    view_update → view_login → view_shares → view_minio
    → view_credentials → view_copy

Notas sobre credenciales STS:
  - Si quedan MÁS de 3 días → se salta la renovación y va directo a view_copy
  - Si quedan MENOS de 3 días (o no hay credenciales) → renueva automáticamente
    por 7 días, mostrando el progreso en un log en pantalla
  - "Renew credentials" en view_copy renueva a mano (1-30 días) y vuelve a view_copy

Fixes aplicados respecto al piloto inicial:
  - Thread-safety: toda modificación de UI desde hilos usa backend.ui_call(page, fn)
  - Import circular eliminado (check_rclone_installation_flet se llama directamente)
  - Cierre por X registra on_window_event para desmontar shares
  - Spinner de carga entre login y vista de shares
  - FilePicker instanciado una sola vez (no se acumula en overlay)
  - Log usa ft.ListView con auto_scroll=True en lugar de TextField
  - ft.Ref[str] reemplazado por dict simple
  - Vista de shares vacíos muestra mensaje explicativo
  - Cierre limpio en common/shutdown.py (atexit + señales) y en on_window_event
  - Sin hint de asteriscos en campos password
  - Espaciado (margin bottom) entre header y contenido de cada vista
  - backend.safe_thread: todos los hilos capturan excepciones y las muestran en diálogo
  - Navegador de carpetas rclone para el destino (build_rclone_browser)
  - FIX: carga inicial del browser diferida con Timer para evitar
    "Text Control must be added to the page first"
"""


import os
import sys
import io
import subprocess
import logging

import flet as ft

# # Dev: añadir shared/ al path si no está ya en él
# _shared = os.path.join(os.path.dirname(__file__), "..", "..", "shared")
# if os.path.isdir(_shared):
#     sys.path.insert(0, os.path.abspath(_shared))

# import backend

from bifrost_backend import backend
from bifrost_backend.common.constants import NO_LDAP
from bifrost_frontend.frontend import *

import web_session
from web_session import _LAST_WEB_USER, _ws_clear, _ws_load, _ws_save
from views import copy as _views_copy, rclone_browser as _views_rclone_browser, shares as _views_shares, \
    tag_manager as _views_tag_manager
from views.copy import _build_copy_content
from views.shares import _build_shares_content
from views.tag_manager import _build_tag_manager_content

# ============================================================================
# MODO DE EJECUCIÓN
# ============================================================================



# Producción en Open OnDemand: la app la sirve Hypercorn (ver el bloque del final del fichero)
IS_CLUSTER = os.environ.get("BIFROST_CLUSTER") == "1"
# Modo web: producción (IS_CLUSTER), Flet web runtime, o dev local (--web)
IS_WEB = ("--web" in sys.argv) or (__name__ != "__main__") or IS_CLUSTER


def _propagar_is_web() -> None:
    """Copia IS_WEB a los módulos movidos de main.py, que lo leen como variable global propia.

    IS_WEB solo puede calcularse aquí (depende de __name__) y main() puede cambiarlo
    (page.web), así que hay que llamar a esta función cada vez que cambie.
    """
    for _m in (web_session, _views_shares, _views_copy, _views_tag_manager, _views_rclone_browser):
        _m.IS_WEB = IS_WEB


_propagar_is_web()

# ============================================================================
# PARA EVITAR PROBLEMAS DE CODIFICACIÓN EN CONSOLA (ESPECIALMENTE EN WINDOWS)
# ============================================================================
try:
    if sys.stdout and hasattr(sys.stdout, 'buffer'):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)
    if sys.stderr and hasattr(sys.stderr, 'buffer'):
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace', line_buffering=True)
except Exception:
    pass

# ============================================================================
# LOG TÉCNICO (common/logs.py): cada módulo escribe con su logger. Escritorio:
# fichero por sesión en la carpeta estándar del SO (las apps empaquetadas no
# tienen consola). Web/OOD: solo stdout, que acaba en output.log de la sesión.
# ============================================================================
_log_file = backend.setup_logging("transfer", is_web=IS_WEB, version=backend.__version__)
log = logging.getLogger("bifrost.transfer")
# Sin volcados de memoria (llevan contraseñas) y con traza de texto si el proceso se cae (common/proceso_seguro.py)
backend.proteger_proceso(_log_file)

# ============================================================================
# CIERRE — una sola limpieza por proceso (common/shutdown.py). En web hay una
# sesión de Flet por conexión del navegador, así que no puede vivir en main().
# ============================================================================
# Usuarios SMB con los que alguna sesión ha preparado shares de NetApp (solo en
# web). Se guarda el nombre y no el state de la sesión, que lleva la contraseña.
_SMB_USERS: set[str] = set()


def _desmontar_shares() -> None:
    """Desmonta los shares de NetApp de todos los usuarios SMB usados en este proceso."""
    for usuario in _SMB_USERS:
        try:
            backend.desmontar_todos_los_shares(usuario)
        except Exception as e:
            log.error("Error unmounting NetApp shares — user: %s — %s", usuario, e)


backend.register_shutdown(_desmontar_shares, server_managed=IS_CLUSTER)


# ============================================================================
# FUNCIÓN PRINCIPAL
# ============================================================================

def main(page: ft.Page):
    global IS_WEB
    IS_WEB = IS_WEB or page.web
    _propagar_is_web()
    if not IS_WEB:
        backend.install_signal_handlers()   # ft.run() ha puesto los suyos al arrancar (ver common/shutdown.py)
    apply_theme(page)

    state = {
        "credenciales_ldap":     None,
        "grupos_ldap":           [],
        "usar_privilegios":      False,
        "credenciales_admin":    None,
        "credenciales_smb":      None,
        "acceso_comprobado":     False,      # si ya se ha comprobado qué shares de la lista se pueden abrir de verdad
        "netapp_cargando":       False,      # la lista de NetApp se está pidiendo (en segundo plano, tras el login)
        "_al_terminar_netapp":   None,       # qué hacer cuando acabe, si alguien la está esperando en pantalla
        "_carga":                None,       # la CargaInicial de la entrada en curso
        "netapp_error":          None,       # por qué no se pudo preparar NetApp al entrar (motivo de ProxyError)
        "shares_accesibles":     [],
        "mounts_activos":        [],
        "servidor_minio":        None,
        "perfil_rclone":         None,
        "endpoint":              None,
        "_cifs_loading":         False,
    }

    install_window_close(page)

    body = ft.Container(expand=True, bgcolor=C_BG)
    page.scroll = ft.ScrollMode.AUTO
    page.add(body)
    page.update()

    # --- WebSocket keep-alive -----------------------------------------------
    # OOD's nginx proxy closes idle WebSocket connections (default ~60 s).
    # Sending a Flet protocol update every 20 s resets the idle timer and
    # prevents the Flutter client from having to reconnect (which causes the
    # "working…" flash the user sees).
    # A stop-event is used so the previous task exits immediately when
    # main() is called again on reconnection, preventing task accumulation.
    if IS_WEB:
        _hb_stop = [False]   # mutable flag accessible from the coroutine closure

        async def _ws_heartbeat():
            import asyncio as _aio
            while not _hb_stop[0]:
                await _aio.sleep(20)
                if _hb_stop[0]:
                    return
                try:
                    page.update()
                except Exception:
                    return

        # Signal any previous heartbeat for this page object to stop,
        # then launch a fresh one.
        if hasattr(page, "_bifrost_hb_stop"):
            page._bifrost_hb_stop[0] = True
        page._bifrost_hb_stop = _hb_stop
        page.run_task(_ws_heartbeat)
    # ------------------------------------------------------------------------

    def show_screen(content: ft.Control):
        body.content = content
        page.update()

    def show_loading(message: str = "Loading...", detalle: str = ""):
        show_screen(build_loading_content(message, detalle))

    def go_login(resume: bool = True):
        """Pantalla de login. En web, con `resume` y una sesión guardada del último usuario, rellena el usuario y al
        entrar la restaura (va directa a la copia, saltándose la elección de servidor): es lo que pasa al reabrir la
        pestaña. Con `resume=False` ("Back to login" de la elección de servidor) es un login normal; la sesión no se
        borra, así que una copia en marcha sigue enlazada."""
        # If a previous session exists for the last known user, pre-fill the
        # username and use a special on_success that skips update/shares/minio.
        if IS_WEB and resume:
            last_user = _LAST_WEB_USER[0]
            session   = _ws_load(last_user) if last_user else None
            if session:
                log.info("web session: previous session of %s found, restoring it after the login", last_user)
                show_screen(build_login_content(
                    page,
                    on_success=lambda creds: on_login_success_with_restore(creds, session),
                    prefill_user=last_user,
                    no_ldap=NO_LDAP,
                    is_web=IS_WEB,
                ))
                return
        show_screen(build_login_content(page, on_success=_on_login_fresh,
                                        no_ldap=NO_LDAP, is_web=IS_WEB))

    def _on_login_fresh(creds: dict) -> None:
        """Login normal. En web, si entra otro usuario, se descarta la sesión guardada del anterior (como al
        restaurar); si es el mismo, se conserva (la copia en marcha y su log siguen en ella)."""
        last_user = _LAST_WEB_USER[0]
        if IS_WEB and last_user and creds["usuario"] != last_user:
            log.info("web session: user changed from %s to %s, previous session discarded", last_user,
                     creds["usuario"])
            _ws_clear(last_user)
            backend.olvidar_credenciales()      # las credenciales en memoria eran del otro usuario
        on_login_success(creds)

    def on_login_success_with_restore(creds: dict, session: dict) -> None:
        """
        Called after password re-auth when restoring a previous web session.
        Restores navigation state and jumps straight to copy view,
        skipping update / shares / minio selection entirely.
        In OOD web mode there are no CIFS mounts to restore.
        """
        usuario = creds["usuario"]
        # If the user typed a different username, discard the old session
        # and run the normal fresh flow instead.
        if usuario != _LAST_WEB_USER[0]:
            log.info("web session: user changed from %s to %s, previous session discarded", _LAST_WEB_USER[0], usuario)
            _ws_clear(_LAST_WEB_USER[0] or "")
            on_login_success(creds)
            return

        log.info("web session: restoring the session of %s: server=%s (%s)", usuario, session["servidor_minio"],
                 session["endpoint"])
        state["servidor_minio"]    = session["servidor_minio"]
        state["perfil_rclone"]     = session["perfil_rclone"]
        state["endpoint"]          = session["endpoint"]

        # Credenciales de todos los servidores (con la contraseña recién escrita, que se suelta) y de ahí a la copia
        _renovar_todo_y_seguir(creds, _go_credentials_or_copy)

    def on_login_success(creds: dict):
        """Pasa directamente a la pantalla de servidores, que sale bloqueada hasta que se han pedido las credenciales de
        todos. En web (OOD) se prepara además la lista de NetApp con la contraseña recién escrita, pero esa NO bloquea: no
        hace falta para elegir servidor, y si el usuario entra en "NetApp" antes de que acabe, ve su indicador de carga."""
        previo = (state["credenciales_ldap"] or {}).get("usuario")
        if previo and previo != creds["usuario"]:
            backend.olvidar_credenciales()      # las credenciales en memoria eran del usuario anterior
        state["credenciales_ldap"] = {"usuario": creds["usuario"]}
        carga = state["_carga"] = CargaInicial()
        if IS_WEB:
            state["netapp_cargando"] = True      # antes de lanzar la tarea: así "NetApp" nunca pide la contraseña de nuevo
        go_minio(carga)
        iniciar_carga(page, state, creds, carga, en_paralelo=_precargar_netapp if IS_WEB else None)

    def _renovar_todo_y_seguir(creds: dict, despues) -> None:
        # Al restaurar una sesión web no hay pantalla de servidores que enseñar: espera sencilla y directo a la copia
        if IS_WEB:
            state["netapp_cargando"] = True
        renovar_todo_y_seguir(page, state, creds, show_screen=show_screen, despues=despues,
                              en_paralelo=_precargar_netapp if IS_WEB else None)

    def _precargar_netapp(usuario: str, contrasena) -> None:
        """Al entrar, en segundo plano y a la vez que las credenciales de MinIO: ver `_preparar_netapp`. Al acabar, avisa a
        quien esté esperando la lista en pantalla (el botón "NetApp" pulsado antes de tiempo)."""
        try:
            _preparar_netapp(usuario, contrasena)
        finally:
            state["netapp_cargando"] = False
            avisar, state["_al_terminar_netapp"] = state.get("_al_terminar_netapp"), None
            if avisar:
                backend.ui_call(page, avisar)

    def _preparar_netapp(usuario: str, contrasena) -> None:
        """La lista de shares que le corresponden y sus perfiles SMB, para que el botón "NetApp" abra la lista y monte sin
        volver a pedir la contraseña. Un fallo no impide entrar: `netapp_error` guarda el motivo y el botón lo enseña con
        "Retry" (que sí pedirá la contraseña). Los shares se siguen montando uno a uno, cuando el usuario lo pide."""
        state.update(netapp_error=None, credenciales_smb=None, shares_accesibles=[],
                     acceso_comprobado=False, grupos_ldap=[])
        try:
            creds_ldap = {"usuario": usuario, "password": contrasena}
            grupos = backend.get_ldap_groups(usuario)
            smb = backend.construir_credenciales_smb(creds_ldap, False, None)
            shares = backend.obtener_shares_accesibles(grupos, usuario, contrasena, smb["usuario"],
                                                       backend.EXCEPCION_FILERS, False)
            backend.registrar_perfiles_smb(shares, smb)
        except backend.ProxyError as ex:
            log.warning("netapp shares: could not be prepared at login (%s)", ex.motivo)
            state["netapp_error"] = ex.motivo
            return
        except Exception:
            log.exception("netapp: could not be prepared at login")
            state["netapp_error"] = "server"
            return
        # Aún sin comprobar cuáles se pueden abrir: eso se hace al abrir la lista (go_cifs), con el perfil SMB que ya está
        # en memoria; así el login no espera a esa comprobación (unos segundos) si NetApp no se usa.
        state.update(grupos_ldap=grupos, shares_accesibles=shares, credenciales_smb={"usuario": smb["usuario"]})
        _SMB_USERS.add(smb["usuario"])         # para desmontar al cerrar
        log.info("netapp: %d share(s) ready at login (access not checked yet)", len(shares))

    def _volver_al_login() -> None:
        """"Back to login" cierra la sesión: se descartan las credenciales en memoria y, si hay shares de NetApp
        montados, se desmontan antes (con confirmación). Si hay una copia o un check en marcha no se sale: se
        quedaría sin credenciales vigentes que renovar y sin su vista."""
        usuario = (state["credenciales_ldap"] or {}).get("usuario")
        sesion = _ws_load(usuario) if (IS_WEB and usuario) else None
        if sesion and (sesion.get("copy_proceso") or {}).get("status") == "running":
            show_dialog(page, "Operation in progress",
                        "A copy or check is still running. Wait for it to finish, or cancel it, before going back "
                        "to the login.", C_WARNING)
            return
        montados = [m["mount_path"] for m in state["mounts_activos"] if backend.is_mounted(m["mount_path"])]

        def _salir() -> None:
            state["mounts_activos"].clear()
            state["credenciales_smb"] = None
            state["netapp_error"] = None
            state["acceso_comprobado"] = False
            state["netapp_cargando"] = False
            state["_al_terminar_netapp"] = None
            if state.get("_carga"):
                state["_carga"].cancelar()          # lo que llegue después ya no toca ninguna pantalla
            state["shares_accesibles"] = []
            state["usar_privilegios"] = False
            state["credenciales_admin"] = None
            backend.olvidar_credenciales()
            go_login(resume=False)

        if not montados:
            _salir()
            return

        def _confirmar(e=None) -> None:
            page.pop_dialog()
            show_loading("Unmounting your NetApp shares...")

            def _bg() -> None:
                _desmontar_shares()
                quedan = [p for p in montados if backend.is_mounted(p)]

                def _despues() -> None:
                    if quedan:     # no se sale: algo sigue montado con las credenciales de esta sesión
                        go_minio()
                        show_dialog(page, "Could not unmount",
                                    "These NetApp shares are still mounted:\n" + "\n".join(f"  • {p}" for p in quedan)
                                    + "\n\nClose whatever is using them and try again.", C_ERROR)
                    else:
                        _salir()
                backend.ui_call(page, _despues)

            backend.safe_thread(page, _bg).start()

        lista = "\n".join(f"  • {p}" for p in montados)
        show_dialog(page, "Unmount before leaving?",
                    f"Going back to the login closes your session, so these NetApp shares will be unmounted:\n{lista}\n\n"
                    "Anything open from them will stop.", C_WARNING,
                    actions=[btn_secondary("Cancel", on_click=lambda e: page.pop_dialog()),
                             btn_primary("Unmount and go back", on_click=_confirmar)])

    def go_minio(carga=None):
        show_screen(build_minio_content(page, on_continue=on_minio_selected,
                                        no_ldap=NO_LDAP, is_web=IS_WEB,
                                        on_back=_volver_al_login,
                                        usuario=state["credenciales_ldap"]["usuario"], carga=carga))

    def on_minio_selected(eleccion: dict):
        log.info("server selected: %s (%s)", eleccion["servidor"], eleccion["endpoint"])
        state["servidor_minio"] = eleccion["servidor"]
        state["perfil_rclone"]  = eleccion["perfil"]
        state["endpoint"]       = eleccion["endpoint"]

        if IS_WEB and state.get("credenciales_ldap"):
            _ws_save(state["credenciales_ldap"]["usuario"], state)

        _go_credentials_or_copy()

    def _go_credentials_or_copy():
        perfil  = state["perfil_rclone"]
        usuario_actual = state["credenciales_ldap"]["usuario"]

        if backend.hay_que_renovar_credenciales(perfil, usuario_actual):
            servidor     = state["servidor_minio"]
            extra_config = backend.MINIO_SERVERS.get(servidor, {}).get("IRB", {}).get("extra_rclone_config")
            show_screen(build_credentials_content(
                page,
                perfil_rclone=perfil,
                endpoint=state["endpoint"],
                credenciales_ldap=state["credenciales_ldap"],
                on_continue=go_copy,
                extra_config=extra_config,
                on_back=go_login if NO_LDAP else None,
                no_ldap=NO_LDAP,
                is_web=IS_WEB,
                done_message="Continuing to copy interface...",
                on_cancel=go_minio,
                cancel_label="Back to servers",
            ))
        else:
            go_copy()

    def go_tags():
        log.info("tag manager opened")
        show_screen(_build_tag_manager_content(
            page,
            perfil_rclone=state["perfil_rclone"],
            endpoint=state["endpoint"],
            on_back=go_copy,
            usuario=state["credenciales_ldap"]["usuario"],
        ))

    def _load_and_show_shares(skip_groups: bool = False, contrasena=None) -> None:
        """Carga grupos LDAP + credentials SMB + shares en background y muestra la vista.

        BIFROST no guarda la contraseña: se pide aquí (el proxy de NetApp y el montaje la necesitan) y se suelta al
        terminar. Los perfiles SMB que se registran llevan la contraseña ofuscada, para que rclone monte y copie."""
        if state.get("_cifs_loading"):
            return
        usuario = state["credenciales_ldap"]["usuario"]
        if contrasena is None:
            pedir_contrasena(
                page, usuario=usuario, no_ldap=NO_LDAP,
                title="NetApp shares",
                message="Type your password to list and mount your NetApp shares. BIFROST does not keep it: "
                        "it is used now and then discarded.",
                on_ok=lambda c: _load_and_show_shares(skip_groups, c),
                on_cancel=go_copy,
                boton="List shares",
            )
            return
        state["_cifs_loading"] = True
        creds_ldap = {"usuario": usuario, "password": contrasena}

        show_loading("Loading accessible shares...")

        def _bg():
            try:
                if not skip_groups:
                    grupos = backend.get_ldap_groups(creds_ldap["usuario"])
                    state["grupos_ldap"] = grupos

                try:
                    state["credenciales_smb"] = backend.construir_credenciales_smb(
                        creds_ldap,
                        state["usar_privilegios"],
                        state["credenciales_admin"],
                    )
                except ValueError as ex:             # faltan las credenciales de administrador: no es un fallo
                    backend.ui_call(page, lambda ex_val=ex: show_dialog(page, "ITS privileges", str(ex_val), C_WARNING))
                    return

                try:
                    shares = backend.obtener_shares_accesibles(
                        state["grupos_ldap"],
                        creds_ldap["usuario"],
                        creds_ldap["password"],
                        state["credenciales_smb"]["usuario"],
                        backend.EXCEPCION_FILERS,
                        state["usar_privilegios"],
                    )
                except backend.ProxyError as ex:
                    # Un fallo no se guarda como si fuera un éxito: sin credenciales_smb, volver a entrar en la
                    # pantalla de shares lo intenta de nuevo (go_cifs usa lo guardado si las hay).
                    state["credenciales_smb"] = None
                    log.warning("netapp shares: could not be loaded (%s)", ex.motivo)
                    backend.ui_call(page, lambda motivo=ex.motivo: show_screen(_build_shares_content(
                        page,
                        shares=[],
                        usuario_actual=creds_ldap["usuario"],
                        mounts_activos=state["mounts_activos"],
                        grupos_ldap=state["grupos_ldap"],
                        on_back=go_copy,
                        on_admin_activated=on_admin_activated,
                        error=motivo,
                        on_retry=lambda: _load_and_show_shares(skip_groups),
                    )))
                    return

                # Si estamos en modo admin y no hay shares, las credenciales
                # admin son probablemente incorrectas — revertir y mostrar error.
                if skip_groups and not shares:
                    state["usar_privilegios"]   = False
                    state["credenciales_admin"] = None
                    state["credenciales_smb"]   = None
                    backend.ui_call(page, lambda: show_dialog(
                        page,
                        "Admin credentials error",
                        "No shares were found. Check your admin password and try again.",
                        C_ERROR,
                    ))
                    return

                try:
                    backend.registrar_perfiles_smb(shares, state["credenciales_smb"])
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as ex:
                    state["credenciales_smb"] = None
                    log.warning("netapp: could not prepare the SMB profiles: %s", type(ex).__name__)
                    backend.ui_call(page, lambda: show_dialog(
                        page, "NetApp", "Could not prepare the credentials for the NetApp shares.", C_ERROR))
                    return
                state["credenciales_smb"] = {"usuario": state["credenciales_smb"]["usuario"]}   # sin contraseña
                shares, _ = backend.filtrar_shares_con_acceso(shares, state["credenciales_smb"]["usuario"])
                state["netapp_error"]          = None
                state["acceso_comprobado"]     = True
                state["shares_accesibles"]     = shares
                _SMB_USERS.add(state["credenciales_smb"]["usuario"])   # para desmontar al cerrar

                def _show():
                    show_screen(_build_shares_content(
                        page,
                        shares=shares,
                        usuario_actual=state["credenciales_smb"]["usuario"],
                        mounts_activos=state["mounts_activos"],
                        grupos_ldap=state["grupos_ldap"],
                        on_back=go_copy,
                        on_admin_activated=on_admin_activated,
                    ))
                backend.ui_call(page, _show)
            finally:
                state["_cifs_loading"] = False

        backend.safe_thread(page, _bg).start()


    def _comprobar_acceso_y_mostrar() -> None:
        """La lista del proxy no dice qué shares se pueden abrir de verdad (compara nombres de grupo con las ACL del share y
        no ve los permisos de la carpeta). Se comprueba contra el servidor la primera vez que se abre NetApp, con el perfil
        SMB que ya está en memoria (no hace falta la contraseña), y el resultado se guarda para las siguientes veces.

        La pantalla sale al momento, con la cabecera y el "Back to copy", y solo la lista muestra que se está cargando. Los
        que no se pueden abrir no se enseñan: quedan en el log (`netapp share X: access …`)."""
        state["_cifs_loading"] = True
        state["_cifs_cancelado"] = False
        show_screen(_build_shares_content(
            page,
            shares=state["shares_accesibles"],
            usuario_actual=state["credenciales_smb"]["usuario"],
            mounts_activos=state["mounts_activos"],
            grupos_ldap=state["grupos_ldap"],
            on_back=lambda: (state.update(_cifs_cancelado=True), go_copy()),   # si sale antes, no se le trae de vuelta
            on_admin_activated=on_admin_activated,
            cargando="Checking which shares you can open...",
        ))

        def _bg() -> None:
            try:
                visibles, _ = backend.filtrar_shares_con_acceso(state["shares_accesibles"],
                                                                state["credenciales_smb"]["usuario"])
                state["shares_accesibles"] = visibles
            except Exception:
                log.exception("netapp: could not check the access to the shares")   # se enseña la lista tal cual
            finally:
                state["acceso_comprobado"] = True        # también si falló: no se reintenta en bucle
                state["_cifs_loading"] = False
            if not state["_cifs_cancelado"]:
                backend.ui_call(page, go_cifs)

        backend.safe_thread(page, _bg).start()

    def _esperar_netapp() -> None:
        """Se ha pulsado "NetApp" antes de que acabe de pedirse la lista: sale la pantalla con su indicador de carga y, al
        terminar, entra sola (con la lista o con el error y su "Retry"). Si el usuario sale antes, no se le trae de vuelta."""
        state["_al_terminar_netapp"] = go_cifs
        show_screen(_build_shares_content(
            page, shares=[], usuario_actual=state["credenciales_ldap"]["usuario"],
            mounts_activos=state["mounts_activos"], grupos_ldap=[],
            on_back=lambda: (state.update(_al_terminar_netapp=None), go_copy()),
            on_admin_activated=on_admin_activated, cargando="Loading your NetApp shares...",
        ))

    def go_cifs() -> None:
        """Navega a la vista de NetApp. Lo normal es que ya esté preparado (se hizo al entrar, con la contraseña recién
        escrita) y abra al instante. Si al entrar no se pudo (el proxy no respondió), enseña el motivo con "Retry", que
        sí pide la contraseña. La primera vez se comprueba cuáles de la lista se pueden abrir de verdad."""
        if state.get("netapp_cargando"):
            _esperar_netapp()               # la lista aún se está pidiendo (tras el login): se ve su indicador de carga
            return
        if state["credenciales_smb"] is not None and not state.get("_cifs_loading"):
            if not state["acceso_comprobado"]:
                _comprobar_acceso_y_mostrar()
                return
            show_screen(_build_shares_content(
                page,
                shares=state["shares_accesibles"],
                usuario_actual=state["credenciales_smb"]["usuario"],
                mounts_activos=state["mounts_activos"],
                grupos_ldap=state["grupos_ldap"],
                on_back=go_copy,
                on_admin_activated=on_admin_activated,
            ))
            return
        if state.get("netapp_error") and not state.get("_cifs_loading"):
            show_screen(_build_shares_content(
                page,
                shares=[],
                usuario_actual=state["credenciales_ldap"]["usuario"],
                mounts_activos=state["mounts_activos"],
                grupos_ldap=state["grupos_ldap"],
                on_back=go_copy,
                on_admin_activated=on_admin_activated,
                error=state["netapp_error"],
                on_retry=lambda: _load_and_show_shares(False),
            ))
            return
        _load_and_show_shares(skip_groups=False)


    def on_admin_activated(credenciales_admin: dict) -> None:
        """Callback llamado desde la vista CIFS al confirmar credenciales de admin ITS."""
        state["usar_privilegios"]   = True
        state["credenciales_admin"] = credenciales_admin
        state["credenciales_smb"]   = None   # forzar recarga, evitar fast-path con datos viejos
        _load_and_show_shares(skip_groups=True)


    def go_copy():
        servidor     = state["servidor_minio"]
        extra_config = backend.MINIO_SERVERS.get(servidor, {}).get("IRB", {}).get("extra_rclone_config")
        usuario      = (state.get("credenciales_ldap") or {}).get("usuario")
        if IS_WEB and usuario:
            _ws_save(usuario, state)
        session = _ws_load(usuario) if (IS_WEB and usuario) else None
        show_screen(_build_copy_content(
            page,
            perfil_rclone=state["perfil_rclone"],
            mounts_activos=state["mounts_activos"],
            endpoint=state["endpoint"],
            credenciales_ldap=state["credenciales_ldap"],
            extra_config=extra_config,
            on_renew_complete=go_copy,
            show_screen=show_screen,
            web_session=session,
            on_back=go_minio,
            on_tags=go_tags,
            on_cifs=go_cifs,          # ← nuevo
            on_login=go_login,
        ))

    # En modo web (Open OnDemand y web local) no hay autoupdate: la app la sirve el código instalado en el
    # servidor y no se descarga ningún binario. Solo el escritorio pasa por la pantalla de actualización.
    if IS_WEB:
        go_login()
    else:
        show_screen(build_update_content(page, on_continue=go_login))

# ============================================================================
# WEB VERSION IN OOD
# ============================================================================
if IS_CLUSTER:
    from flet.fastapi import FletApp, app_manager
    from fastapi import FastAPI, WebSocket
    import asyncio

    WEBSOCKET_ENDPOINT = os.environ.get("FLET_WEBSOCKET_HANDLER_ENDPOINT")
    WEBPATH = os.environ.get("WEBPATH")
    SECRET_TOKEN = os.environ.get("password") or ""
    if not SECRET_TOKEN:
        log.warning("'password' environment variable is not set: WebSocket authentication is disabled")

    app = FastAPI()
    flet_asgi_app  = ft.app(main,export_asgi_app=True)
    app.mount(WEBPATH, flet_asgi_app)

    @app.websocket(WEBSOCKET_ENDPOINT)
    async def flet_app(websocket: WebSocket):
        if "--web" not in sys.argv:
            token = websocket.cookies.get("bifrost_auth_token")

            if not SECRET_TOKEN or token != SECRET_TOKEN:
                await websocket.close(code=1008)
                return

        await FletApp(
            loop=asyncio.get_running_loop(),
            executor=app_manager.executor,
            main=main,
            before_main=None,
        ).handle(websocket)

# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    ft.run(main)
