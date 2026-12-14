"""Shares SMB/CIFS: credenciales, perfiles rclone, montaje y desmontaje."""

from __future__ import annotations

import json
import logging
import os
import platform
import requests
import subprocess
import time
from pathlib import Path

from ..common.logs import rclone_log_path
from ..common.perfiles_rclone import SESION, PerfilRclone, entorno_para
from ..common.rclone import get_rclone_executable, obscurecer
from ..common.secreto import revelar
from ..mount.mount_points import force_unmount, wait_unmounted
from ..mount.processes import pids_serving, stop_pid
from ..common.rclone_mount import (
    MountError, drain_rclone_log, is_mounted, mount_and_wait, obtener_letra_unidad_disponible,
)

log = logging.getLogger("bifrost.netapp")


EXCEPCION_FILERS = ["filer12-svm-vm"]

PROXY_URL = "https://netapp-api-proxy.sc.irbbarcelona.org/get-shares"
_PROXY_TIMEOUT = (5, 30)   # segundos: conexión y respuesta (el proxy consulta la API de NetApp)
_LOGGED_BODY = 200         # caracteres de una respuesta inesperada del proxy que van al log técnico (en una línea)


class ProxyError(Exception):
    """El proxy de NetApp no devolvió la lista de shares. `motivo` dice por qué:

    "unreachable"  no se puede conectar con el proxy o no responde a tiempo
    "tls"          no se pudo verificar su certificado (la contraseña no se llega a enviar)
    "auth"         rechaza el usuario o la contraseña (HTTP 401 o 403)
    "server"       error HTTP del proxy o de la API de NetApp que hay detrás
    "response"     respondió, pero no con la lista de shares
    """

    def __init__(self, motivo: str):
        super().__init__(motivo)
        self.motivo = motivo


def construir_credenciales_smb(
    credenciales_ldap: dict,
    usar_privilegios_its: bool,
    credenciales_admin: dict | None = None,
) -> dict:
    """Construye las credenciales SMB finales según el modo de operación."""
    if usar_privilegios_its:
        if (
            not credenciales_admin
            or not credenciales_admin["usuario"]
            or not credenciales_admin["password"]
        ):
            raise ValueError("Missing admin credentials for ITS privileges.")
        return {
            "usuario":  credenciales_admin["usuario"],
            "password": credenciales_admin["password"],
        }
    return {
        "usuario":  credenciales_ldap["usuario"],
        "password": credenciales_ldap["password"],
    }


def obtener_shares_accesibles(
    grupos_usuario: list[str],
    username: str,
    password: str,
    usuario_actual: str,
    excepcion_filers: list[str],
    usar_privilegios: bool = False,
) -> list[dict]:
    """Obtiene la lista de shares SMB/CIFS accesibles para el usuario.

    Raises:
        ProxyError: el proxy no devolvió la lista; `motivo` dice por qué. Una lista vacía quiere decir que el
            usuario no tiene acceso a ningún share, no que algo haya fallado.
    """
    try:
        respuesta = requests.post(
            PROXY_URL,
            headers={"Content-Type": "application/json"},
            json={"username": username, "password": revelar(password)},
            timeout=_PROXY_TIMEOUT,
        )
    except requests.exceptions.SSLError as e:           # antes que ConnectionError, de la que hereda
        log.warning("netapp shares: could not verify the proxy certificate: %s", e)
        raise ProxyError("tls") from e
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        log.warning("netapp shares: proxy unreachable: %s", e)
        raise ProxyError("unreachable") from e
    except requests.exceptions.RequestException as e:
        log.warning("netapp shares: request to the proxy failed: %s", e)
        raise ProxyError("server") from e

    cuerpo = " ".join(respuesta.text.split())[:_LOGGED_BODY]
    if respuesta.status_code in (401, 403):
        log.warning("netapp shares: the proxy rejected the credentials: http=%s body=%s", respuesta.status_code, cuerpo)
        raise ProxyError("auth")
    if not respuesta.ok:
        log.warning("netapp shares: proxy error: http=%s body=%s", respuesta.status_code, cuerpo)
        raise ProxyError("server")
    try:
        raw = respuesta.json()
        data = json.loads(raw) if isinstance(raw, str) else raw
        registros = data["records"]
    except (ValueError, TypeError, KeyError) as e:
        # p. ej. "Error al obtener shares desde NetApp: ...": el proxy lo devuelve con un 200
        log.warning("netapp shares: unexpected response from the proxy: %s", cuerpo)
        raise ProxyError("response") from e

    grupos_set = {g.strip().lower() for g in grupos_usuario}

    def normalizar_acl(principal: str) -> str:
        s = (principal or "").strip().lower()
        if s.startswith("cn="):
            return s.split(",", 1)[0].removeprefix("cn=").strip()
        if "\\" in s:
            return s.split("\\", 1)[1].strip()
        if "@" in s:
            return s.split("@", 1)[0].strip()
        return s

    resultado = []
    for share in registros:
        if share["svm"]["name"] not in excepcion_filers:
            for acl in share.get("acls", []):
                user_or_group = acl.get("user_or_group", "")
                pnorm = normalizar_acl(user_or_group)
                tiene_acceso = (
                    pnorm == usuario_actual.lower() or pnorm in grupos_set
                )
                if usar_privilegios and "domain admins" in user_or_group.strip().lower():
                    tiene_acceso = True
                if tiene_acceso:
                    host = share["svm"]["name"].replace("-svm", "") + ".sc.irbbarcelona.org"
                    resultado.append({"name": share["name"], "path": share["path"], "host": host})
                    # Por qué está en la lista: el filtro solo mira el nombre del usuario o del grupo de esta entrada,
                    # no sus permisos ni si permite o niega. Si un share aparece sin que se pueda entrar, esta línea dice
                    # qué entrada lo dejó pasar y con qué campos (permission, type…).
                    motivo = ("user" if pnorm == usuario_actual.lower() else "group" if pnorm in grupos_set
                              else "domain admins")
                    log.debug("netapp share %s: listed (%s match) host=%s path=%s acl=%s", share["name"], motivo, host,
                              share["path"], acl)
                    break
    return resultado


def nombre_perfil_smb(usuario: str, host: str) -> str:
    """Nombre del perfil rclone de un servidor SMB para un usuario."""
    return f"{usuario}-smbmount-{host}"


def perfil_smb(nombre_perfil: str, host: str, username: str, password: str) -> PerfilRclone:
    """Perfil rclone de un servidor SMB. La contraseña va ofuscada (`rclone obscure`, reversible: no es cifrado).

    Raises:
        subprocess.CalledProcessError, subprocess.TimeoutExpired: rclone no pudo ofuscar la contraseña.
    """
    return PerfilRclone(
        nombre_perfil,
        {"type": "smb", "domain": "IRBBARCELONA", "host": host, "user": username},
        {"pass": obscurecer(password)},
    )


def registrar_perfiles_smb(shares: list[dict], credenciales_smb: dict) -> list[str]:
    """Guarda en memoria un perfil SMB por cada servidor de `shares` (sustituye al que hubiera: así se actualiza la
    contraseña) y devuelve sus nombres. No se escribe nada en disco.

    Raises:
        subprocess.CalledProcessError, subprocess.TimeoutExpired: rclone no pudo ofuscar la contraseña.
    """
    usuario, password = credenciales_smb["usuario"], credenciales_smb["password"]
    nombres = []
    for host in dict.fromkeys(share["host"] for share in shares):   # sin repetir, en orden
        nombre = nombre_perfil_smb(usuario, host)
        perfil = perfil_smb(nombre, host, usuario, revelar(password))
        SESION.guardar(perfil)
        log.info("netapp: SMB profile %s kept in memory", nombre)
        log.debug("netapp: rclone profile\n%s", perfil.vista())
        nombres.append(nombre)
    return nombres


def generar_punto_montaje(usuario_actual: str, nombre_share: str) -> str:
    """Genera el punto de montaje según el SO."""
    if platform.system() == "Windows":
        letra = obtener_letra_unidad_disponible()
        if letra:
            return letra
        raise Exception("No hay letras de unidad disponibles en Windows")
    return os.path.expanduser(f"~/netapp-mount/{usuario_actual}/{nombre_share}")


def montar_share_rclone(
    nombre_perfil: str,
    share_path: str,
    punto_montaje: str,
    mounts_activos: list,
) -> None:
    """Monta un share de la NetApp en solo lectura y lo apunta en `mounts_activos` solo si funciona (copy y check
    traducen rutas con esa lista).

    Raises:
        MountError: el share no se pudo montar; trae la causa traducida.
    """
    if is_mounted(punto_montaje):
        return
    if platform.system() != "Windows":
        os.makedirs(punto_montaje, exist_ok=True)
    comando = [
        get_rclone_executable(), "mount",
        f"{nombre_perfil}:/{share_path}", str(punto_montaje),
        "--vfs-cache-mode", "off",
        "--read-only",
    ]
    if platform.system() == "Windows":
        comando.extend(["--volname", nombre_perfil])
    log.info("mounting NetApp share %s at %s", share_path, punto_montaje)
    # Solo con las credenciales de este servidor. Un `rclone mount` vive tanto como el montaje y SMB se reconecta
    # con la contraseña, así que la lleva en su entorno todo ese tiempo (lo leen solo el dueño y root).
    env = entorno_para(nombre_perfil)
    mount_and_wait(comando, Path(punto_montaje), rclone_log_path("netapp", share_path), env=env)
    mounts_activos.append({
        "mount_path":     str(punto_montaje),
        "remote_name":    nombre_perfil,
        "remote_subpath": share_path,
    })


def _desmontar_share(subdir: Path) -> bool:
    """Desmonta un share y devuelve True si ya no está montado.

    Un montaje FUSE de un usuario normal no se desmonta con `umount` (hace falta ser root): se para el `rclone mount`
    que lo sirve (rclone desmonta al terminar) y, si sigue montado (carpeta en uso, o no se encontró el proceso), se
    fuerza con `fusermount -u -z`. Es lo mismo que hace el desmontaje de los servidores MinIO."""
    inicio = time.monotonic()
    pids = pids_serving(str(subdir))
    log.info("unmount %s: rclone PIDs %s", subdir, pids or "not found")
    for pid in pids:
        stop_pid(pid)
    if not wait_unmounted(subdir, seconds=5.0 if pids else 0):
        log.info("unmount %s: still mounted after %.1f s, forcing", subdir, time.monotonic() - inicio)
        force_unmount(subdir)
    return wait_unmounted(subdir)


def desmontar_todos_los_shares(usuario_actual: str) -> list[str]:
    """Desmonta todos los shares SMB del usuario, con una línea por share en el log técnico (al cerrar la app o al volver
    al login). Devuelve las carpetas que siguen montadas (vacía si todo se desmontó)."""
    quedan: list[str] = []
    sistema = platform.system()
    if sistema == "Windows":
        try:
            subprocess.run(
                ["taskkill", "/F", "/IM", "rclone.exe"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            log.info("netapp: all rclone processes stopped (Windows)")
        except Exception as e:
            log.warning("netapp: could not stop the rclone processes (Windows): %s", e)
    else:
        base_dir = Path.home() / "netapp-mount" / usuario_actual
        if not base_dir.exists():
            return quedan
        for subdir in base_dir.iterdir():
            if not subdir.is_dir():
                continue
            if is_mounted(subdir):
                if _desmontar_share(subdir):
                    log.info("unmount %s: done", subdir)
                else:
                    log.warning("unmount %s: still mounted", subdir)
                    quedan.append(str(subdir))
            # La carpeta lleva el nombre del share (generar_punto_montaje), como su log temporal de rclone
            drain_rclone_log(rclone_log_path("netapp", subdir.name), f"mount {subdir}")
    return quedan


def montar_shares_seleccionados(
    recursos_seleccionados: list[str],
    recursos_cifs_dict: dict,
    mounts_activos: list,
) -> dict[str, MountError]:
    """Monta los shares seleccionados y devuelve los que fallaron, con su error."""
    errores: dict[str, MountError] = {}
    for recurso in recursos_seleccionados:
        datos = recursos_cifs_dict[recurso]
        try:
            montar_share_rclone(datos["nombre_perfil"], datos["remote_path"], datos["punto_montaje"], mounts_activos)
        except MountError as ex:
            errores[recurso] = ex
    return errores


def construir_recursos_cifs_dict(shares: list, usuario_actual: str) -> dict:
    """Construye el diccionario de recursos CIFS con sus datos de montaje."""
    resultado = {}
    for share in shares:
        nombre_share = share["name"]
        remote_host  = share["host"]
        resultado[nombre_share] = {
            "nombre_perfil": nombre_perfil_smb(usuario_actual, remote_host),
            "punto_montaje":  generar_punto_montaje(usuario_actual, nombre_share),
            "remote_path":    nombre_share,
            "remote_host":    remote_host,
        }
    return resultado
