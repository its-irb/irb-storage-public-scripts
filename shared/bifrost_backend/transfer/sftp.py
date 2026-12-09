"""Perfiles rclone SFTP y validación de conexión."""

from __future__ import annotations

import logging
import subprocess
import uuid

from ..common.perfiles_rclone import SESION, PerfilRclone
from ..common.rclone import obscurecer, rclone_lsd

log = logging.getLogger("bifrost.sftp")


def perfil_sftp(nombre_perfil: str, host: str, port: str, username: str, password: str) -> PerfilRclone:
    """Perfil rclone de un servidor SFTP. La contraseña va ofuscada (`rclone obscure`, reversible: no es cifrado).

    Raises:
        subprocess.CalledProcessError, subprocess.TimeoutExpired: rclone no pudo ofuscar la contraseña.
    """
    return PerfilRclone(
        nombre_perfil,
        {"type": "sftp", "host": host, "port": port, "user": username},
        {"pass": obscurecer(password)},
    )


def registrar_perfil_sftp(nombre_perfil: str, host: str, port: str, username: str, password: str) -> None:
    """Guarda en memoria el perfil de un SFTP efímero (sustituye al que tuviera el mismo nombre). No escribe en disco.

    Raises:
        subprocess.CalledProcessError, subprocess.TimeoutExpired: rclone no pudo ofuscar la contraseña.
    """
    perfil = perfil_sftp(nombre_perfil, host, port, username, password)
    SESION.guardar(perfil)
    log.debug("sftp: rclone profile\n%s", perfil.vista())


def olvidar_perfil_sftp(nombre_perfil: str) -> None:
    """Descarta el perfil de un SFTP efímero (al desconectar o si la conexión no valió)."""
    SESION.eliminar(nombre_perfil)


def generar_nombre_perfil_sftp() -> str:
    """Genera un nombre de perfil rclone único para una conexión SFTP efímera."""
    return f"sftp-src-{uuid.uuid4().hex[:8]}"


def validar_conexion_sftp(nombre_perfil: str, timeout: int = 15) -> tuple[bool, str | None]:
    """
    Valida que el perfil SFTP recién creado conecta correctamente, listando la raíz.

    Returns:
        (True, None) si conecta.
        (False, motivo) si falla — motivo ∈ {"unreachable", "auth", "timeout", "other"}.
    """
    try:
        rclone_lsd(nombre_perfil, "", timeout=timeout)
        return True, None
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except RuntimeError as e:
        mensaje = str(e).lower()
        if "auth" in mensaje or "permission denied" in mensaje:
            return False, "auth"
        if (
            "no such host" in mensaje
            or "connection refused" in mensaje
            or "i/o timeout" in mensaje
            or "network is unreachable" in mensaje
        ):
            return False, "unreachable"
        return False, "other"
