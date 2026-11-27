"""Espacio libre del disco donde rclone guarda su caché, para avisar antes de montar si es poco.

Con `--vfs-cache-mode full` rclone escribe en disco todo lo que lee (`--vfs-cache-max-size` solo limita cuánto
conserva, no reserva espacio). Si el disco se llena, la lectura de un fichero que no está en caché falla y la
aplicación que lo abre (QuPath, etc.) da un error de carga que no dice nada del disco.
"""

from __future__ import annotations

import logging
import os
import platform
import shutil
import sys
from pathlib import Path

log = logging.getLogger("bifrost.mount")

LOW_DISK_BYTES = 10 * 1024 ** 3          # por debajo de esto se avisa (el tope de caché de rclone son 10G)


def cache_dir() -> Path:
    """La carpeta de la caché de rclone: la de `--cache-dir` si se pasó al arrancar la app; si no, la de rclone
    (<caché del usuario>/rclone, donde está vfs/)."""
    args = sys.argv
    for i, arg in enumerate(args[:-1]):
        if arg == "--cache-dir":
            return Path(args[i + 1])
    sistema = platform.system()
    if sistema == "Windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    elif sistema == "Darwin":
        base = str(Path.home() / "Library" / "Caches")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "rclone"


def free_cache_bytes() -> int | None:
    """Bytes libres en el disco de la caché, o None si no se pueden leer. La carpeta puede no existir aún (rclone la
    crea al montar): se mira la primera carpeta existente por encima."""
    path = cache_dir()
    while not path.exists() and path != path.parent:
        path = path.parent
    try:
        return shutil.disk_usage(path).free
    except OSError as ex:
        log.warning("could not read the free disk space of %s: %s", path, ex)
        return None


def low_disk_gb(threshold: int = LOW_DISK_BYTES) -> float | None:
    """Los GB libres si hay menos de `threshold` bytes; None si hay suficiente o no se sabe (no se avisa)."""
    free = free_cache_bytes()
    if free is None or free >= threshold:
        return None
    log.warning("low disk space for the rclone cache: %.1f GB free", free / 1024 ** 3)
    return free / 1024 ** 3
