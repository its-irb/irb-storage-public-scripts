"""Protección de la memoria del proceso ante una caída grave.

Un fallo grave del proceso (SIGSEGV, SIGABRT…) hace que Linux guarde su memoria en un volcado (core dump), y esa
memoria lleva las contraseñas y credenciales de la sesión. Aquí se desactivan los volcados y, para no perder el
diagnóstico, se activa faulthandler: tras una caída deja en el log la función y la línea donde ocurrió, solo texto y
sin datos del programa.
"""

from __future__ import annotations

import faulthandler
import logging
import sys
from pathlib import Path

log = logging.getLogger("bifrost.security")

# Abierto mientras viva el proceso: faulthandler escribe directamente en su descriptor cuando el proceso se cae.
_traza_de_caida = None


def desactivar_volcados() -> bool:
    """Pone a 0 el límite de volcados de memoria (RLIMIT_CORE), tanto el blando como el duro.

    Lo heredan los procesos que lance Bifrost (rclone). Con el duro a 0 ni este proceso ni sus hijos pueden volver a
    subirlo; con solo el blando a 0, un hijo podría hacerlo. Devuelve True si lo ha aplicado: no existe en Windows
    (sin módulo `resource`) y puede fallar si el sistema no lo permite.
    """
    try:
        import resource
    except ImportError:
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError) as ex:
        log.warning("security: could not disable core dumps: %s", ex)
        return False
    return True


def activar_traza_de_caida(log_file: Path | None) -> None:
    """Activa faulthandler: tras una caída grave escribe qué función y línea se estaba ejecutando.

    Escritorio: en el fichero de log de la sesión (`log_file`). Web/OOD, donde no hay fichero: en la salida de error
    original del proceso, que acaba en output.log de la sesión. No impide arrancar si no se puede activar.
    """
    global _traza_de_caida
    try:
        if log_file is not None:
            _traza_de_caida = open(log_file, "a", encoding="utf-8")
            faulthandler.enable(file=_traza_de_caida)
        elif sys.__stderr__ is not None:                 # sys.stderr lo redirige setup_logging al logger
            faulthandler.enable(file=sys.__stderr__)
    except Exception as ex:
        log.warning("security: could not enable the crash trace: %s", ex)


def proteger_proceso(log_file: Path | None = None) -> None:
    """Desactiva los volcados de memoria y activa la traza de caída. Una vez por proceso, tras `setup_logging`
    (su valor de retorno es `log_file`)."""
    activar_traza_de_caida(log_file)
    if desactivar_volcados():
        log.debug("security: core dumps disabled, crash trace on")
