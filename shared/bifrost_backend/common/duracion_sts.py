"""Cuánto duran las credenciales STS que pide BIFROST.

En el equipo del usuario, `STS_DURACION_DIAS`. En Open OnDemand (dentro de un job de SLURM), lo que le queda al job: las
credenciales no tienen por qué vivir más que la sesión que las usa, y allí no se renuevan nunca.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess

from .constants import STS_DURACION_DIAS

log = logging.getLogger("bifrost.auth")

STS_MINIMO_SEGUNDOS = 15 * 60          # el mínimo que acepta MinIO
STS_MAXIMO_SEGUNDOS = 7 * 24 * 3600    # el máximo que acepta MinIO
_RESERVA_SEGUNDOS = 24 * 3600          # si estamos en un job pero no se puede leer lo que le queda
_TIEMPO_SQUEUE = re.compile(r"^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$")   # [D-][HH:]MM:SS


def parsear_tiempo_squeue(texto: str) -> int | None:
    """Segundos de un tiempo de `squeue -o %L` (`1-02:03:04`, `02:03:04`, `03:04`); None si no es un tiempo
    (`UNLIMITED`, `INVALID`, `NOT_SET`...)."""
    m = _TIEMPO_SQUEUE.match((texto or "").strip())
    if not m:
        return None
    dias, horas, minutos, segundos = (int(g or 0) for g in m.groups())
    return ((dias * 24 + horas) * 60 + minutos) * 60 + segundos


def en_un_job() -> bool:
    """True en el clúster (Open OnDemand), dentro de un job de SLURM: allí las credenciales duran lo que el job y no se
    renuevan. Cuenta también `BIFROST_CLUSTER=1` aunque falte `SLURM_JOB_ID`: es el clúster, y se piden menos horas por si
    acaso en vez de los 7 días de un equipo de escritorio."""
    return bool(os.environ.get("SLURM_JOB_ID")) or os.environ.get("BIFROST_CLUSTER") == "1"


def segundos_restantes_del_job() -> tuple[bool, int | None]:
    """(estamos_en_un_job, segundos que le quedan). Fuera de un job: (False, None). En un job cuyo tiempo no se puede
    leer: (True, None)."""
    job = os.environ.get("SLURM_JOB_ID")
    if not job:
        if en_un_job():
            log.warning("sts: BIFROST_CLUSTER=1 but there is no SLURM_JOB_ID; the remaining time of the job is unknown")
            return True, None
        return False, None
    try:
        r = subprocess.run(["squeue", "-h", "-j", job, "-o", "%L"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("sts: could not run squeue for job %s: %s", job, type(e).__name__)
        return True, None
    segundos = parsear_tiempo_squeue(r.stdout) if r.returncode == 0 else None
    if segundos is None:
        log.warning("sts: could not read the remaining time of job %s (rc=%s, output=%r)", job, r.returncode,
                    r.stdout.strip()[:40])
    return True, segundos


def duracion_sts_segundos(dias: float = STS_DURACION_DIAS) -> int:
    """Duración con la que pedir credenciales: `dias` en local; en un job, lo que le queda si es menos. Siempre entre
    el mínimo y el máximo de MinIO."""
    pedido = int(dias * 86400)
    en_job, restante = segundos_restantes_del_job()
    if en_job:
        pedido = min(pedido, restante if restante is not None else _RESERVA_SEGUNDOS)
    return max(STS_MINIMO_SEGUNDOS, min(pedido, STS_MAXIMO_SEGUNDOS))
