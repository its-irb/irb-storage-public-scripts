"""Duración de las credenciales STS: 7 días en local, lo que le queda al job en Open OnDemand."""

import subprocess

import pytest

from bifrost_backend.common import duracion_sts
from bifrost_backend.common.duracion_sts import duracion_sts_segundos, parsear_tiempo_squeue

DIA = 86400


@pytest.mark.parametrize("texto, segundos", [
    ("1-02:03:04", DIA + 2 * 3600 + 3 * 60 + 4),
    ("02:03:04", 2 * 3600 + 3 * 60 + 4),
    ("03:04", 3 * 60 + 4),
    ("00:00:30", 30),
    ("10-00:00:00", 10 * DIA),
    (" 05:00:00\n", 5 * 3600),
    ("UNLIMITED", None), ("INVALID", None), ("NOT_SET", None), ("", None), ("basura", None),
])
def test_parsear_tiempo_squeue(texto, segundos):
    assert parsear_tiempo_squeue(texto) == segundos


@pytest.fixture
def sin_job(monkeypatch):
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    monkeypatch.delenv("BIFROST_CLUSTER", raising=False)


def _squeue(monkeypatch, salida="", rc=0, error=None):
    monkeypatch.setenv("SLURM_JOB_ID", "123")
    llamadas = []

    def falso(comando, **kw):
        llamadas.append(comando)
        if error:
            raise error
        return subprocess.CompletedProcess(comando, rc, stdout=salida, stderr="")

    monkeypatch.setattr(duracion_sts.subprocess, "run", falso)
    return llamadas


def test_en_local_son_7_dias(sin_job):
    assert duracion_sts_segundos() == 7 * DIA


def test_en_local_se_respeta_lo_pedido_dentro_de_los_limites(sin_job):
    assert duracion_sts_segundos(2) == 2 * DIA
    assert duracion_sts_segundos(30) == 7 * DIA          # el máximo de MinIO
    assert duracion_sts_segundos(0.0001) == 15 * 60      # el mínimo de MinIO


def test_en_un_job_dura_lo_que_le_queda(monkeypatch):
    llamadas = _squeue(monkeypatch, "1-02:00:00\n")
    assert duracion_sts_segundos() == DIA + 2 * 3600
    assert llamadas == [["squeue", "-h", "-j", "123", "-o", "%L"]]


def test_un_job_largo_no_pasa_de_los_7_dias_pedidos(monkeypatch):
    _squeue(monkeypatch, "20-00:00:00")
    assert duracion_sts_segundos() == 7 * DIA


def test_un_job_a_punto_de_acabar_pide_el_minimo(monkeypatch):
    _squeue(monkeypatch, "00:02:00")
    assert duracion_sts_segundos() == 15 * 60


@pytest.mark.parametrize("kw", [{"salida": "UNLIMITED"}, {"salida": "", "rc": 1}, {"error": FileNotFoundError()},
                                {"error": subprocess.TimeoutExpired("squeue", 10)}])
def test_si_no_se_puede_leer_el_job_se_piden_24_horas(monkeypatch, kw):
    _squeue(monkeypatch, **kw)
    assert duracion_sts_segundos() == DIA


def test_en_el_cluster_sin_numero_de_job_se_piden_24_horas_y_no_7_dias(monkeypatch):
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    monkeypatch.setenv("BIFROST_CLUSTER", "1")
    assert duracion_sts_segundos() == DIA
    assert duracion_sts.en_un_job() is True


def test_fuera_del_cluster_no_cuenta_como_job(monkeypatch):
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    monkeypatch.delenv("BIFROST_CLUSTER", raising=False)
    assert duracion_sts.en_un_job() is False
