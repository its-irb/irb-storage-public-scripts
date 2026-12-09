"""Perfiles SFTP efímeros solo en memoria (transfer/sftp.py)."""

import subprocess

import pytest

from bifrost_backend.common import rclone
from bifrost_backend.common.perfiles_rclone import SESION, entorno_para, nombre_de_remoto
from bifrost_backend.transfer import sftp

NOMBRE = "sftp-src-ab12cd34"


@pytest.fixture(autouse=True)
def sesion_vacia(monkeypatch):
    SESION.olvidar_todo()
    monkeypatch.setattr(sftp, "obscurecer", lambda p: f"obs({p})")
    yield
    SESION.olvidar_todo()


def _registrar():
    sftp.registrar_perfil_sftp(NOMBRE, "servidor.example", "22", "prueba1", "clave-falsa-123")


def test_el_perfil_lleva_lo_que_iba_al_rclone_conf():
    _registrar()
    perfil = SESION.obtener(NOMBRE)
    assert dict(perfil.opciones) == {"type": "sftp", "host": "servidor.example", "port": "22", "user": "prueba1"}
    assert perfil.secretos["pass"] == "obs(clave-falsa-123)"


def test_no_escribe_nada_en_el_disco(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    _registrar()
    assert list(tmp_path.rglob("*")) == []


def test_olvidar_el_perfil_lo_quita_y_no_falla_si_no_estaba():
    _registrar()
    sftp.olvidar_perfil_sftp(NOMBRE)
    sftp.olvidar_perfil_sftp(NOMBRE)
    assert SESION.obtener(NOMBRE) is None


def test_la_contraseña_no_sale_en_el_log_tecnico(caplog):
    caplog.set_level("DEBUG", logger="bifrost.sftp")
    _registrar()
    assert "clave-falsa-123" not in caplog.text and "obs(" not in caplog.text and "pass = ***" in caplog.text


def test_la_ruta_del_origen_lleva_el_perfil_en_el_entorno():
    _registrar()
    entorno = entorno_para(nombre_de_remoto(f"{NOMBRE}:/datos/x"), base={})
    assert entorno["RCLONE_CONFIG_SFTP-SRC-AB12CD34_PASS"] == "obs(clave-falsa-123)"


def test_la_validacion_lleva_el_perfil_y_no_pone_la_contraseña_en_los_argumentos(monkeypatch):
    _registrar()
    llamadas = []

    def falso_run(comando, **kw):
        llamadas.append((comando, kw.get("env")))
        return subprocess.CompletedProcess(comando, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", falso_run)
    monkeypatch.setattr(rclone, "get_rclone_executable", lambda: "rclone")
    assert sftp.validar_conexion_sftp(NOMBRE) == (True, None)
    comando, env = llamadas[-1]
    assert "clave-falsa-123" not in " ".join(comando) and "obs(" not in " ".join(comando)
    assert env["RCLONE_CONFIG_SFTP-SRC-AB12CD34_TYPE"] == "sftp"


def test_el_nombre_generado_es_un_nombre_de_perfil_valido():
    nombre = sftp.generar_nombre_perfil_sftp()
    assert nombre.startswith("sftp-src-") and nombre_de_remoto(f"{nombre}:x") == nombre
