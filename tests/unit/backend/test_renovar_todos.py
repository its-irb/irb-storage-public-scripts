"""Pedir credenciales de todos los servidores al entrar, con la misma contraseña (common/auth.py)."""

import requests
import pytest

from bifrost_backend.common import auth
from bifrost_backend.common.constants import MINIO_SERVERS
from bifrost_backend.common.perfiles_rclone import SESION
from bifrost_backend.common.secreto import Contrasena

CLAVE = "clave-falsa-que-no-debe-salir"
CREDS = {"AccessKeyId": "AKIAFALSA", "SecretAccessKey": "secreto", "SessionToken": "token-no-jwt"}


@pytest.fixture(autouse=True)
def sesion_vacia(monkeypatch):
    SESION.olvidar_todo()
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    yield
    SESION.olvidar_todo()


def _respuestas(monkeypatch, por_endpoint):
    llamadas = []

    def falso(endpoint, usuario, contrasena, segundos):
        llamadas.append((endpoint, usuario, contrasena, segundos))
        r = por_endpoint[endpoint]
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(auth, "get_credentials", falso)
    return llamadas


def _endpoints():
    return {cfg["IRB"]["profile"]: cfg["IRB"]["endpoint"] for cfg in MINIO_SERVERS.values()}


def test_pide_los_tres_servidores_y_guarda_un_perfil_por_cada_uno(monkeypatch):
    llamadas = _respuestas(monkeypatch, {e: CREDS for e in _endpoints().values()})
    resultado = auth.renovar_credenciales_de_todos("natalia", Contrasena(CLAVE))
    assert resultado == {s: "ok" for s in MINIO_SERVERS}
    assert sorted(SESION.nombres()) == sorted(_endpoints())
    assert {l[3] for l in llamadas} == {7 * 86400} and {l[1] for l in llamadas} == {"natalia"}


def test_un_servidor_que_falla_no_impide_los_demas(monkeypatch):
    endpoints = _endpoints()
    respuestas = {e: CREDS for e in endpoints.values()}
    respuestas[endpoints["minio-archive"]] = None                          # MinIO no da credenciales
    respuestas[endpoints["irbminio"]] = requests.exceptions.ConnectTimeout()   # no se llega
    _respuestas(monkeypatch, respuestas)
    resultado = auth.renovar_credenciales_de_todos("natalia", CLAVE)
    assert resultado == {"minio": "ok", "minio-archive": "denied", "irbminio": "unreachable"}
    assert SESION.nombres() == ["minio"]                                    # los fallidos quedan sin credenciales


def test_un_error_inesperado_se_anota_y_no_tumba_el_resto(monkeypatch):
    endpoints = _endpoints()
    respuestas = {e: CREDS for e in endpoints.values()}
    respuestas[endpoints["minio"]] = RuntimeError("fallo raro")
    _respuestas(monkeypatch, respuestas)
    resultado = auth.renovar_credenciales_de_todos("natalia", CLAVE)
    assert resultado["minio"] == "error" and resultado["minio-archive"] == "ok"


def test_la_contraseña_no_sale_en_el_log(monkeypatch, caplog):
    caplog.set_level("DEBUG")
    _respuestas(monkeypatch, {e: None for e in _endpoints().values()})
    auth.renovar_credenciales_de_todos("natalia", Contrasena(CLAVE))
    assert CLAVE not in caplog.text


def test_get_credentials_envia_el_texto_de_la_contraseña(monkeypatch):
    enviado = {}

    class Respuesta:
        content = b"no-xml"
        status_code = 400
        text = ""

    monkeypatch.setattr(auth.requests, "post", lambda url, data, timeout: enviado.update(data) or Respuesta())
    auth.get_credentials("https://x", "natalia", Contrasena(CLAVE), 900)
    assert enviado["LDAPPassword"] == CLAVE
    auth.get_credentials("https://x", "natalia", CLAVE, 900)      # un str normal también vale
    assert enviado["LDAPPassword"] == CLAVE
