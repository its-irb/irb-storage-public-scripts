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

    def falso(endpoint, usuario, contrasena, segundos, timeout=30):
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


# ── otra cuenta entra en el mismo proceso ───────────────────────────────────

def _token(usuario):
    import datetime
    import jwt
    exp = int((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=3)).timestamp())
    return jwt.encode({"exp": exp, "ldapUsername": usuario}, "clave-de-prueba-de-32-bytes-o-mas-0123", algorithm="HS256")


def _sesion_de(usuario, perfiles=("minio", "minio-archive", "irbminio")):
    for p in perfiles:
        auth.guardar_credenciales_minio(f"AK-{usuario}", "SK", _token(usuario), "https://x", p)


def test_al_entrar_otra_cuenta_no_queda_ninguna_credencial_de_la_anterior(monkeypatch):
    _sesion_de("ana")
    endpoints = _endpoints()
    respuestas = {e: {"AccessKeyId": "AK-bea", "SecretAccessKey": "S", "SessionToken": _token("bea")}
                  for e in endpoints.values()}
    respuestas[endpoints["minio-archive"]] = None          # a bea ese servidor le rechaza la contraseña
    _respuestas(monkeypatch, respuestas)
    assert auth.renovar_credenciales_de_todos("bea", "x")["minio-archive"] == "denied"
    assert SESION.obtener("minio-archive") is None         # no se queda con las de ana
    assert {SESION.obtener(p).secretos["access_key_id"] for p in SESION.nombres()} == {"AK-bea"}


def test_si_entra_la_misma_cuenta_se_conserva_lo_que_habia(monkeypatch):
    _sesion_de("ana")
    from bifrost_backend.common.perfiles_rclone import PerfilRclone
    SESION.guardar(PerfilRclone("ana-smbmount-filer", {"type": "smb"}, {"pass": "obs"}))   # un share de NetApp suyo
    _respuestas(monkeypatch, {e: CREDS for e in _endpoints().values()})
    assert auth.descartar_credenciales_de_otro_usuario("ana") is False
    assert SESION.obtener("ana-smbmount-filer") is not None


def test_un_token_ilegible_se_descarta_por_si_acaso():
    auth.guardar_credenciales_minio("A", "S", "esto-no-es-un-jwt", "https://x", "minio")
    assert auth.descartar_credenciales_de_otro_usuario("ana") is True
    assert SESION.nombres() == []


def test_sin_nada_en_memoria_no_descarta_nada():
    assert auth.descartar_credenciales_de_otro_usuario("ana") is False


# ── avance por servidor y tiempo de espera ──────────────────────────────────

def test_el_avance_se_avisa_por_cada_servidor_en_cuanto_termina(monkeypatch):
    endpoints = _endpoints()
    respuestas = {e: CREDS for e in endpoints.values()}
    respuestas[endpoints["irbminio"]] = requests.exceptions.ConnectTimeout()
    _respuestas(monkeypatch, respuestas)
    avisos = []
    resultado = auth.renovar_credenciales_de_todos("natalia", CLAVE, on_progreso=lambda s, r: avisos.append((s, r)))
    assert sorted(avisos) == sorted(resultado.items())
    assert ("irbminio", "unreachable") in avisos


def test_si_el_aviso_de_avance_falla_la_renovacion_sigue(monkeypatch):
    _respuestas(monkeypatch, {e: CREDS for e in _endpoints().values()})

    def roto(servidor, resultado):
        raise RuntimeError("fallo de la interfaz")

    assert auth.renovar_credenciales_de_todos("natalia", CLAVE, on_progreso=roto) == {s: "ok" for s in MINIO_SERVERS}


def test_el_tiempo_de_espera_llega_hasta_la_peticion_a_minio(monkeypatch):
    esperas = []

    class Respuesta:
        content, status_code, text = b"no-xml", 400, ""

    monkeypatch.setattr(auth.requests, "post", lambda url, data, timeout: esperas.append(timeout) or Respuesta())
    auth.renovar_credenciales_de_todos("natalia", CLAVE, timeout=10)
    assert esperas == [10] * len(MINIO_SERVERS)               # al entrar se espera poco: no se deja la pantalla bloqueada
    esperas.clear()
    auth.get_credentials("https://x", "natalia", CLAVE)
    assert esperas == [30]                                    # el resto de renovaciones, como siempre
