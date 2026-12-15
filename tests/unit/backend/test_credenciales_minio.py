"""Credenciales STS de MinIO solo en memoria, y el entorno con el que rclone las recibe (common/auth.py)."""

import subprocess
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from bifrost_backend.common import auth, perfiles_rclone, rclone
from bifrost_backend.common.perfiles_rclone import SESION, entorno_para, nombre_de_remoto
from bifrost_backend.transfer import copy_check, rclone_ops

ENDPOINT = "https://minio.example:9000"
SECRETO = "secreto-sts-que-no-debe-salir"


@pytest.fixture(autouse=True)
def sesion_vacia():
    SESION.olvidar_todo()
    yield
    SESION.olvidar_todo()


def _token(usuario="natalia", caduca_en=timedelta(days=7)):
    exp = int((datetime.now(timezone.utc) + caduca_en).timestamp())
    return jwt.encode({"exp": exp, "ldapUsername": usuario}, "clave-de-prueba-de-32-bytes-o-mas-0123", algorithm="HS256")


def _guardar(perfil="minio", token=None, extra=None):
    auth.guardar_credenciales_minio("AKIAFALSA", SECRETO, token or _token(), ENDPOINT, perfil, extra)


# ── guardar y leer ──────────────────────────────────────────────────────────

def test_guardar_deja_el_perfil_en_memoria_con_lo_que_antes_iba_al_fichero():
    _guardar(extra={"region": "eu-south-2"})
    perfil = SESION.obtener("minio")
    assert dict(perfil.opciones) == {
        "type": "s3", "provider": "Minio", "acl": "bucket-owner-full-control", "env_auth": "false",
        "endpoint": ENDPOINT, "no_check_bucket": "true", "region": "eu-south-2",
    }
    assert perfil.secretos["access_key_id"] == "AKIAFALSA" and perfil.secretos["secret_access_key"] == SECRETO


def test_guardar_no_escribe_nada_en_el_disco(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    _guardar()
    assert list(tmp_path.rglob("*")) == []


def test_guardar_otra_vez_renueva_el_perfil():
    _guardar(token=_token(caduca_en=timedelta(hours=1)))
    _guardar(token=_token(caduca_en=timedelta(days=7)))
    assert auth.get_session_info("minio").remaining > timedelta(days=6)
    assert SESION.nombres() == ["minio"]


def test_la_caducidad_del_perfil_sale_del_token():
    _guardar(token=_token(caduca_en=timedelta(hours=2)))
    assert timedelta(hours=1, minutes=59) < SESION.obtener("minio").restante() <= timedelta(hours=2)


def test_un_token_que_no_se_puede_leer_no_impide_guardar():
    _guardar(token="esto-no-es-un-jwt")
    assert SESION.obtener("minio").caduca is None


def test_el_log_tecnico_lleva_la_vista_sin_secretos(caplog):
    caplog.set_level("DEBUG", logger="bifrost.auth")
    token = _token()
    _guardar(token=token)
    texto = caplog.text
    assert "[minio]" in texto and f"endpoint = {ENDPOINT}" in texto and "session_token = ***" in texto
    assert SECRETO not in texto and token not in texto and "AKIAFALSA" not in texto


# ── get_session_info / hay_que_renovar_credenciales ─────────────────────────

def test_sin_credenciales_no_hay_sesion_y_hay_que_renovar():
    assert auth.get_session_info("minio") is None
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True


def test_get_session_info_lee_usuario_y_tiempo_restante():
    _guardar(token=_token("natalia", timedelta(days=5)))
    info = auth.get_session_info("minio")
    assert info.usuario == "natalia"
    assert timedelta(days=4, hours=23) < info.remaining <= timedelta(days=5)
    assert not info.expired


def test_token_ilegible_da_una_sesion_sin_datos():
    _guardar(token="esto-no-es-un-jwt")
    info = auth.get_session_info("minio")
    assert info.usuario is None and info.remaining is None


def test_credenciales_vigentes_del_mismo_usuario_no_se_renuevan():
    _guardar(token=_token("natalia", timedelta(days=6)))
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is False


def test_se_renuevan_si_son_de_otro_usuario_o_caducan_pronto():
    _guardar(token=_token("otra-persona", timedelta(days=6)))
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True
    _guardar(token=_token("natalia", timedelta(days=1)))
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True


def test_cada_perfil_tiene_sus_propias_credenciales():
    _guardar("minio", token=_token("natalia", timedelta(days=6)))
    assert auth.get_session_info("minio-archive") is None
    assert auth.hay_que_renovar_credenciales("minio-archive", "natalia") is True


# ── nombre_de_remoto y entorno_para ─────────────────────────────────────────

@pytest.mark.parametrize("ruta, esperado", [
    ("minio:/bucket/carpeta", "minio"),
    ("minio:", "minio"),
    ("sftp-src-ab12cd34:datos", "sftp-src-ab12cd34"),
    ("natalia-smbmount-filer1.sc.irbbarcelona.org:share/x", "natalia-smbmount-filer1.sc.irbbarcelona.org"),
    ("/datos/proyecto", None),
    ("relativa/ruta", None),
    ("C:\\datos\\proyecto", None),
    ("C:/datos", None),
    ("carpeta/con:dos-puntos", None),
    (":s3:bucket", None),
    ("", None),
])
def test_nombre_de_remoto(ruta, esperado):
    assert nombre_de_remoto(ruta) == esperado


def test_entorno_para_solo_lleva_los_perfiles_pedidos():
    _guardar("minio")
    _guardar("minio-archive")
    entorno = entorno_para("minio", base={"PATH": "/bin"})
    assert "RCLONE_CONFIG_MINIO_SESSION_TOKEN" in entorno
    assert not any(v.startswith("RCLONE_CONFIG_MINIO-ARCHIVE_") for v in entorno)
    assert entorno["PATH"] == "/bin"


def test_entorno_para_ignora_rutas_locales_y_perfiles_que_no_estan():
    _guardar("minio")
    entorno = entorno_para("minio", nombre_de_remoto("/datos/x"), nombre_de_remoto("sftp-src-1:x"), base={})
    assert set(entorno) == {v for v in entorno if v.startswith("RCLONE_CONFIG_MINIO_")} | {"RCLONE_CONFIG"}


def test_entorno_para_sin_perfiles_deja_el_entorno_como_estaba():
    assert {k: v for k, v in entorno_para(base={"A": "1"}).items() if k != "RCLONE_CONFIG"} == {"A": "1"}


# ── cada llamada a rclone lleva el entorno ──────────────────────────────────

class _Ejecucion:
    """Sustituye subprocess.run / Popen y apunta el entorno con el que se lanzó rclone."""

    def __init__(self):
        self.entornos = []
        self.comandos = []

    def run(self, comando, **kw):
        self.comandos.append(comando)
        self.entornos.append(kw.get("env"))
        return subprocess.CompletedProcess(comando, 0, stdout="[]", stderr="")

    def popen(self, comando, **kw):
        self.comandos.append(comando)
        self.entornos.append(kw.get("env"))
        return _ProcesoFalso()


class _ProcesoFalso:
    stdout = iter(())
    returncode = 0
    pid = 1

    def wait(self):
        return 0

    def poll(self):
        return 0

    def terminate(self):
        pass


@pytest.fixture
def ejecucion(monkeypatch):
    e = _Ejecucion()
    monkeypatch.setattr(subprocess, "run", e.run)
    monkeypatch.setattr(subprocess, "Popen", e.popen)
    monkeypatch.setattr(rclone, "get_rclone_executable", lambda: "rclone")
    monkeypatch.setattr(rclone_ops, "get_rclone_executable", lambda: "rclone")
    monkeypatch.setattr(copy_check, "get_rclone_executable", lambda: "rclone")
    return e


def _tiene_credenciales(entorno, perfil="MINIO"):
    return entorno is not None and entorno.get(f"RCLONE_CONFIG_{perfil}_SECRET_ACCESS_KEY") == SECRETO


def test_lsd_lleva_las_credenciales(ejecucion):
    _guardar()
    rclone.rclone_lsd("minio", "bucket")
    assert _tiene_credenciales(ejecucion.entornos[-1])


def test_lsjson_y_lsf_llevan_las_credenciales(ejecucion):
    _guardar()
    rclone_ops.rclone_lsjson("minio", "bucket")
    rclone_ops.rclone_list_files_only("minio", "bucket", "carpeta/")
    assert len(ejecucion.entornos) == 2 and all(_tiene_credenciales(e) for e in ejecucion.entornos)


def test_la_copia_lleva_las_credenciales_del_destino(ejecucion):
    _guardar()
    copy_check.ejecutar_rclone_copy("/datos/origen", "minio", "bucket/destino",
                                    {"owner": "x"}, [], lambda linea: None)
    assert ejecucion.comandos[-1][1] == "copy"
    assert _tiene_credenciales(ejecucion.entornos[-1])


def test_el_check_lleva_las_credenciales_del_destino(ejecucion):
    _guardar()
    copy_check.ejecutar_rclone_check("/datos/origen", "minio", "bucket/destino",
                                     [], [], lambda linea: None)
    assert ejecucion.comandos[-1][1] == "check"
    assert _tiene_credenciales(ejecucion.entornos[-1])


def test_las_credenciales_no_van_en_los_argumentos(ejecucion):
    # /proc/<pid>/cmdline lo puede leer cualquiera; el entorno solo el dueño
    _guardar()
    copy_check.ejecutar_rclone_copy("/datos/origen", "minio", "bucket/destino",
                                    {"owner": "x"}, [], lambda linea: None)
    rclone.rclone_lsd("minio")
    for comando in ejecucion.comandos:
        texto = " ".join(comando)
        assert SECRETO not in texto and "AKIAFALSA" not in texto


def test_es_directorio_rclone_lleva_las_credenciales_del_origen_remoto(ejecucion):
    _guardar()
    copy_check.es_directorio_rclone("minio:bucket/carpeta")
    assert _tiene_credenciales(ejecucion.entornos[-1])


def test_un_origen_local_no_lleva_credenciales_de_minio(ejecucion):
    _guardar()
    copy_check.es_directorio_rclone("/datos/carpeta")
    assert not _tiene_credenciales(ejecucion.entornos[-1])


# ── el cliente S3 de las etiquetas ──────────────────────────────────────────

def test_cliente_s3_con_las_credenciales_de_memoria():
    pytest.importorskip("boto3")
    from bifrost_backend.transfer import s3_tags
    _guardar(extra={"region": "eu-south-2"})
    cliente = s3_tags.get_s3_client_from_profile("minio", ENDPOINT)
    credenciales = cliente._request_signer._credentials
    assert credenciales.access_key == "AKIAFALSA" and credenciales.secret_key == SECRETO
    assert cliente.meta.region_name == "eu-south-2"


def test_cliente_s3_sin_credenciales_es_un_error():
    pytest.importorskip("boto3")
    from bifrost_backend.transfer import s3_tags
    with pytest.raises(KeyError):
        s3_tags.get_s3_client_from_profile("minio", ENDPOINT)


def test_la_sesion_es_la_del_modulo_de_perfiles():
    assert auth.SESION is perfiles_rclone.SESION


# ── margen para lanzar algo largo ───────────────────────────────────────────

def test_el_margen_por_defecto_es_de_3_dias_y_el_del_montaje_de_1():
    from bifrost_backend.common.constants import STS_MARGEN_DIAS, STS_MARGEN_MONTAJE_DIAS
    assert (STS_MARGEN_DIAS, STS_MARGEN_MONTAJE_DIAS) == (3, 1)
    _guardar(token=_token("natalia", timedelta(days=2)))
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True                      # copia: 2 d < 3 d
    assert auth.hay_que_renovar_credenciales("minio", "natalia", STS_MARGEN_MONTAJE_DIAS) is False   # montaje: 2 d > 1 d
    _guardar(token=_token("natalia", timedelta(hours=20)))
    assert auth.hay_que_renovar_credenciales("minio", "natalia", STS_MARGEN_MONTAJE_DIAS) is True


def test_en_un_job_de_ood_no_se_renueva_por_margen(monkeypatch):
    monkeypatch.setenv("SLURM_JOB_ID", "123")
    _guardar(token=_token("natalia", timedelta(hours=2)))               # el job dura 2 h: no hay margen de 3 días
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is False
    assert auth.hay_que_renovar_credenciales("minio", "natalia", 1) is False
    _guardar(token=_token("natalia", timedelta(seconds=-5)))            # pero si ya caducó, sí
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True
    _guardar(token=_token("otra-persona", timedelta(hours=2)))          # o es de otro usuario
    assert auth.hay_que_renovar_credenciales("minio", "natalia") is True


def test_renovar_perfil_guarda_las_credenciales_y_dice_el_motivo_si_falla(monkeypatch):
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    pedidos = []
    token = _token()
    monkeypatch.setattr(auth, "get_credentials", lambda e, u, c, s, t=30: pedidos.append(s) or
                        {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": token})
    assert auth.renovar_perfil("minio", ENDPOINT, "natalia", "x", {"region": "eu-south-2"}) == "ok"
    assert pedidos == [7 * 86400] and SESION.obtener("minio").opciones["region"] == "eu-south-2"
    monkeypatch.setattr(auth, "get_credentials", lambda *a: None)
    assert auth.renovar_perfil("minio", ENDPOINT, "natalia", "x") == "denied"
    import requests
    def sin_red(*a):
        raise requests.exceptions.ConnectTimeout()
    monkeypatch.setattr(auth, "get_credentials", sin_red)
    assert auth.renovar_perfil("minio", ENDPOINT, "natalia", "x") == "unreachable"


# ── caducidad de cada operación y de cada montaje ───────────────────────────

@pytest.mark.parametrize("restante, texto", [
    (timedelta(days=6, hours=23, minutes=40), "6d 23h"),
    (timedelta(days=1), "1d 0h"),
    (timedelta(hours=5, minutes=20), "5h 20min"),
    (timedelta(hours=5), "5h"),
    (timedelta(minutes=12), "12min"),
    (timedelta(seconds=20), "1min"),
    (timedelta(seconds=-5), "1min"),
])
def test_tiempo_texto_usa_la_unidad_que_importa(restante, texto):
    assert auth.tiempo_texto(restante) == texto


def test_la_caducidad_del_perfil_se_puede_apuntar_al_lanzar_una_operacion():
    assert auth.caducidad_de_credenciales("minio") is None
    _guardar(token=_token("natalia", timedelta(days=2)))
    apuntada = auth.caducidad_de_credenciales("minio")
    assert timedelta(days=1, hours=23) < apuntada - datetime.now(timezone.utc) <= timedelta(days=2)
    _guardar(token=_token("natalia", timedelta(days=7)))                  # renovar después no cambia lo apuntado
    assert auth.caducidad_de_credenciales("minio") > apuntada


def test_el_montaje_apunta_la_caducidad_con_la_que_se_lanzo(monkeypatch, tmp_path):
    from bifrost_backend.mount import s3_mount
    _guardar(token=_token("natalia", timedelta(days=2)))
    monkeypatch.setattr(s3_mount, "fuse_env", lambda: {})
    monkeypatch.setattr(s3_mount, "active_mount_point", lambda perfil, scan=False: None)
    monkeypatch.setattr(s3_mount, "_stop_lost_mounts", lambda perfil: None)
    monkeypatch.setattr(s3_mount, "_unmount_bucket_mounts", lambda perfil: None)
    monkeypatch.setattr(s3_mount, "profile_folder", lambda perfil: tmp_path / perfil)
    monkeypatch.setattr(s3_mount, "prepare_mount_point", lambda folder: False)
    monkeypatch.setattr(s3_mount, "get_rclone_executable", lambda: "rclone")
    monkeypatch.setattr(s3_mount.platform, "system", lambda: "Linux")
    monkeypatch.setattr(s3_mount, "mount_and_wait", lambda *a, **kw: _ProcesoFalso())
    s3_mount._s3_mount_processes.clear()
    s3_mount._caducidad_montaje.clear()
    assert s3_mount.mount_expiry("minio") is None
    s3_mount.mount_profile("minio")
    lanzado = s3_mount.mount_expiry("minio")
    assert timedelta(days=1, hours=23) < lanzado - datetime.now(timezone.utc) <= timedelta(days=2)
    _guardar(token=_token("natalia", timedelta(days=7)))                  # renovar en memoria no alarga el montaje
    assert s3_mount.mount_expiry("minio") == lanzado
    s3_mount._s3_mount_processes.clear()
    s3_mount._caducidad_montaje.pop("minio", None)
