"""Perfiles SMB de NetApp solo en memoria y montaje sin rclone.conf (transfer/smb.py)."""

import pytest

from bifrost_backend.common.perfiles_rclone import SESION
from bifrost_backend.transfer import smb

CREDENCIALES = {"usuario": "natalia", "password": "clave-falsa-123"}
SHARES = [
    {"name": "a", "path": "/a", "host": "filer1.sc.irbbarcelona.org"},
    {"name": "b", "path": "/b", "host": "filer1.sc.irbbarcelona.org"},
    {"name": "c", "path": "/c", "host": "filer2.sc.irbbarcelona.org"},
]
FILER1 = "natalia-smbmount-filer1.sc.irbbarcelona.org"
FILER2 = "natalia-smbmount-filer2.sc.irbbarcelona.org"


@pytest.fixture(autouse=True)
def sesion_vacia(monkeypatch):
    SESION.olvidar_todo()
    monkeypatch.setattr(smb, "obscurecer", lambda p: f"obs({p})")
    yield
    SESION.olvidar_todo()


def test_un_perfil_por_servidor_sin_repetir():
    nombres = smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    assert nombres == [FILER1, FILER2]
    assert SESION.nombres() == nombres


def test_el_perfil_lleva_lo_que_iba_al_rclone_conf():
    smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    perfil = SESION.obtener(FILER1)
    assert dict(perfil.opciones) == {"type": "smb", "domain": "IRBBARCELONA",
                                     "host": "filer1.sc.irbbarcelona.org", "user": "natalia"}
    assert perfil.secretos["pass"] == "obs(clave-falsa-123)"


def test_registrar_otra_vez_actualiza_la_contraseña():
    smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    smb.registrar_perfiles_smb(SHARES, {**CREDENCIALES, "password": "nueva"})
    assert SESION.obtener(FILER2).secretos["pass"] == "obs(nueva)"


def test_no_escribe_nada_en_el_disco(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    assert list(tmp_path.rglob("*")) == []


def test_la_contraseña_no_sale_en_el_log_tecnico(caplog):
    caplog.set_level("DEBUG", logger="bifrost.netapp")
    smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    assert "clave-falsa-123" not in caplog.text and "obs(" not in caplog.text and "pass = ***" in caplog.text


def test_el_montaje_recibe_el_perfil_por_entorno_y_sin_config(monkeypatch, tmp_path):
    smb.registrar_perfiles_smb(SHARES, CREDENCIALES)
    smb.registrar_perfiles_smb([{**SHARES[0], "host": "otro.example"}], {"usuario": "otra", "password": "x"})
    capturado = {}

    def falso_mount(comando, punto, log_path, *, env=None, timeout=30.0):
        capturado.update(comando=comando, env=env)

    monkeypatch.setattr(smb, "mount_and_wait", falso_mount)
    monkeypatch.setattr(smb, "is_mounted", lambda p: False)
    monkeypatch.setattr(smb, "get_rclone_executable", lambda: "rclone")
    smb.montar_share_rclone(FILER1, "a", str(tmp_path / "pm"), [])
    texto = " ".join(capturado["comando"])
    assert "--config" not in capturado["comando"]
    assert "clave-falsa-123" not in texto and "obs(" not in texto
    env = capturado["env"]
    assert env[f"RCLONE_CONFIG_{FILER1.upper()}_PASS"] == "obs(clave-falsa-123)"
    assert not any(v.startswith("RCLONE_CONFIG_OTRA-") for v in env)   # solo el perfil de este servidor


def test_los_recursos_cifs_usan_el_mismo_nombre_de_perfil():
    recursos = smb.construir_recursos_cifs_dict(SHARES[:1], "natalia")
    assert recursos["a"]["nombre_perfil"] == FILER1
