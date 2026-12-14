"""Perfiles SMB de NetApp solo en memoria y montaje sin rclone.conf (transfer/smb.py)."""

import types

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


# ── desmontar los shares (también al volver al login) ───────────────────────

@pytest.fixture
def shares_montados(monkeypatch, tmp_path):
    """~/netapp-mount/natalia/{its,admin} con `is_mounted` y el rclone de cada uno simulados."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(smb.platform, "system", lambda: "Linux")
    base = tmp_path / "netapp-mount" / "natalia"
    montados = {str(base / n) for n in ("its", "admin")}
    for ruta in montados:
        (tmp_path / ruta).mkdir(parents=True, exist_ok=True)
    acciones = []
    monkeypatch.setattr(smb, "is_mounted", lambda p: str(p) in montados)
    monkeypatch.setattr(smb, "drain_rclone_log", lambda *a, **k: None)
    return types.SimpleNamespace(montados=montados, acciones=acciones, base=base)


def test_se_para_el_rclone_de_cada_share_y_no_hace_falta_forzar(monkeypatch, shares_montados):
    m = shares_montados
    monkeypatch.setattr(smb, "pids_serving", lambda ruta: [4000 + len(m.acciones)])
    monkeypatch.setattr(smb, "stop_pid", lambda pid: m.acciones.append(("stop", pid)))
    monkeypatch.setattr(smb, "wait_unmounted", lambda p, seconds=3.0: True)
    monkeypatch.setattr(smb, "force_unmount", lambda p: m.acciones.append(("force", str(p))))
    assert smb.desmontar_todos_los_shares("natalia") == []
    assert [a[0] for a in m.acciones] == ["stop", "stop"]          # el rclone se para; rclone desmonta al salir


def test_si_sigue_montado_tras_parar_el_rclone_se_fuerza_con_fusermount(monkeypatch, shares_montados):
    m = shares_montados
    monkeypatch.setattr(smb, "pids_serving", lambda ruta: [4242])
    monkeypatch.setattr(smb, "stop_pid", lambda pid: m.acciones.append(("stop", pid)))
    # carpeta en uso: sigue montada aunque se pare rclone, y solo se suelta al forzar
    monkeypatch.setattr(smb, "wait_unmounted", lambda p, seconds=3.0: ("force", str(p)) in m.acciones)
    monkeypatch.setattr(smb, "force_unmount", lambda p: m.acciones.append(("force", str(p))))
    assert smb.desmontar_todos_los_shares("natalia") == []
    assert sorted(a[0] for a in m.acciones) == ["force", "force", "stop", "stop"]
    assert {a[1] for a in m.acciones if a[0] == "force"} == m.montados


def test_si_no_se_encuentra_el_proceso_se_fuerza_sin_esperar(monkeypatch, shares_montados):
    m = shares_montados
    esperas = []
    monkeypatch.setattr(smb, "pids_serving", lambda ruta: [])
    monkeypatch.setattr(smb, "stop_pid", lambda pid: m.acciones.append(("stop", pid)))
    monkeypatch.setattr(smb, "wait_unmounted", lambda p, seconds=3.0: esperas.append(seconds) or bool(m.acciones))
    monkeypatch.setattr(smb, "force_unmount", lambda p: m.acciones.append(("force", str(p))))
    assert smb.desmontar_todos_los_shares("natalia") == []
    assert esperas[0] == 0 and not [a for a in m.acciones if a[0] == "stop"]   # sin proceso, no se espera 5 s


def test_si_no_hay_forma_de_desmontar_se_dice_cuales_quedan(monkeypatch, shares_montados):
    m = shares_montados
    monkeypatch.setattr(smb, "pids_serving", lambda ruta: [])
    monkeypatch.setattr(smb, "wait_unmounted", lambda p, seconds=3.0: False)
    monkeypatch.setattr(smb, "force_unmount", lambda p: None)
    assert sorted(smb.desmontar_todos_los_shares("natalia")) == sorted(m.montados)


def test_ya_no_se_usa_umount_a_secas_que_exige_ser_root(monkeypatch, shares_montados):
    llamadas = []
    monkeypatch.setattr(smb.subprocess, "run", lambda comando, **k: llamadas.append(comando))
    monkeypatch.setattr(smb, "pids_serving", lambda ruta: [])
    monkeypatch.setattr(smb, "wait_unmounted", lambda p, seconds=3.0: True)
    smb.desmontar_todos_los_shares("natalia")
    assert ["umount", "-f"] not in [c[:2] for c in llamadas]


# ── por qué un share sale en la lista ───────────────────────────────────────

class _Respuesta:
    def __init__(self, registros):
        self._r, self.ok, self.status_code, self.text = registros, True, 200, ""

    def json(self):
        return {"records": self._r}


def _share(nombre, acls, svm="filer12-nas1-svm"):
    return {"name": nombre, "path": f"/{nombre}", "svm": {"name": svm}, "acls": acls}


def test_el_log_dice_que_entrada_de_la_acl_dejo_pasar_cada_share(monkeypatch, caplog):
    registros = [
        _share("its", [{"user_or_group": r"IRBBARCELONA\its", "permission": "full_control", "type": "windows"}]),
        _share("lmb", [{"user_or_group": r"IRBBARCELONA\lmb-users", "permission": "no_access", "type": "windows"}]),
        _share("ajeno", [{"user_or_group": r"IRBBARCELONA\otro-grupo", "permission": "full_control"}]),
    ]
    monkeypatch.setattr(smb.requests, "post", lambda *a, **k: _Respuesta(registros))
    caplog.set_level("DEBUG", logger="bifrost.netapp")
    shares = smb.obtener_shares_accesibles(["its", "lmb-users"], "natalia", "x", "natalia", [], False)
    assert [s["name"] for s in shares] == ["its", "lmb"]            # el comportamiento del filtro no cambia
    texto = caplog.text
    assert "netapp share its: listed (group match) host=filer12-nas1.sc.irbbarcelona.org path=/its" in texto
    assert "'permission': 'no_access'" in texto                       # se ve el permiso de la entrada que lo dejó pasar
    assert "ajeno" not in texto
