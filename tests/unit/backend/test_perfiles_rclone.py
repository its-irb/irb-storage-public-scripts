"""Perfiles de rclone en memoria y su entorno (common/perfiles_rclone.py)."""

from datetime import datetime, timedelta, timezone

import pytest

from bifrost_backend.common.perfiles_rclone import (
    AlmacenPerfiles,
    PerfilRclone,
    entorno_rclone,
    ruta_config_vacia,
    vista_diagnostico,
)

SECRETO = "secreto-que-no-debe-salir"


def _s3(nombre="minio", **cambios):
    opciones = {"type": "s3", "endpoint": "https://minio.example:9000", "region": "eu-south-2"}
    secretos = {"access_key_id": "AKIAFALSA", "secret_access_key": SECRETO, "session_token": "token.falso"}
    return PerfilRclone(nombre, cambios.get("opciones", opciones), cambios.get("secretos", secretos),
                        cambios.get("caduca"))


# ── variables ───────────────────────────────────────────────────────────────

def test_variables_en_mayusculas_con_el_prefijo_de_rclone():
    assert _s3().variables() == {
        "RCLONE_CONFIG_MINIO_TYPE": "s3",
        "RCLONE_CONFIG_MINIO_ENDPOINT": "https://minio.example:9000",
        "RCLONE_CONFIG_MINIO_REGION": "eu-south-2",
        "RCLONE_CONFIG_MINIO_ACCESS_KEY_ID": "AKIAFALSA",
        "RCLONE_CONFIG_MINIO_SECRET_ACCESS_KEY": SECRETO,
        "RCLONE_CONFIG_MINIO_SESSION_TOKEN": "token.falso",
    }


def test_el_guion_del_nombre_va_literal():
    # rclone 1.72: RCLONE_CONFIG_MINIO-ARCHIVE_TYPE define `minio-archive`; con guion bajo sería otro remoto
    assert "RCLONE_CONFIG_MINIO-ARCHIVE_TYPE" in _s3("minio-archive").variables()


def test_los_puntos_del_nombre_se_mantienen():
    nombre = "natalia-smbmount-filer1.sc.irbbarcelona.org"
    perfil = PerfilRclone(nombre, {"type": "smb"})
    assert "RCLONE_CONFIG_NATALIA-SMBMOUNT-FILER1.SC.IRBBARCELONA.ORG_TYPE" in perfil.variables()


# ── validación ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("nombre", ["", "-minio", " minio", "mi=nio", "mi\0nio", "minio:", "a/b"])
def test_nombre_no_valido(nombre):
    with pytest.raises(ValueError):
        PerfilRclone(nombre, {"type": "s3"})


def test_falta_el_tipo():
    with pytest.raises(ValueError, match="type"):
        PerfilRclone("minio", {"endpoint": "x"})


def test_un_secreto_no_puede_ir_entre_las_opciones_visibles():
    with pytest.raises(ValueError, match="visible"):
        PerfilRclone("minio", {"type": "s3", "session_token": "t"})


def test_una_opcion_normal_no_puede_ir_entre_los_secretos():
    with pytest.raises(ValueError, match="secretos"):
        PerfilRclone("minio", {"type": "s3"}, {"endpoint": "x"})


def test_las_claves_van_en_minusculas_como_en_rclone_conf():
    with pytest.raises(ValueError):
        PerfilRclone("minio", {"type": "s3", "Endpoint": "x"})


def test_un_valor_con_caracter_nulo_se_rechaza():
    # subprocess lo rechazaría más tarde con un error poco claro
    with pytest.raises(ValueError, match="nulo"):
        PerfilRclone("minio", {"type": "s3"}, {"session_token": "a\0b"})


def test_los_valores_se_guardan_como_texto():
    assert PerfilRclone("minio", {"type": "s3", "no_check_bucket": True}).opciones["no_check_bucket"] == "True"


def test_cambiar_el_diccionario_original_no_cambia_el_perfil():
    opciones = {"type": "s3"}
    perfil = PerfilRclone("minio", opciones)
    opciones["endpoint"] = "otro"
    assert "endpoint" not in perfil.opciones


def test_el_perfil_no_se_puede_modificar():
    perfil = _s3()
    with pytest.raises(TypeError):
        perfil.opciones["endpoint"] = "otro"
    with pytest.raises(TypeError):
        perfil.secretos["session_token"] = "otro"


# ── los secretos no salen ───────────────────────────────────────────────────

def test_repr_y_str_no_incluyen_secretos():
    perfil = _s3()
    for texto in (repr(perfil), str(perfil), f"{perfil}", repr([perfil])):
        assert SECRETO not in texto and "AKIAFALSA" not in texto and "token.falso" not in texto


def test_la_vista_oculta_los_secretos_y_muestra_el_resto():
    vista = _s3().vista()
    assert SECRETO not in vista and "AKIAFALSA" not in vista and "token.falso" not in vista
    assert "endpoint = https://minio.example:9000" in vista
    assert "session_token = ***" in vista


def test_la_vista_distingue_un_secreto_vacio():
    vista = _s3(secretos={"access_key_id": "A", "secret_access_key": "S", "session_token": ""}).vista()
    assert "session_token = (vacío)" in vista and "access_key_id = ***" in vista


def test_la_vista_incluye_cuando_caduca():
    perfil = _s3(caduca=datetime(2026, 12, 4, 20, 30, tzinfo=timezone.utc))
    assert "# caduca 2026-12-04 20:30 UTC" in perfil.vista()


def test_vista_diagnostico_junta_los_perfiles_sin_secretos():
    texto = vista_diagnostico([_s3("minio"), _s3("minio-archive")])
    assert "[minio]" in texto and "[minio-archive]" in texto and SECRETO not in texto


# ── caducidad ───────────────────────────────────────────────────────────────

def test_restante():
    ahora = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    assert _s3().restante(ahora) is None
    assert _s3(caduca=ahora + timedelta(hours=3)).restante(ahora) == timedelta(hours=3)
    assert _s3(caduca=ahora - timedelta(minutes=1)).restante(ahora) < timedelta(0)


# ── entorno_rclone ──────────────────────────────────────────────────────────

def test_el_entorno_conserva_lo_que_habia_y_añade_las_variables():
    entorno = entorno_rclone([_s3()], {"PATH": "/usr/bin", "HOME": "/home/x"})
    assert entorno["PATH"] == "/usr/bin" and entorno["HOME"] == "/home/x"
    assert entorno["RCLONE_CONFIG_MINIO_SESSION_TOKEN"] == "token.falso"


def test_el_entorno_por_defecto_parte_de_os_environ_sin_modificarlo(monkeypatch):
    monkeypatch.setenv("VARIABLE_DE_PRUEBA", "1")
    entorno = entorno_rclone([_s3()])
    import os
    assert entorno["VARIABLE_DE_PRUEBA"] == "1"
    assert "RCLONE_CONFIG_MINIO_TYPE" not in os.environ


def test_el_entorno_quita_las_variables_heredadas_del_mismo_remoto():
    heredado = {"RCLONE_CONFIG_MINIO_SESSION_TOKEN": "viejo", "RCLONE_CONFIG_MINIO_ACL": "private", "PATH": "/bin"}
    sin_token = _s3(secretos={"access_key_id": "A", "secret_access_key": "S"})
    entorno = entorno_rclone([sin_token], heredado)
    assert "RCLONE_CONFIG_MINIO_SESSION_TOKEN" not in entorno
    assert "RCLONE_CONFIG_MINIO_ACL" not in entorno


def test_el_entorno_no_toca_las_variables_de_otros_remotos():
    heredado = {"RCLONE_CONFIG_OTRO_TYPE": "s3", "RCLONE_CONFIG_MINIO-ARCHIVE_TYPE": "s3"}
    entorno = entorno_rclone([_s3("minio")], heredado)
    assert entorno["RCLONE_CONFIG_OTRO_TYPE"] == "s3"
    assert entorno["RCLONE_CONFIG_MINIO-ARCHIVE_TYPE"] == "s3"   # `minio-archive` no es `minio`


def test_dos_perfiles_que_solo_se_distinguen_por_mayusculas_son_un_error():
    with pytest.raises(ValueError, match="mismas variables"):
        entorno_rclone([_s3("Minio"), _s3("minio")], {})


def test_sin_perfiles_el_entorno_solo_gana_la_config_vacia():
    entorno = entorno_rclone([], {"A": "1"})
    assert entorno == {"A": "1", "RCLONE_CONFIG": ruta_config_vacia()}


# ── AlmacenPerfiles ─────────────────────────────────────────────────────────

def test_guardar_y_obtener():
    almacen = AlmacenPerfiles()
    assert almacen.obtener("minio") is None
    almacen.guardar(_s3())
    assert almacen.obtener("minio").nombre == "minio"
    assert almacen.nombres() == ["minio"]


def test_guardar_otra_vez_renueva_las_credenciales():
    almacen = AlmacenPerfiles()
    almacen.guardar(_s3())
    almacen.guardar(_s3(secretos={"access_key_id": "NUEVA", "secret_access_key": "S", "session_token": "T"}))
    assert almacen.nombres() == ["minio"]
    assert almacen.obtener("minio").secretos["access_key_id"] == "NUEVA"


def test_eliminar_y_olvidar_todo():
    almacen = AlmacenPerfiles()
    almacen.guardar(_s3("minio"))
    almacen.guardar(_s3("minio-archive"))
    almacen.eliminar("minio")
    almacen.eliminar("no-existe")   # no es un error
    assert almacen.nombres() == ["minio-archive"]
    almacen.olvidar_todo()
    assert almacen.nombres() == []


def test_el_entorno_del_almacen_puede_ser_de_algunos_perfiles():
    almacen = AlmacenPerfiles()
    almacen.guardar(_s3("minio"))
    almacen.guardar(_s3("minio-archive"))
    solo_uno = almacen.entorno(["minio"], {})
    assert "RCLONE_CONFIG_MINIO_TYPE" in solo_uno and "RCLONE_CONFIG_MINIO-ARCHIVE_TYPE" not in solo_uno
    todos = almacen.entorno(base={})
    assert "RCLONE_CONFIG_MINIO_TYPE" in todos and "RCLONE_CONFIG_MINIO-ARCHIVE_TYPE" in todos


def test_pedir_un_perfil_que_no_esta_es_un_error_y_no_un_rclone_sin_credenciales():
    with pytest.raises(KeyError):
        AlmacenPerfiles().entorno(["minio"], {})


def test_dos_almacenes_no_comparten_nada():
    # en modo web hay una sesión por usuario en el mismo proceso
    a, b = AlmacenPerfiles(), AlmacenPerfiles()
    a.guardar(_s3())
    assert b.obtener("minio") is None


def test_la_vista_del_almacen_no_incluye_secretos():
    almacen = AlmacenPerfiles()
    almacen.guardar(_s3())
    assert SECRETO not in almacen.vista() and "[minio]" in almacen.vista()


# ── rclone no lee ni escribe el rclone.conf del usuario ─────────────────────

def test_el_entorno_apunta_rclone_a_un_fichero_vacio_propio(tmp_path):
    import os
    entorno = entorno_rclone([_s3()], {"PATH": "/bin"})
    ruta = entorno["RCLONE_CONFIG"]
    assert ruta == ruta_config_vacia()
    assert os.path.getsize(ruta) == 0
    assert not str(ruta).startswith(os.path.expanduser("~/.config"))


def test_la_config_del_usuario_heredada_se_sustituye():
    entorno = entorno_rclone([_s3()], {"RCLONE_CONFIG": "/home/x/.config/rclone/rclone.conf", "rclone_config": "y"})
    assert entorno["RCLONE_CONFIG"] == ruta_config_vacia()
    assert "rclone_config" not in entorno


def test_la_ruta_es_siempre_la_misma_durante_la_ejecucion():
    assert ruta_config_vacia() == ruta_config_vacia()


def test_el_almacen_tambien_lleva_la_config_vacia():
    almacen = AlmacenPerfiles()
    almacen.guardar(_s3())
    assert almacen.entorno(base={})["RCLONE_CONFIG"] == ruta_config_vacia()
