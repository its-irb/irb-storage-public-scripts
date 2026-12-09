"""La contraseña envuelta no sale por accidente (common/secreto.py)."""

import copy
import logging
import pickle

import pytest

from bifrost_backend.common.secreto import Contrasena, revelar

CLAVE = "clave-falsa-que-no-debe-salir"


def test_repr_str_y_formato_no_la_enseñan():
    c = Contrasena(CLAVE)
    for texto in (repr(c), str(c), f"{c}", f"{c!r}", "%s" % c, "{}".format(c), repr([c]), repr({"password": c})):
        assert CLAVE not in texto


def test_un_log_o_una_excepcion_con_la_contraseña_no_la_filtran(caplog):
    c = Contrasena(CLAVE)
    caplog.set_level("DEBUG")
    logging.getLogger("prueba").warning("credenciales %s %r", c, {"usuario": "u", "password": c})
    try:
        raise ValueError(f"fallo con {c}")
    except ValueError as e:
        assert CLAVE not in str(e)
    assert CLAVE not in caplog.text


def test_revelar_da_el_texto_y_acepta_texto_normal():
    assert Contrasena(CLAVE).revelar() == CLAVE
    assert revelar(Contrasena(CLAVE)) == CLAVE
    assert revelar("texto") == "texto"


def test_vacia_es_falsa_y_con_valor_es_verdadera():
    assert not Contrasena("") and Contrasena("x")


def test_no_se_modifica_ni_se_serializa():
    c = Contrasena(CLAVE)
    with pytest.raises(AttributeError):
        c._valor = "otra"
    with pytest.raises(TypeError):
        pickle.dumps(c)
    assert copy.copy(c) is c and copy.deepcopy(c) is c
