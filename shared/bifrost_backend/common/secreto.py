"""La contraseña del usuario, envuelta para que no salga por accidente en un log, un traceback o un `repr`.

`Contrasena` no es un `str`: imprimirla, formatearla o ponerla en una excepción da `<contraseña oculta>`. Quien la
necesita de verdad (el bind de LDAP, la petición STS, la de NetApp) llama a `revelar()` en ese punto. No borra nada de
la memoria (Python no puede), pero acota dónde está el texto: en un solo sitio y solo mientras hace falta.
"""

from __future__ import annotations

_OCULTA = "<contraseña oculta>"


class Contrasena:
    """Texto secreto que no se deja ver con `repr`, `str` ni f-strings."""

    __slots__ = ("_valor",)

    def __init__(self, valor: str) -> None:
        object.__setattr__(self, "_valor", valor)

    def revelar(self) -> str:
        return self._valor

    def __setattr__(self, nombre, valor):
        raise AttributeError("una Contrasena no se modifica")

    def __repr__(self) -> str:
        return _OCULTA

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return _OCULTA

    def __bool__(self) -> bool:
        return bool(self._valor)

    def __reduce__(self):
        raise TypeError("una Contrasena no se serializa")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


def revelar(valor: str | Contrasena) -> str:
    """El texto de una contraseña, sea una `Contrasena` o un `str` (los scripts y los tests pasan texto)."""
    return valor.revelar() if isinstance(valor, Contrasena) else valor
