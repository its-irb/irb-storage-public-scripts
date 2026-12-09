"""Perfiles de rclone que viven solo en memoria y llegan a rclone por variables de entorno.

Un perfil es lo que antes era una sección de `rclone.conf`: un nombre (`minio`, `<usuario>-smbmount-<host>`...) y sus
opciones. Aquí no se escribe nada en disco. `entorno_rclone` devuelve el entorno con el que hay que lanzar cada proceso
rclone (`subprocess.Popen(..., env=...)`), con una variable `RCLONE_CONFIG_<PERFIL>_<CLAVE>` por opción. Un entorno solo
lo pueden leer el dueño del proceso y root (`/proc/<pid>/environ`), al contrario que los argumentos (`/proc/<pid>/cmdline`)
o un fichero compartido.

Las opciones se separan en dos grupos para poder enseñar la configuración sin enseñar los secretos:
  - `opciones`: lo que se puede ver y registrar (tipo, endpoint, host, usuario...);
  - `secretos`: lo que nunca se muestra (claves de acceso, token de sesión, contraseña).
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType

# Opciones de rclone que son secretas, con el nombre que tienen en rclone.conf. Cualquier otra es visible.
CLAVES_SECRETAS = frozenset({"access_key_id", "secret_access_key", "session_token", "pass"})

_PREFIJO = "RCLONE_CONFIG_"
_OCULTO = "***"
_VACIO = "(vacío)"
_NOMBRE_PROHIBIDO = frozenset("=\0:/")   # '=' y NUL no caben en el nombre de una variable; ':' y '/' rompen `perfil:ruta`


_config_vacia: Path | None = None
_cerrojo_config = threading.Lock()


def ruta_config_vacia() -> str:
    """Ruta de un `rclone.conf` vacío y propio de esta ejecución de BIFROST (en una carpeta temporal privada).

    Con `RCLONE_CONFIG` apuntando aquí, rclone no lee ni escribe el `rclone.conf` del usuario: BIFROST no depende de él
    y no lo modifica (rclone añade a veces secciones con lo que detecta de un servidor, p. ej. `shell_type` en SFTP; así
    van a este fichero, que se borra al salir). El fichero del usuario no se toca ni se borra.
    """
    global _config_vacia
    with _cerrojo_config:
        if _config_vacia is None or not _config_vacia.exists():
            carpeta = Path(tempfile.mkdtemp(prefix="bifrost-rclone-"))   # permisos 0700 solo para el dueño
            atexit.register(shutil.rmtree, carpeta, ignore_errors=True)
            _config_vacia = carpeta / "rclone.conf"
            _config_vacia.touch()
        return str(_config_vacia)


def _congelar(valores: Mapping[str, object]) -> Mapping[str, str]:
    """Copia de solo lectura con todos los valores como texto: el que llama no puede cambiar el perfil después."""
    return MappingProxyType({str(clave): str(valor) for clave, valor in valores.items()})


@dataclass(frozen=True)
class PerfilRclone:
    """Un remoto de rclone definido solo con variables de entorno.

    `repr()` no incluye los secretos, así que un perfil puede ir a un log o a un traceback sin filtrarlos.
    """

    nombre: str
    opciones: Mapping[str, str]
    secretos: Mapping[str, str] = field(default_factory=dict, repr=False)
    caduca: datetime | None = None   # con zona horaria; None si no caduca o no se sabe

    def __post_init__(self) -> None:
        if not self.nombre or self.nombre[0] in "- " or _NOMBRE_PROHIBIDO & set(self.nombre):
            raise ValueError(f"nombre de perfil rclone no válido: {self.nombre!r}")
        object.__setattr__(self, "opciones", _congelar(self.opciones))
        object.__setattr__(self, "secretos", _congelar(self.secretos))
        if "type" not in self.opciones:
            raise ValueError(f"al perfil {self.nombre!r} le falta la opción 'type'")
        for clave in (*self.opciones, *self.secretos):
            if not clave or clave != clave.lower() or "=" in clave or "\0" in clave:
                raise ValueError(f"opción no válida en el perfil {self.nombre!r}: {clave!r}")
        puestas_como_visibles = CLAVES_SECRETAS & set(self.opciones)
        if puestas_como_visibles:
            raise ValueError(f"opciones secretas en el grupo visible del perfil {self.nombre!r}: "
                             f"{sorted(puestas_como_visibles)}")
        no_secretas = set(self.secretos) - CLAVES_SECRETAS
        if no_secretas:
            raise ValueError(f"opciones no secretas en el grupo de secretos del perfil {self.nombre!r}: "
                             f"{sorted(no_secretas)}")
        for valor in (self.nombre, *self.opciones.values(), *self.secretos.values()):
            if "\0" in valor:
                raise ValueError(f"el perfil {self.nombre!r} tiene un valor con un carácter nulo")

    def prefijo_variables(self) -> str:
        """Prefijo de las variables de este perfil. rclone pasa el nombre a mayúsculas y deja los guiones como están."""
        return f"{_PREFIJO}{self.nombre.upper()}_"

    def variables(self) -> dict[str, str]:
        """Las variables de entorno que definen este perfil en rclone."""
        prefijo = self.prefijo_variables()
        return {f"{prefijo}{clave.upper()}": valor for clave, valor in {**self.opciones, **self.secretos}.items()}

    def restante(self, ahora: datetime | None = None) -> timedelta | None:
        """Tiempo que queda hasta que caduque (negativo si ya caducó); None si no se sabe."""
        if self.caduca is None:
            return None
        return self.caduca - (ahora or datetime.now(timezone.utc))

    def vista(self) -> str:
        """El perfil con el aspecto de una sección de rclone.conf, con los secretos ocultos.

        Un secreto con valor sale como `***` y uno vacío como `(vacío)`: así se ve en un log si falta, sin enseñarlo.
        """
        lineas = [f"[{self.nombre}]"]
        lineas += [f"{clave} = {valor}" for clave, valor in self.opciones.items()]
        lineas += [f"{clave} = {_OCULTO if valor else _VACIO}" for clave, valor in self.secretos.items()]
        if self.caduca is not None:
            lineas.append(f"# caduca {self.caduca.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC")
        return "\n".join(lineas)


def entorno_rclone(perfiles: Iterable[PerfilRclone], base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Entorno para lanzar un proceso rclone que use `perfiles`: una copia de `base` (por defecto `os.environ`) más las
    variables de cada perfil. No modifica `os.environ`.

    Antes de añadirlas, quita del entorno heredado las variables del mismo remoto (`RCLONE_CONFIG_<PERFIL>_*`): rclone da
    prioridad a la variable sobre el fichero, pero una clave que no definamos aquí se completaría con una heredada de
    la terminal del usuario. Así el perfil es exactamente el que se ve en `vista()`.

    Además fija `RCLONE_CONFIG` a un fichero vacío propio (`ruta_config_vacia`): rclone no lee el `rclone.conf` del usuario
    y los perfiles son solo los que se pasan aquí.

    Raises:
        ValueError: dos perfiles se llaman igual salvo por las mayúsculas (rclone los confundiría).
    """
    entorno = dict(os.environ if base is None else base)
    perfiles = list(perfiles)
    vistos: dict[str, str] = {}
    for perfil in perfiles:
        previo = vistos.setdefault(perfil.nombre.upper(), perfil.nombre)
        if previo != perfil.nombre:
            raise ValueError(f"los perfiles {previo!r} y {perfil.nombre!r} dan las mismas variables en rclone")
    prefijos = tuple(perfil.prefijo_variables() for perfil in perfiles)
    for variable in [v for v in entorno if v.upper().startswith(prefijos) or v.upper() == "RCLONE_CONFIG"]:
        del entorno[variable]       # (Windows no distingue mayúsculas)
    entorno["RCLONE_CONFIG"] = ruta_config_vacia()
    for perfil in perfiles:
        entorno.update(perfil.variables())
    return entorno


def vista_diagnostico(perfiles: Iterable[PerfilRclone]) -> str:
    """La configuración de varios perfiles, sin secretos, para el log técnico."""
    return "\n\n".join(perfil.vista() for perfil in perfiles)


class AlmacenPerfiles:
    """Los perfiles de una sesión, solo en memoria.

    No es global: lo guarda quien gestiona la sesión (en modo web hay una sesión por usuario en el mismo proceso, y sus
    credenciales no deben mezclarse). Se puede usar desde varios hilos.
    """

    def __init__(self) -> None:
        self._perfiles: dict[str, PerfilRclone] = {}
        self._cerrojo = threading.Lock()

    def guardar(self, perfil: PerfilRclone) -> None:
        """Guarda el perfil, sustituyendo al que tuviera el mismo nombre (así se renuevan las credenciales)."""
        with self._cerrojo:
            self._perfiles[perfil.nombre] = perfil

    def obtener(self, nombre: str) -> PerfilRclone | None:
        with self._cerrojo:
            return self._perfiles.get(nombre)

    def eliminar(self, nombre: str) -> None:
        with self._cerrojo:
            self._perfiles.pop(nombre, None)

    def nombres(self) -> list[str]:
        with self._cerrojo:
            return list(self._perfiles)

    def olvidar_todo(self) -> None:
        """Descarta todos los perfiles (al cerrar la sesión)."""
        with self._cerrojo:
            self._perfiles.clear()

    def entorno(self, nombres: Iterable[str] | None = None, base: Mapping[str, str] | None = None, *,
                estricto: bool = True) -> dict[str, str]:
        """El entorno de rclone con los perfiles `nombres` (todos si es None).

        Un nombre que no está en el almacén es un error (KeyError): mejor que lanzar rclone sin sus credenciales. Con
        `estricto=False` se ignora (p. ej. una ruta cuyo perfil no existe: rclone dará su propio error).
        """
        with self._cerrojo:
            if nombres is None:
                elegidos = list(self._perfiles.values())
            elif estricto:
                elegidos = [self._perfiles[n] for n in nombres]
            else:
                elegidos = [self._perfiles[n] for n in nombres if n in self._perfiles]
        return entorno_rclone(elegidos, base)

    def vista(self) -> str:
        with self._cerrojo:
            return vista_diagnostico(self._perfiles.values())


# Los perfiles de esta sesión de BIFROST: uno por proceso. Es el mismo alcance que tenía `rclone.conf` (uno por usuario
# del sistema): en OOD cada sesión es un proceso propio del usuario, y en la app de escritorio solo hay un usuario.
SESION = AlmacenPerfiles()


def nombre_de_remoto(ruta: str) -> str | None:
    """El perfil de una ruta de rclone (`minio:/bucket/x` → `minio`), o None si es una ruta local (`/datos`,
    `C:\\datos`, `datos/sub:x`)."""
    nombre, dos_puntos, _ = ruta.partition(":")
    if not dos_puntos or len(nombre) <= 1 or "/" in nombre or "\\" in nombre:
        return None
    return nombre


def entorno_para(*perfiles: str | None, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Entorno para un proceso rclone que usa esos perfiles (None se ignora: una ruta local no tiene perfil).

    Solo lleva los perfiles que necesita ese proceso, no todos los de la sesión: un `rclone mount` de larga duración no
    tiene por qué tener las credenciales de otros servidores. Un perfil que no está en la sesión no se añade: rclone dirá
    que ese remoto no existe, porque ya no lee el `rclone.conf` del usuario.
    """
    return SESION.entorno([p for p in perfiles if p], base, estricto=False)
