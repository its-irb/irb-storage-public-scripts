"""Constantes compartidas por mount y transfer."""

from __future__ import annotations

import os


# El orden es el de las pantallas: las tarjetas de mount y la lista de transfer (el primero sale seleccionado).
MINIO_SERVERS = {
    "minio": {
        "IRB": {
            "profile": "minio",
            "endpoint": "https://minio.sc.irbbarcelona.org:9000",
            "extra_rclone_config": {
                "region": "eu-south-2",
            }
        }
    },
    "minio-archive": {
        "IRB": {
            "profile": "minio-archive",
            "endpoint": "https://minio-archive.sc.irbbarcelona.org:9000"
        }
    },
    "irbminio": {
        "IRB": {
            "profile": "irbminio",
            "endpoint": "http://irbminio.sc.irbbarcelona.org:9000"
        }
    },
}


DEFAULT_S3_REGION = "eu-south-2"


REPO = "its-irb/irb-storage-public-scripts"


# Versión de desarrollo: la de version.py en el repositorio (y la de reserva si no existe). CI la sobrescribe
# siempre con la real (X.Y.Z o X.Y.Z.N); con ella la app no busca actualizaciones (updates.py).
DEV_VERSION = "0.0.0.dev"

try:
    from version import __version__
except ImportError:
    __version__ = DEV_VERSION


EMOJI_FONT_FILENAME = "NotoColorEmoji-noflags.ttf"


# LDAP del IRB (eDirectory), siempre por LDAPS: la conexión se monta en common/ldap_server.py.
LDAP_HOST = "irbedir3.sc.irbbarcelona.org"
LDAP_PORT = 636
# Nombre que figura en el certificado del servidor (solo CN=irbedir3, sin el dominio). ldap3 lo acepta como válido
# aunque se conecte por el nombre completo. Sobra cuando ITS reemita el certificado con el FQDN en el SAN.
LDAP_CERT_NAME = "irbedir3"


LDAP_BASE_DN = "o=irbbarcelona"


# Duración (en días) de las credenciales STS al pedirlas en el equipo del usuario. 7 es el máximo de MinIO. En Open
# OnDemand dura lo que le queda al job (common/duracion_sts.py).
STS_DURACION_DIAS = 7
# Margen (en días) con el que se lanza una copia, un check o un montaje: un rclone en marcha no puede recibir credenciales
# nuevas y muere cuando caducan las suyas, así que con menos margen se piden de nuevo (con la contraseña) antes de lanzar.
STS_MARGEN_DIAS = 3
# Margen (en días) para montar un servidor. Menor que el de las copias a propósito (decisión del 9-dic): renovar pide la
# contraseña y montar es lo más frecuente. Un montaje lanzado con poco margen muere al caducar sus credenciales: la tarjeta
# del servidor muestra cuándo y se puede remontar.
STS_MARGEN_MONTAJE_DIAS = 1


# Máquinas sin acceso a LDAP pero con acceso a MinIO (ej. IVIS).
# Setear BIFROST_NO_LDAP=1 como variable de sistema para saltarse la validación LDAP.
NO_LDAP = os.environ.get("BIFROST_NO_LDAP") == "1"
