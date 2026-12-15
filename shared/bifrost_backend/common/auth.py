"""Autenticación STS (MinIO), credenciales rclone y validación LDAP."""

from __future__ import annotations

import logging
import jwt
import requests
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ldap3 import Connection, SIMPLE, SUBTREE
from ldap3.core.exceptions import LDAPCommunicationError
from ldap3.utils.conv import escape_filter_chars
from xml.etree import ElementTree as etree

from .constants import LDAP_BASE_DN, MINIO_SERVERS, STS_MARGEN_DIAS
from .duracion_sts import duracion_sts_segundos, en_un_job
from .ldap_server import es_error_tls, ldap_server
from .perfiles_rclone import SESION, PerfilRclone
from .secreto import Contrasena, revelar

log = logging.getLogger("bifrost.auth")

LDAP_TIMEOUT = 10  # segundos: conexión y respuesta
_LOGGED_BODY = 300  # caracteres de una respuesta inesperada de MinIO que van al log técnico (en una línea)


def get_credentials(endpoint: str, username: str, password: str | Contrasena, durationseconds: int = 86400,
                    timeout: float = 30) -> dict | None:
    """
    Obtiene credenciales STS temporales desde MinIO vía LDAP.

    Returns:
        Dict con AccessKeyId, SecretAccessKey, SessionToken o None si falla.
    """
    payload = {
        "Action": "AssumeRoleWithLDAPIdentity",
        "LDAPUsername": username,
        "LDAPPassword": revelar(password),
        "DurationSeconds": durationseconds,
        "Version": "2011-06-15",
    }
    r = requests.post(endpoint, data=payload, timeout=timeout)
    ns = {"ns": "https://sts.amazonaws.com/doc/2011-06-15/"}
    try:
        root = etree.fromstring(r.content)
    except etree.ParseError:
        root = etree.Element("not-xml")      # sin XML: no hay ni credenciales ni error de STS
    et = root.find("ns:AssumeRoleWithLDAPIdentityResult/ns:Credentials", ns)
    if et is not None:
        log.debug("sts: credentials obtained (http %s)", r.status_code)
        return {el.tag.rpartition("}")[2]: el.text for el in et}

    err = root.find(".//ns:Error", ns)
    if err is not None:
        log.warning("sts: request failed: http=%s code=%s message=%s request_id=%s", r.status_code,
                    err.findtext("ns:Code", namespaces=ns), err.findtext("ns:Message", namespaces=ns),
                    root.findtext(".//ns:RequestId", namespaces=ns) or "-")
    else:                                   # ni credenciales ni un error de STS (p. ej. la página de un proxy)
        log.warning("sts: unexpected response: http=%s body=%s", r.status_code,
                    " ".join(r.text.split())[:_LOGGED_BODY])
    return None


def _datos_del_token(token: str) -> tuple[str | None, datetime | None]:
    """Usuario y caducidad de un session_token STS (un JWT, sin verificar su firma: solo se lee).

    Raises:
        Exception: el token no es un JWT que se pueda leer.
    """
    payload = jwt.decode(token, options={"verify_signature": False})
    exp = payload.get("exp")
    return (payload.get("ldapUsername") or payload.get("sub"),
            datetime.fromtimestamp(exp, tz=timezone.utc) if exp else None)


def guardar_credenciales_minio(
    aws_access_key_id: str,
    aws_secret_access_key: str,
    aws_session_token: str,
    endpoint: str,
    profilename: str = "minio-gordo",
    extra_config: dict | None = None,
) -> None:
    """Guarda en memoria el perfil S3/MinIO con las credenciales STS. No escribe nada en disco: rclone las recibe por
    variables de entorno (`perfiles_rclone.entorno_para`). Sustituye al perfil anterior del mismo nombre."""
    try:
        caduca = _datos_del_token(aws_session_token)[1]
    except Exception:
        caduca = None
    opciones = {
        "type":     "s3",
        "provider": "Minio",
        "acl":      "bucket-owner-full-control",
        "env_auth": "false",
        "endpoint": endpoint,
        # No comprobar ni crear el bucket antes de escribir: los buckets los crea ITS y los usuarios no tienen
        # permiso para crearlos.
        "no_check_bucket": "true",
    }
    opciones.update({key: str(value) for key, value in (extra_config or {}).items()})
    perfil = PerfilRclone(
        profilename, opciones,
        {"access_key_id": aws_access_key_id, "secret_access_key": aws_secret_access_key,
         "session_token": aws_session_token},
        caduca,
    )
    SESION.guardar(perfil)
    log.debug("credentials: profile kept in memory (not written to disk)\n%s", perfil.vista())


def tiempo_texto(restante: timedelta) -> str:
    """"6d 23h", "5h 20min", "12min": lo que queda, en la unidad que importa (en horas y minutos si es menos de un día)."""
    total = max(int(restante.total_seconds()), 0)
    dias, resto = divmod(total, 86400)
    horas, minutos = resto // 3600, resto % 3600 // 60
    if dias:
        return f"{dias}d {horas}h"
    if horas:
        return f"{horas}h {minutos}min" if minutos else f"{horas}h"
    return f"{max(minutos, 1)}min"


def caducidad_de_credenciales(perfil: str) -> datetime | None:
    """Cuándo caducan las credenciales que hay ahora en memoria para `perfil` (None: no hay o no se sabe). Una operación la
    guarda al lanzarse: un rclone en marcha se queda con las suyas aunque luego se renueven."""
    p = SESION.obtener(perfil)
    return p.caduca if p else None


@dataclass(frozen=True)
class SessionInfo:
    """Usuario y tiempo restante del session_token STS guardado en un perfil rclone."""
    usuario: str | None = None
    remaining: timedelta | None = None   # None si el JWT no se pudo leer o no trae 'exp'

    @property
    def expired(self) -> bool:
        return self.remaining is not None and self.remaining <= timedelta(0)

    def needs_renewal(self, usuario: str, threshold_days: int) -> bool:
        """True si el token es de otro usuario, no se puede leer o caduca en <= threshold_days."""
        return (
            self.usuario != usuario
            or self.remaining is None
            or self.remaining <= timedelta(days=threshold_days)
        )

    def remaining_text(self) -> str:
        if self.remaining is None:
            return "unknown"
        if self.expired:
            return "expired"
        return tiempo_texto(self.remaining)


def get_session_info(profile_name: str) -> SessionInfo | None:
    """
    Lee el session_token del perfil guardado en memoria y lo decodifica una sola vez.

    Returns:
        None si el perfil no existe / no tiene token (= no hay credenciales en esta sesión).
        SessionInfo con usuario y remaining a None si el token existe pero no se puede leer.
    """
    perfil = SESION.obtener(profile_name)
    token = perfil.secretos.get("session_token", "") if perfil else ""
    if not token:
        log.debug("credentials: no session token for profile %s", profile_name)
        return None

    try:
        usuario, caduca = _datos_del_token(token)
    except Exception as e:
        log.warning("credentials: could not decode the session token of profile %s: %s", profile_name, e)
        return SessionInfo()

    remaining = caduca - datetime.now(timezone.utc) if caduca else None
    return SessionInfo(usuario=usuario, remaining=remaining)


def hay_que_renovar_credenciales(perfil: str, usuario: str, umbral_dias: float | None = None) -> bool:
    """True si hay que pedir a MinIO credenciales nuevas para `perfil`: no hay token, es de otro usuario, no se puede
    leer o caduca en `umbral_dias` o menos (por defecto `STS_MARGEN_DIAS`). Deja la decisión en el log técnico.

    En Open OnDemand el margen es cero: las credenciales duran lo que el job (puede ser menos que el margen) y
    renovarlas no las alarga, así que solo se piden de nuevo si ya han caducado o no son de este usuario."""
    if en_un_job():
        umbral_dias = 0
    elif umbral_dias is None:
        umbral_dias = STS_MARGEN_DIAS
    info = get_session_info(perfil)
    if info is None:
        log.info("credentials: profile=%s no token → renewal needed", perfil)
        return True
    renew = info.needs_renewal(usuario, umbral_dias)
    log.info("credentials: profile=%s token_user=%s login_user=%s expiry=%s → %s", perfil, info.usuario, usuario,
             info.remaining_text(), "renewal needed" if renew else "valid")
    return renew


def renovar_perfil(perfil: str, endpoint: str, usuario: str, contrasena: str | Contrasena,
                   extra_config: dict | None = None, segundos: int | None = None, timeout: float = 30) -> str:
    """Pide credenciales STS de un servidor y las guarda en memoria (sustituyen a las que hubiera). `segundos` por
    defecto es la duración normal (7 días; en Open OnDemand, lo que queda del job). `timeout`: lo que se espera a
    MinIO, en segundos.

    Returns:
        "ok", o el motivo del fallo: "denied" (MinIO no las dio: usuario o contraseña que no valen para ese servidor),
        "unreachable" (no se llega a él) o "error".
    """
    segundos = duracion_sts_segundos() if segundos is None else segundos
    try:
        creds = get_credentials(endpoint, usuario, contrasena, segundos, timeout)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        log.warning("credentials: profile=%s unreachable: %s", perfil, type(e).__name__)
        return "unreachable"
    except Exception:
        log.exception("credentials: profile=%s request failed", perfil)
        return "error"
    if creds is None:
        return "denied"
    guardar_credenciales_minio(creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"],
                               endpoint, perfil, extra_config)
    return "ok"


def _pedir_y_guardar(servidor: str, usuario: str, contrasena: str | Contrasena, segundos: int,
                     timeout: float = 30) -> str:
    irb = MINIO_SERVERS[servidor]["IRB"]
    return renovar_perfil(irb["profile"], irb["endpoint"], usuario, contrasena, irb.get("extra_rclone_config"), segundos,
                          timeout)


def descartar_credenciales_de_otro_usuario(usuario: str) -> bool:
    """Si lo que hay en memoria pertenece a otra persona (o no se sabe de quién es), lo descarta todo. Devuelve True si
    descartó algo.

    Se decide por el dueño de los tokens y no por el estado de la pantalla: sin esto, una cuenta que entra sin pasar por
    "Back to login" (cerrando la pestaña, o dos pestañas) y a la que un servidor le rechaza la contraseña se quedaría
    con las credenciales de la cuenta anterior en ese servidor, y rclone las usaría."""
    for nombre in SESION.nombres():
        perfil = SESION.obtener(nombre)
        token = perfil.secretos.get("session_token") if perfil else ""
        if not token:
            continue
        try:
            dueno = _datos_del_token(token)[0]
        except Exception:
            dueno = None
        if dueno != usuario:
            log.info("credentials: those in memory belong to another user; discarding all before the login of %s",
                     usuario)
            SESION.olvidar_todo()
            return True
    return False


def renovar_credenciales_de_todos(usuario: str, contrasena: str | Contrasena, dias: float | None = None,
                                  on_progreso=None, timeout: float = 30) -> dict[str, str]:
    """Pide credenciales STS de **todos** los servidores MinIO con la misma contraseña (al entrar, para poder soltarla
    enseguida). Un servidor que falla no impide los demás: queda sin credenciales y se le pedirán (con la contraseña) la
    primera vez que se use.

    `on_progreso(servidor, resultado)`, si se da, se llama desde el hilo de cada servidor en cuanto este termina (para ir
    mostrando el avance); si falla, no afecta a la renovación. `timeout`: lo que se espera a cada servidor.

    Returns:
        {servidor: "ok" | "denied" | "unreachable" | "error"}
    """
    descartar_credenciales_de_otro_usuario(usuario)
    segundos = duracion_sts_segundos() if dias is None else duracion_sts_segundos(dias)
    servidores = list(MINIO_SERVERS)
    def _uno(servidor: str) -> str:
        resultado = _pedir_y_guardar(servidor, usuario, contrasena, segundos, timeout)
        if on_progreso:
            try:
                on_progreso(servidor, resultado)
            except Exception:
                log.exception("credentials: the progress callback failed")
        return resultado

    with ThreadPoolExecutor(max_workers=len(servidores)) as pool:
        resultados = list(pool.map(_uno, servidores))
    por_servidor = dict(zip(servidores, resultados))
    log.info("credentials: requested for all servers (%d s): %s", segundos,
             ", ".join(f"{s}={r}" for s, r in por_servidor.items()))
    return por_servidor


def validar_credenciales_ldap(credenciales_ldap: dict | None) -> tuple[bool, str | None]:
    """
    Valida credenciales LDAP mediante un bind autenticado, por LDAPS (ver common/ldap_server.py).

    Returns:
        (True, None) si son correctas. Si no, (False, motivo) con motivo en:
          "invalid"          sin credenciales
          "user_not_found"   el usuario no existe en LDAP
          "invalid_password" el usuario existe pero la contraseña no es correcta
          "vpn"              no se resuelve el servidor (sin red del IRB / VPN)
          "tls"              el certificado del servidor no se pudo verificar (la contraseña no se llega a enviar)
          "network"          otro fallo de comunicación (timeout, conexión rechazada)
          "error"            cualquier otra excepción
    """
    if not credenciales_ldap:
        return False, "invalid"
    usuario  = credenciales_ldap["usuario"]
    password = revelar(credenciales_ldap["password"])
    server = ldap_server(LDAP_TIMEOUT)
    try:
        conn = Connection(server, auto_bind=True, receive_timeout=LDAP_TIMEOUT)
        conn.search(LDAP_BASE_DN, f"(cn={escape_filter_chars(usuario)})", SUBTREE, attributes=["dn"])
        if not conn.entries:
            log.debug("ldap: user %s not found", usuario)
            return False, "user_not_found"
        user_dn = conn.entries[0].entry_dn
        log.debug("ldap: user found dn=%s", user_dn)
        conn_auth = Connection(server, user=user_dn, password=password,
                               authentication=SIMPLE, receive_timeout=LDAP_TIMEOUT)
        if conn_auth.bind():
            conn_auth.unbind()
            conn.unbind()
            return True, None
        return False, "invalid_password"
    except LDAPCommunicationError as e:
        log.warning("ldap: communication error: %s", e)
        if "invalid server address" in str(e).lower():
            return False, "vpn"
        if es_error_tls(e):
            return False, "tls"
        return False, "network"
    except Exception:
        log.exception("ldap: validation failed")
        return False, "error"
