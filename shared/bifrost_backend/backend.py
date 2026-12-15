"""Fachada de compatibilidad: reexporta la API del backend dividido en módulos.

Las apps y el frontend siguen usando ``backend.X``; el código vive en
``common/``, ``mount/`` y ``transfer/``.
"""

from __future__ import annotations

from .common.constants import (
    MINIO_SERVERS,
    DEFAULT_S3_REGION,
    REPO,
    __version__,
    EMOJI_FONT_FILENAME,
    LDAP_HOST,
    LDAP_BASE_DN,
)
from .common.rclone import (
    get_rclone_executable,
    rclone_lsd,
)
from .common.auth import (
    get_credentials,
    guardar_credenciales_minio,
    get_session_info,
    hay_que_renovar_credenciales,
    renovar_credenciales_de_todos,
    renovar_perfil,
    descartar_credenciales_de_otro_usuario,
    caducidad_de_credenciales,
    tiempo_texto,
    validar_credenciales_ldap,
)
from .common.duracion_sts import duracion_sts_segundos, en_un_job, segundos_restantes_del_job
from .common.secreto import Contrasena, revelar
from .common.perfiles_rclone import SESION as _SESION


def olvidar_credenciales() -> None:
    """Descarta las credenciales y perfiles de rclone guardados en memoria (al entrar otro usuario)."""
    _SESION.olvidar_todo()

from .common.updates import (
    check_update_version,
    should_check_for_updates,
    get_update_file_suffix,
    download_new_binary,
    build_windows_update_script,
    extract_windows_installer,
    get_emoji_font_asset_path,
)
from .common.ui_helpers import (
    ui_call,
    safe_thread,
)
from .common.logs import (
    setup_logging,
    report_path,
    write_report,
    open_in_file_browser,
    export_logs_zip,
    EXPORTED_SESSIONS,
)
from .common.proceso_seguro import proteger_proceso
from .common.rclone_output import (
    MAX_CURRENT,
    short_name,
    human_size,
    issue_for_exception,
    UNEXPECTED,
    UNMOUNT_FAILED,
    INVALID_CREDENTIALS,
)
from .common.shutdown import (
    register_shutdown,
    request_shutdown,
    install_signal_handlers,
)
from .common.rclone_mount import (
    MountError,
    is_mounted,
    obtener_letra_unidad_disponible,
)
from .mount.s3_mount import (
    mount_expiry,
    BucketMountsBusyError,
    active_mount_point,
    mount_profile,
    unmount_profile,
    desmontar_todos_los_mounts_s3,
)
from .mount.preflight import (
    WinFspMissingError,
    install_winfsp_windows,
)
from .transfer.rclone_ops import (
    rclone_lsjson,
    rclone_list_files_only,
    list_prefix_folders,
    obtener_num_cpus,
    traducir_ruta_a_remote,
)
from .transfer.ldap_groups import (
    get_ldap_groups,
)
from .transfer.s3_tags import (
    get_s3_client_from_profile,
    read_object_tags,
    apply_tags_to_prefix,
    apply_tags_to_keys,
    TagRun,
    apply_tags_to_object,
    get_bucket_tags,
    construir_tag_string,
)
from .transfer.smb import (
    EXCEPCION_FILERS,
    construir_credenciales_smb,
    ProxyError,
    obtener_shares_accesibles,
    nombre_perfil_smb,
    perfil_smb,
    registrar_perfiles_smb,
    filtrar_shares_con_acceso,
    comprobar_acceso_share,
    generar_punto_montaje,
    montar_share_rclone,
    desmontar_todos_los_shares,
    montar_shares_seleccionados,
    construir_recursos_cifs_dict,
)
from .transfer.sftp import (
    perfil_sftp,
    registrar_perfil_sftp,
    olvidar_perfil_sftp,
    generar_nombre_perfil_sftp,
    validar_conexion_sftp,
)
from .transfer.copy_check import (
    ejecutar_rclone_copy,
    ejecutar_rclone_check,
    flags_no_permitidos,
    es_directorio_rclone,
    traducir_a_ruta_local_montada,
    preparar_origen_para_check,
)
