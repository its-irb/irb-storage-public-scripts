# Backend compartido — `shared/`

## Layout y empaquetado

```text
shared/
  pyproject.toml          # Paquete bifrost-shared (hatchling)
  bifrost_backend/
    __init__.py           # Desactiva el aviso InsecureRequestWarning de urllib3 (verify=False hacia MinIO)
    backend.py            # Fachada: reexporta la API pública (backend.X)
    common/               # auth, constants, rclone, perfiles_rclone, secreto, proceso_seguro, duracion_sts, ldap_server, ui_helpers, updates…
    mount/                # preflight (WinFsp/FUSE), mount_points, processes, legacy, s3_mount
    transfer/             # copy_check, ldap_groups, rclone_ops, s3_tags, sftp, smb
  bifrost_frontend/
    __init__.py
    frontend.py           # Fachada: reexporta theme, components y views
    theme.py              # Paleta C_*, fuentes, apply_theme
    components.py         # Botones, nav_bar, tarjetas/etiquetas, diálogos (open_dialog, show_dialog, show_issue, show_confirm), ErrorBanner, build_header
    views/                # update, login, entrada, minio, credentials, margen, password_dialog, renew_dialog (vistas y diálogos comunes)
  linux-assets-downloader.sh
  macos-assets-downloader.sh
  macos-rclone-downloader.sh
  windows-assets-downloader.sh
```

`pyproject.toml` declara los dos paquetes (los subpaquetes se incluyen solos):

```toml
[tool.hatch.build.targets.wheel]
packages = ["bifrost_backend", "bifrost_frontend"]
```

Se distribuye como un único wheel `bifrost-shared` que cada app referencia en
su `pyproject.toml` vía `bifrost-shared @ file:///__BUILDPATH__/shared`;
`__BUILDPATH__` lo reescribe el script de build (CI, `build-windows.ps1` o
`build-macos.sh`) a la ruta real del paquete compartido.

## `bifrost_backend` — organización

El backend está dividido en módulos por área. `backend.py` es una fachada de
compatibilidad que reexporta la API pública, de modo que las apps siguen
llamando a `backend.X` (`from bifrost_backend import backend`).

| Módulo | Funciones clave |
|---|---|
| `common/auth.py` — STS, credenciales en memoria, LDAP | `get_credentials(endpoint, username, password, durationseconds=86400, timeout=30)` → dict de credenciales temporales (la contraseña puede ser un `str` o una `Contrasena`); `guardar_credenciales_minio(...)` (guarda el perfil de MinIO en memoria, en `SESION`); `renovar_perfil(perfil, endpoint, usuario, contrasena, extra_config=None, segundos=None, timeout=30)` → `"ok"`, `"denied"`, `"unreachable"` o `"error"`; `renovar_credenciales_de_todos(usuario, contrasena, dias=None, on_progreso=None, timeout=30)` → `{servidor: resultado}` (todos los servidores a la vez; `on_progreso(servidor, resultado)` avisa según acaba cada uno); `descartar_credenciales_de_otro_usuario(usuario)`; `hay_que_renovar_credenciales(perfil, usuario, umbral_dias=None)`; `get_session_info(perfil)` → `SessionInfo`; `caducidad_de_credenciales(perfil)`; `tiempo_texto(restante)`; `validar_credenciales_ldap()`. |
| `common/constants.py` | `MINIO_SERVERS` (su orden es el de las pantallas: las tarjetas de mount y la lista de servidores de transfer, donde el primero sale seleccionado: `minio`, `minio-archive`, `irbminio`), `DEFAULT_S3_REGION`, `REPO`, `__version__`, `EMOJI_FONT_FILENAME`, `LDAP_HOST`, `LDAP_PORT` (636), `LDAP_CERT_NAME` (`irbedir3`), `LDAP_BASE_DN`, `STS_DURACION_DIAS` (7), `STS_MARGEN_DIAS` (3), `STS_MARGEN_MONTAJE_DIAS` (1), `NO_LDAP` (`BIFROST_NO_LDAP=1`). `STS_RENEWAL_THRESHOLD_DAYS`, `STS_AUTO_RENEWAL_DAYS` y `LDAP_SERVER_URL` ya no existen. |
| `common/rclone.py` — resolución de rclone | `get_rclone_executable()` — resuelve el binario en (1) `FLET_ASSETS_DIR/bin/` (apps empaquetadas y `flet run`), (2) `app_assets_dir()/bin/` (desarrollo con `python src/main.py`, también en modo web), (3) PATH (modo web/clúster); si no lo encuentra lanza `EnvironmentError`. `app_assets_dir()` — la carpeta `src/assets/` de la app en ejecución, junto al fichero del módulo `config` (None si `config` no tiene fichero, como en los tests). No se calcula subiendo carpetas desde `shared/`: con `bifrost-shared` instalado en el venv, `shared/` está en `site-packages` y esa ruta no existe (por eso `python src/main.py --web` no encontraba rclone). `common/updates.get_emoji_font_asset_path()` la usa también para la fuente de emojis. `obscurecer(password)` (`rclone obscure -`: la contraseña entra por la entrada estándar y no como argumento, que cualquier usuario del equipo puede leer con `ps` o `/proc/<pid>/cmdline`, y el mensaje de un `CalledProcessError` lo incluiría), `rclone_lsd()` (solo carpetas — S3 destino), `_subprocess_kwargs()`. |
| `common/perfiles_rclone.py` — perfiles de rclone solo en memoria | `PerfilRclone(nombre, opciones, secretos, caduca)` (inmutable; su `repr()` y `vista()` ocultan los secretos; valida el nombre y que cada clave esté en el grupo que le toca: `CLAVES_SECRETAS` = `access_key_id`, `secret_access_key`, `session_token`, `pass`), `entorno_rclone(perfiles, base=None)` (una variable `RCLONE_CONFIG_<PERFIL>_<CLAVE>` por opción), `AlmacenPerfiles` (`guardar`, `obtener`, `eliminar`, `nombres`, `olvidar_todo`, `entorno`, `vista`; con cerrojo, usable desde varios hilos), `SESION` (el almacén de la sesión: uno por proceso), `nombre_de_remoto(ruta)`, `entorno_para(*perfiles)` (el entorno para un proceso rclone, solo con los perfiles que usa). Ver «Credenciales y secretos en memoria». |
| `common/secreto.py` — contraseña envuelta | `Contrasena` (no se deja ver con `repr`, `str` ni f-strings, ni serializar ni modificar) y `revelar(valor)` (el texto, sea `Contrasena` o `str`). El texto se pide solo donde hace falta de verdad (el bind de LDAP, la petición STS, la de NetApp). |
| `common/proceso_seguro.py` — memoria del proceso | `proteger_proceso(log_file=None)`, una vez por proceso y tras `setup_logging`: `desactivar_volcados()` (`RLIMIT_CORE` a 0, blando y duro; no existe en Windows) y `activar_traza_de_caida()` (`faulthandler`: tras un fallo grave deja en el log la función y la línea, solo texto). Lo llaman los dos `main.py`. |
| `common/duracion_sts.py` — duración de las credenciales | `duracion_sts_segundos(dias=STS_DURACION_DIAS)`, `en_un_job()`, `segundos_restantes_del_job()` (`squeue -h -j $SLURM_JOB_ID -o %L`), `parsear_tiempo_squeue()`. Ver «Credenciales y secretos en memoria». |
| `common/ldap_server.py` — LDAPS | `ldap_server(timeout)` → `Server` de `ldap3` por LDAPS con `ssl.CERT_REQUIRED` contra la CA del IRB (`IRB_CA_PEM`) y el nombre `LDAP_CERT_NAME`; `es_error_tls(error)`. Lo comparten el login (`auth.py`) y `transfer/ldap_groups.py`. |
| `common/updates.py` — autoupdate | `_parse_version()`, `check_update_version()`, `should_check_for_updates()`, `get_update_file_suffix()`, `download_new_binary()`, `extract_windows_installer()`, `build_windows_update_script()`, `get_emoji_font_asset_path()`. |
| `common/ui_helpers.py` — Flet ⇄ threading | `ui_call(page, fn)`, `safe_thread(page, target)`. |
| `common/logs.py` — log técnico, informes y exportación | `setup_logging()`, `log_dir()`, `report_path()`, `write_report()`, `rclone_log_path()`, `open_in_file_browser()`, `export_logs_zip(sessions=EXPORTED_SESSIONS)` → ruta del zip, en `~/Downloads` (0600) con los logs de las 5 últimas sesiones y los informes de copy, check y Tag Manager de esas sesiones. |
| `common/shutdown.py` — cierre ordenado | `register_shutdown(cleanup, *, server_managed=False)`: se llama una vez, al importar la app y desde el hilo principal (el único donde se pueden instalar manejadores de señal). Ejecuta `cleanup` **una sola vez por proceso**, llegue el cierre por donde llegue: salida normal (`atexit`), una señal (SIGTERM de Slurm/Open OnDemand o de DCV, Ctrl+C) o el cierre de la ventana (`request_shutdown("window")`, desde `install_window_close`). Limpia en el propio manejador de la señal y no confía en `atexit`, porque en la app empaquetada Flet sustituye `sys.exit` y `atexit` no llega a ejecutarse. `install_signal_handlers()`: `main()` la vuelve a llamar porque `ft.run()` instala al arrancar sus propios manejadores, que no cierran la app y hacen que la segunda señal la mate sin limpiar. `server_managed=True` es para producción en Open OnDemand, donde Hypercorn ejecuta la app en un proceso hijo y el padre decide el cierre: el hijo deja SIGINT al padre, y con SIGTERM (un `scancel`, Delete en Open OnDemand) solo limpia, sin salir, para no cortar a medias el cierre ordenado del padre. `request_shutdown(reason)` deja `APP shutdown requested (reason=…)` en el log. |
| `common/rclone_output.py` — errores para el usuario y salida de rclone | `UserIssue(code, num, title, message, hint, web_hint, tags_hint)`: `num` es el tipo en el código que ve el usuario (tabla en [operations.md](operations.md#logs)); `hint_for(is_web, screen)`; `reference(screen)` → `MNT101-1103-141526`. Catálogo, `classify()`, `error_text()`, `error_key()`, `issue_for_exception()`. `RunSummary` (copy y check): `finish()` fija `ref` si la operación acaba con errores (`error_issue()`), que va en la primera línea de `final_lines()` y en `log_line()`. |
| `mount/preflight.py` — checks de FS userland | `fuse_env()` → entorno de `rclone mount` con el controlador de carpetas del sistema (ruta de fuse-t en `CGOFUSE_LIBFUSE_PATH` en macOS); lanza `WinFspMissingError` en Windows sin WinFsp y `MountError` (`FUSE_MISSING_MACOS` / `FUSE_MISSING_LINUX`) en los demás. `WinFspMissingError`, `_check_winfsp_windows()`, `install_winfsp_windows(on_progress)`, `_get_fuse_macos()`, `_macos_app_bundle_frameworks()`, `_check_fuse_linux()`. |
| `common/rclone_mount.py` — lanzar y comprobar montajes | `mount_and_wait(comando, carpeta, log_path, env=, timeout=30)` → `Popen`: lanza `rclone mount` con un log temporal de solo errores en JSON (`--use-json-log --log-level ERROR`, máx. 10 MB + 1) y solo lo da por bueno si la carpeta se puede listar (rclone monta al instante aunque falle la conexión o las credenciales; la lectura de prueba va en otro hilo porque puede tardar minutos). Si falla → `MountError(issue)` con la causa leída del log de rclone, cuyos errores pasan al log técnico. `drain_rclone_log(log, etiqueta)`: pasa los errores del fichero al log técnico (`bifrost.rclone`, cada texto una vez, sin nombres de ficheros, hasta 100) y lo borra; lo usan el fallo de un montaje y todos los desmontajes. Si la carpeta ya está montada no lanza nada (`MOUNT_BUSY`): la comprobación vería ese montaje y no el nuevo. `is_mounted(carpeta)`, `stop_process(proc)`, `obtener_letra_unidad_disponible()` (primera letra de unidad libre de Windows desde `D:`; `None` en los demás). Lo usan los montajes de MinIO y de la NetApp. |
| `mount/mount_points.py` — la carpeta de montaje | `mount_base()` (`~/rclone-mounts`; `C:/rclone-mounts` en Windows, que solo usaban los montajes por bucket de la versión anterior), `profile_folder(perfil)` (macOS/Linux: `<base>/<perfil>`, donde se monta un servidor entero), `normalized(ruta)` (una sola forma de escribir una ruta para compararla: minúsculas y `\` en Windows), `prepare_mount_point()` (macOS/Linux) → `True` si ya está montada y responde; si no, fuerza el desmontaje de un montaje FUSE colgado y crea la carpeta, `is_stale(ruta)`, `wait_unmounted(ruta, segundos)`, `force_unmount(ruta)` (`fusermount -u -z` / `umount -l` en Linux, `umount -f` / `diskutil unmount force` en macOS, nada en Windows). |
| `mount/processes.py` — procesos `rclone mount` | `rclone_mount_processes()` → `[(pid, línea de comandos)]` de los `rclone mount` en marcha (nunca las copias): `ps` en macOS/Linux y `Get-CimInstance` de PowerShell en Windows (línea normalizada como `normalized`; sin probar en Windows). `parse_mount_processes(salida, windows=)` es la parte pura del análisis, con tests en `tests/unit/backend/test_processes.py`. `pids_serving(carpeta, processes=None)` (la carpeta o letra como argumento completo: `…/bkt` no es `…/bkt2`; `processes` reutiliza un listado, que en Windows es lento), `server_mount_pids(perfil)` (los `rclone mount <perfil>: …` de un servidor entero, esté donde esté; no `<perfil>:<bucket>`, ni `minio-archive` para `minio`), `drive_letter_in(línea, perfil)` (Windows: la `X:` de `rclone mount <perfil>: X:`), `stop_mount_process(proc)` (`taskkill` del árbol en Windows, porque `TerminateProcess` puede dejar colgada la unidad de WinFsp), `stop_pid(pid)` (`taskkill` / SIGTERM). |
| `mount/legacy.py` — montajes por bucket de la versión anterior | `bucket_mounts(perfil)` → carpetas de `<base>/<perfil>` que siguen montadas como un bucket (macOS/Linux: montadas o colgadas; Windows: las que sirve un `rclone mount`), `remove_empty_folders(perfil)`. Se podrá borrar cuando ningún usuario los tenga. |
| `mount/s3_mount.py` — montar un servidor MinIO entero | Cada servidor (perfil de rclone) se monta entero, en solo lectura y con sus buckets como carpetas: en una letra de unidad libre en Windows (la primera desde `D:`; `NO_DRIVE_LETTER` si no hay), en `profile_folder()` en macOS/Linux. Un solo montaje por servidor: dos rclone del mismo servidor compartirían la caché VFS, y rclone avisa de que se puede corromper. `_MOUNT_OPTIONS`: `--read-only --links` y las opciones de rendimiento (`--vfs-cache-mode full`, `--vfs-read-chunk-size 32M`, `--vfs-read-chunk-size-limit 32M`, `--buffer-size 32M`, `--s3-no-head-object`, `--dir-cache-time 12h`, `--vfs-cache-max-size 10G`) y `--volname <perfil>` (sin él, el volumen se llamaría `minio{EVwtF}`: rclone añade ese sufijo cuando una opción de backend como `--s3-no-head-object` cambia la configuración del perfil); las de caché que se pasan al arrancar la app (`--vfs-cache-mode`, `--vfs-cache-max-size`, `--cache-dir`) van al final y mandan. `active_mount_point(perfil, scan=False)` → `"X:"` / carpeta / `None` (solo esta sesión; con `scan`, también una sesión anterior u otra ventana: PowerShell en Windows, lento). `mount_profile(perfil)` → dónde queda montado, ya comprobado; si ya está montado, lo devuelve; antes de montar, para cualquier rclone de ese servidor que siga vivo sin montaje (corte de red en macOS, desmontaje a mano) y desmonta los montajes por bucket de la versión anterior (`BucketMountsBusyError(buckets)`, un `MountError` con `UNMOUNT_FAILED`, si alguno está en uso). `unmount_profile(perfil)` → `bool` (termina solo el rclone de ese servidor; el de un resto se encuentra por su línea de comandos; solo fuerza el desmontaje si sigue montado; nunca `taskkill /IM` ni otros rclone, como las copias). `desmontar_todos_los_mounts_s3()` (al cerrar la app). Log temporal de rclone: `mount-<perfil>.log`. |
| `transfer/copy_check.py` — copy/check | `ejecutar_rclone_copy()`, `ejecutar_rclone_check()`, `es_directorio_rclone()`, `traducir_a_ruta_local_montada()`, `preparar_origen_para_check()`. |
| `transfer/ldap_groups.py` | `get_ldap_groups()`. |
| `transfer/rclone_ops.py` — listado y sistema | `rclone_lsjson()` (carpetas + ficheros — SFTP), `rclone_list_files_only(perfil, bucket, prefix)` (claves de los ficheros), `list_prefix_folders(perfil, bucket, prefix)` (subcarpetas, terminadas en `/`), `obtener_num_cpus()`, `traducir_ruta_a_remote()`. Los listados lanzan `RuntimeError` si rclone falla (nunca devuelven `[]` por un error). |
| `transfer/s3_tags.py` — boto3 / tagging S3 | `get_s3_client_from_profile(profile_name, endpoint)`, `read_object_tags(s3_client, bucket, key)` → `(etiquetas, fecha de subida)` (la fecha es el `LastModified` del objeto, `None` si no se puede leer; un error al leer las etiquetas se lanza), `apply_tags_to_object(...)` (un fichero; lanza la excepción de boto3), `apply_tags_to_prefix(..., stop=, on_progress=)` y `apply_tags_to_keys(...)` → `TagRun` (por páginas de 1.000, 8 a la vez; `stop` es el Cancel; se para sola ante credenciales caducadas, sin red, reloj o sin permiso en los primeros 20; `TagRun` da `outcome`, `final_lines()`, `problem_lines()` y `log_line()`), `get_bucket_tags(s3_client, bucket)` → `dict[str, str]`; vacío si no hay tags o hay error; `construir_tag_string()`. Todas sustituyen el conjunto entero de etiquetas del objeto. |
| `transfer/sftp.py` — perfiles SFTP efímeros | `perfil_sftp()` (el `PerfilRclone`, con la contraseña ofuscada), `registrar_perfil_sftp()` (lo guarda en `SESION`; no escribe nada en disco), `olvidar_perfil_sftp()`, `generar_nombre_perfil_sftp()` (`sftp-src-<8 hex>`), `validar_conexion_sftp()`. |
| `transfer/smb.py` — SMB/CIFS y montaje de shares | `construir_credenciales_smb()`, `obtener_shares_accesibles()` (pide la lista al proxy de NetApp verificando su certificado; `ProxyError(motivo)` si no la da), `nombre_perfil_smb()`, `perfil_smb()`, `registrar_perfiles_smb()` (un perfil por servidor SMB, en memoria, con la contraseña ofuscada), `comprobar_acceso_share()` y `filtrar_shares_con_acceso()` (ver «Lista de shares de NetApp»), `montar_share_rclone()` (con `mount_and_wait`; solo se apunta en `mounts_activos` si monta), `montar_shares_seleccionados()` → `dict[share, MountError]`, `construir_recursos_cifs_dict()`, `generar_punto_montaje()` (Windows: letra de `obtener_letra_unidad_disponible()`), `desmontar_todos_los_shares()` (también al volver al login). |

## Credenciales y secretos en memoria

Desde la fase 2 de seguridad **BIFROST no escribe credenciales en disco ni en los argumentos de ningún
proceso, y ya no lee ni escribe el `rclone.conf` del usuario**. Antes, las credenciales de MinIO, los perfiles SMB de
NetApp y los SFTP efímeros vivían en ese fichero; ahora:

- **Un perfil es un `PerfilRclone` en memoria** (`SESION`, un `AlmacenPerfiles` por proceso). Es el mismo alcance que
  tenía `rclone.conf` (uno por usuario del sistema): en Open OnDemand cada sesión es un proceso propio del usuario, y en
  escritorio solo hay un usuario. Si entra otra cuenta en el mismo proceso (sin pasar por "Back to login", que ya lo
  descarta todo), `descartar_credenciales_de_otro_usuario(usuario)` borra lo que sea de otra persona, para que rclone no
  use las credenciales de la cuenta anterior en un servidor que rechaza la contraseña de la nueva.
- **rclone recibe el perfil por entorno**: `entorno_para(*perfiles)` devuelve el entorno de un proceso rclone con una
  variable `RCLONE_CONFIG_<PERFIL>_<CLAVE>` por opción (rclone pasa el nombre del perfil a mayúsculas). Se eligió el
  entorno porque solo lo pueden leer el dueño del proceso y root (`/proc/<pid>/environ`), al contrario que los
  argumentos (`/proc/<pid>/cmdline`, que ve cualquier usuario) o un fichero compartido. Cada proceso solo recibe los
  perfiles que usa: un `rclone mount` de larga duración no lleva las credenciales de otros servidores. Un perfil que no
  está en la sesión no se añade: rclone dirá que ese remoto no existe, porque ya no lee el `rclone.conf`.
- **Funciones que ya no existen** (si aparecen en código o notas antiguas, están obsoletas): `configure_rclone`,
  `obtener_ruta_rclone_conf`, `crear_perfil_rclone_sftp`, `crear_perfil_rclone_smb`, `eliminar_perfil_rclone`,
  `limpiar_perfiles_rclone_con_prefijo`, `configurar_perfiles_smb_si_faltan`, `actualizar_password_perfiles_rclone` y
  `obtener_perfiles_rclone_config`. Las sustituyen `guardar_credenciales_minio`, `registrar_perfil_sftp` /
  `olvidar_perfil_sftp` y `registrar_perfiles_smb`. BIFROST **no limpia** las entradas que las versiones anteriores
  dejaron en el `rclone.conf` de los usuarios (`sftp-src-*`, `<usuario>-smbmount-<host>`…): de eso se encarga ITS.
- **La contraseña del usuario** viaja envuelta en `Contrasena` (no sale en un log, un traceback ni un `repr`) y se suelta
  tras el login: `state["credenciales_ldap"]` se queda solo con el usuario. Cuando hace falta otra vez (renovar las
  credenciales de un servidor, montar un share de NetApp, lanzar una copia o un check con poco margen) la pide
  `pedir_contrasena` (`views/password_dialog.py`), la comprueba contra LDAP, la entrega envuelta y vacía el campo.
  Las credenciales de MinIO (el token STS) y los perfiles SMB y SFTP (con la contraseña ofuscada, que es reversible: no
  es cifrado) se quedan en memoria mientras dure el proceso.
- **Memoria del proceso**: `proteger_proceso()` pone a 0 el límite de volcados de memoria (`RLIMIT_CORE`), porque un
  volcado tras un fallo grave contendría las contraseñas y credenciales de la sesión, y activa `faulthandler` para no
  perder el diagnóstico (solo función y línea, sin datos).
- **En tránsito**: el login y la consulta de grupos van por LDAPS (`ldap_server.py`) y verifican el certificado contra
  la CA interna del IRB (`IRB_CA_PEM`, un certificado público; caduca el 2031-05-05, y el código lleva un `TODO` a la
  espera de que ITS confirme su huella por otra vía); si no se puede verificar, la conexión se corta antes de enviar la
  contraseña y no se reintenta sin cifrar. El proxy de NetApp también se consulta verificando su certificado. `rclone
  obscure` recibe la contraseña por entrada estándar.

### Duración y margen de las credenciales STS

- **Duración** (`duracion_sts_segundos`): en el equipo del usuario, `STS_DURACION_DIAS` (7, el máximo de MinIO). En
  Open OnDemand (dentro de un job de Slurm) es lo que le queda al job (`squeue -h -j $SLURM_JOB_ID -o %L`) si es
  menos: las credenciales no tienen por qué vivir más que la sesión que las usa. Siempre entre 15 min y 7 días (los
  límites de MinIO); si en un job no se puede leer lo que queda, se piden por 24 h.
- **Margen** (`hay_que_renovar_credenciales(perfil, usuario, umbral_dias=None)`): se piden de nuevo si no hay token, es
  de otro usuario, no se puede leer o caduca en `umbral_dias` o menos. Por defecto `STS_MARGEN_DIAS` (3), que es lo que
  se exige antes de lanzar una copia o un check; para montar un servidor,
  `STS_MARGEN_MONTAJE_DIAS` (1), a propósito menor (decisión del 9-dic): renovar pide la contraseña y montar es lo más
  frecuente. Un `rclone` en marcha no puede recibir credenciales nuevas y muere cuando caducan las suyas; la tarjeta de
  un servidor de mount muestra cuándo caducan las de su montaje y se puede remontar. **En Open OnDemand el margen es 0**
  y no se renueva nunca por margen: las credenciales duran lo que el job y renovarlas no las alarga.
- **Antes de una copia o un check** (`views/margen.py`, `asegurar_margen`): si a las credenciales no les
  queda margen, un diálogo ofrece renovarlas antes (pide la contraseña) o seguir con las que hay mientras valgan. Con
  `forzar` sirve también para reanudar una operación que se cortó porque caducaron.
- **Al entrar** (`renovar_credenciales_de_todos`): se piden las de todos los servidores a la vez con la misma contraseña,
  para poder soltarla enseguida. Un servidor que falla no impide los demás: queda sin credenciales (`"denied"`,
  `"unreachable"` o `"error"`) y se le pedirá la contraseña la primera vez que se use. Ver «Flujo tras el login» en
  [frontend.md](frontend.md).

## Token de sesión STS — `get_session_info(perfil)`

Lee el `session_token` del perfil que hay **en memoria** (`SESION`) y decodifica el JWT una sola vez. Devuelve `None`
si no hay perfil o token; si no, un `SessionInfo(usuario, remaining)` inmutable con:

- `expired` — el token ya ha caducado;
- `needs_renewal(usuario, threshold_days)` — verdadero si el token es de otro
  usuario, no se puede leer o le quedan `threshold_days` días o menos;
- `remaining_text()` — `"6d 23h"`, `"expired"` o `"unknown"` (lo usan la etiqueta de la tarjeta
  y los logs).

`tiempo_texto(restante)` da el mismo formato en la unidad que importa (`"6d 23h"`, `"5h 20min"`, `"12min"`).

## Lista de shares de NetApp — `filtrar_shares_con_acceso`

La lista que devuelve el proxy de NetApp no es fiable para saber qué shares puede abrir el usuario: cada share trae su
ACL (`{'user_or_group', 'type', 'permission'}`) y el proxy la compara con los grupos del usuario, pero esa ACL es la
del share ("quién puede conectarse al recurso", p. ej. grupo `its`, Full Control), no los permisos NTFS de las carpetas,
y tampoco dice si el share está de verdad publicado en el filer. Casos comprobados con rclone: `DocSign_its` e `images`
dan `{Network Name Not Found}` (no están publicados en `filer12-nas1`); `lmb` y `sbo_test_hr` dan `permission denied`
(se ven en la lista pero los permisos NTFS no dejan entrar); `its`, `backup`, `admin`, `phenoimager_ebatlle`, `software`,
`sysadm` y `www_moumut` se abren bien.

Por eso BIFROST lo comprueba contra el servidor: `comprobar_acceso_share(perfil, share)` ejecuta
`rclone lsd <perfil>:/<share> --retries 1 --low-level-retries 1` (lo mismo que hará el montaje; sin reintentos porque un
"no existe" o un "sin permiso" no cambia al repetirlo) y devuelve `"ok"`, `"denied"`, `"notfound"` o `"unknown"` (tiempo
agotado u otro error: no se sabe). `filtrar_shares_con_acceso(shares, usuario_smb)` lo hace para todos, 8 a la vez y con
15 s de tope por share, y devuelve `(visibles, ocultos)`: se ocultan `denied` y `notfound`, y `unknown` se deja visible
(es mejor ofrecer uno de más que esconder uno al que sí se tiene acceso). Los ocultos no se enseñan en pantalla: solo
quedan en el log (`netapp share X: access <estado>` y `netapp: N of M share(s) can be opened; hidden: …`). Los perfiles
SMB tienen que estar registrados antes (`registrar_perfiles_smb`).

Esto es un parche temporal en el cliente: lo correcto es que el proxy devuelva ya la lista filtrada, y entonces se
podrá quitar el filtro (o dejarlo como red de seguridad). Cada usuario abre hasta N conexiones SMB al abrir la lista por
primera vez; por eso la comprobación es perezosa (al abrir la lista de NetApp, no en el login) y su resultado se guarda
en la sesión (`state["acceso_comprobado"]`, en transfer). Flujo de pantalla en [frontend.md](frontend.md).

`desmontar_todos_los_shares(usuario)` y el desmontaje de un share (`_desmontar_share`) paran el `rclone mount` que lo
sirve (rclone desmonta al terminar) y, si sigue montado (carpeta en uso o proceso no encontrado), fuerzan con
`fusermount -u -z`: un montaje FUSE de un usuario normal no se desmonta con `umount`, que exige ser root. Es lo mismo
que hace el desmontaje de los servidores MinIO.

## LDAP — `validar_credenciales_ldap(creds)`

Devuelve `(True, None)` o `(False, motivo)`:

| Motivo | Cuándo |
|---|---|
| `"invalid"` | No se han pasado credenciales. |
| `"user_not_found"` | El usuario no existe en LDAP. |
| `"invalid_password"` | El usuario existe pero el bind con la contraseña falla. |
| `"vpn"` | No se resuelve el servidor (`LDAPSocketOpenError('invalid server address')`): sin red del IRB / VPN. |
| `"network"` | Cualquier otro `LDAPCommunicationError` (timeout, conexión rechazada). |
| `"error"` | Cualquier otra excepción. |

La conexión es por LDAPS verificando el certificado (`ldap_server.py`, ver «Credenciales y secretos en memoria»). Conexión y respuesta tienen un timeout de `LDAP_TIMEOUT = 10` s, y el usuario
se escapa en el filtro de búsqueda `(cn=...)`. La vista de login muestra el
mismo mensaje para `user_not_found` e `invalid_password` para no revelar si un
usuario existe; el motivo real queda en el log.

## `ui_call(page, fn)` — la decisión de concurrencia central

```python
def ui_call(page: ft.Page, fn: Callable) -> None:
    if not page.session or not page.session.connection:
        return                      # WebSocket cerrado (reconexión web): se omite la actualización
    async def _wrapper(): fn()
    page.run_task(_wrapper)
```

Encola `fn` en el event loop asyncio de Flet mediante
`asyncio.run_coroutine_threadsafe`, en lugar de ejecutarla en un
`ThreadPoolExecutor` (lo que hace `page.run_thread`). El diff walker de Flet
(`ObjectPatch.from_diff` → `_compare_lists`) recorre `control.controls` en el
thread del event loop sin lock; si un worker del pool muta esa lista en
paralelo, el walker encuentra una lista cambiada a mitad de recorrido y
lanza `IndexError`. Asyncio es cooperativo: como `_compare_lists` no tiene
ningún `await`, la coroutine encolada no puede interrumpirla. El análisis
completo del bug está en [frontend.md](frontend.md).

## `safe_thread(page, target, daemon=True)`

Envuelve `target` en un `threading.Thread` con try/except: una excepción no
controlada va al log técnico con su traza y un código (`unexpected error
ref=APP999-…`) y el usuario ve el pop-up de `UNEXPECTED` con ese mismo código
(vía `ui_call`). Es la forma estándar de lanzar acciones de usuario en
background.

## Acoplamiento backend → frontend

```python
# common/ui_helpers.py, dentro de safe_thread (diferido: evita un import circular)
from bifrost_frontend.frontend import show_issue
# common/rclone.py, common/updates.py
from config import APP_INFO
```

Consecuencias de diseño:

- No se puede importar el backend sin `config.py` en `sys.path` (cada app
  tiene el suyo, importable como módulo top-level). `version.py` también se
  importa como módulo top-level, pero con un valor por defecto si falta.
- El único sitio donde el backend muestra un diálogo es `safe_thread`
  (excepciones no capturadas). No es un backend puro/desacoplado; es un
  compromiso asumido: separarlo exigiría rediseñar la propagación de errores
  en toda la pila. El import debe seguir siendo diferido.

## fuse-t en macOS (`bifrost-mount`)

`_get_fuse_macos()` localiza el dylib `fuse_t`:

1. Dentro del `.app` en ejecución: `_macos_app_bundle_frameworks()` obtiene la
   ruta del bundle con `NSBundle.mainBundle` (Flet embebe Python en el mismo
   proceso) → `Contents/Frameworks/fuse_t.framework`.
2. En desarrollo (`flet run`): `FLET_ASSETS_DIR/../../frameworks/fuse_t.framework`,
   es decir, `bifrost-mount/frameworks/`.

Si no existe en ninguno, `fuse_env()` (la llama `mount_profile()`) lanza
`MountError(FUSE_MISSING_MACOS)` ("Folder driver missing", que pide reinstalar
BIFROST; el log técnico indica que, desde código, lo descarga
`shared/macos-assets-downloader.sh`). Si existe, su ruta se pasa a rclone en
`CGOFUSE_LIBFUSE_PATH`.

## Instalación de `shared/` en desarrollo

Las apps referencian el wheel vía `__BUILDPATH__`; en desarrollo:

```bash
cd shared
python -m build .         # genera dist/bifrost_shared-*.whl
pip install dist/bifrost_shared-*.whl
```

Con `uv` en la app, el paquete se instala desde la ruta local; tras
modificar `shared/`:

```bash
uv sync --reinstall-package bifrost-shared
```

El paquete se instala como copia (no editable): hasta reinstalarlo, la app
sigue usando la versión anterior de `shared/` aunque el código del repo haya
cambiado.

El `main.py` de `bifrost-transfer` contiene un bloque comentado que añade
`shared/` a `sys.path` para desarrollar sin instalar el wheel.

## Scripts de descarga de assets

| Script | Para qué |
|---|---|
| `macos-assets-downloader.sh` | `rclone` + `fuse-t.framework` (`bifrost-mount` en macOS) — arquitectura auto-detectada (`uname -m`, override con `RCLONE_ARCH`; el job Intel de la CI lo usa con `RCLONE_ARCH=amd64`) |
| `macos-rclone-downloader.sh` | solo `rclone` (`bifrost-transfer` en macOS) — arquitectura auto-detectada (mismo mecanismo; job Intel de la CI con `RCLONE_ARCH=amd64`) |
| `windows-assets-downloader.sh` | `rclone.exe` |
| `linux-assets-downloader.sh` | `rclone` (clúster Linux) |

CI los invoca antes de cada `flet build` (los runners salen limpios). En dev
local hay que ejecutarlos **al menos una vez**: los binarios se descargan en
`bifrost-*/src/assets/bin/` (y `frameworks/` en mount/macOS) y quedan en
disco como ficheros no versionados (gitignores; solo se versionan los
`.keep`).

## Convenciones de código

- **Idioma**: docstrings, comentarios y nombres de funciones en español.
- **Errores**: lanzar excepciones o devolver `None`/`False`. Para errores
  visibles al usuario, lanzar y dejar que `safe_thread` muestre el diálogo, o
  devolver un valor que la vista convierta en mensaje (como hace
  `validar_credenciales_ldap` con su motivo).
- **Subprocess**: usar `_subprocess_kwargs()` (flags consistentes, p. ej.
  `CREATE_NO_WINDOW` en Windows). No hardcodear.
- **rclone**: nunca asumir un path; siempre `get_rclone_executable()`.
- **Logs**: nunca `print()`. Un logger por área (`log = logging.getLogger("bifrost.<área>")`, lista en
  [operations.md](operations.md#logs)); en inglés, una línea por evento, `clave=valor`, argumentos con `%s` (no
  f-strings), sin emojis; nunca contraseñas, listados de ficheros ni valores de etiquetas. INFO para lo que el
  usuario pone en marcha y su resultado, DEBUG para la navegación y el detalle, WARNING para fallos que la app
  controla, `log.exception` cuando la traza ayuda. Copy/check pasan las líneas del panel al frontend con
  callbacks (`log_fn`).

## Autoupdate

`check_update_version()` consulta las releases de GitHub;
`should_check_for_updates()` decide si toca comprobar;
`download_new_binary()` descarga el binario de la release nueva. El fichero lo
elige `get_update_file_suffix()`: en macOS según la arquitectura
(`platform.machine()`: arm64 → `-macos.dmg`, x86_64 → `-macos-intel.dmg`); en
Windows `-windows.zip`, el instalador firmado dentro de un `.zip`, porque los
navegadores avisan al descargar un `.exe` pero no un `.zip`. `views/update.py`
saca el instalador con `extract_windows_installer(zip, destino)` (lanza
`RuntimeError` si el `.zip` no tiene exactamente un `.exe`) y ejecuta el `.bat`
de `build_windows_update_script(exe, flavour)`: `cd /d "%TEMP%"` (mientras un
proceso tenga la carpeta de trabajo de la app como directorio actual, Windows no
deja borrarla y la app relanzada falla al volver a extraerla, errno 32),
`start /wait` sobre el instalador en modo silencioso (sin `/wait` la app se
relanzaría antes de que termine) y relanza la app. La release sigue publicando
el `.exe` suelto (`-main-windows.exe`) porque las versiones anteriores lo
descargan: no cambiar estos nombres. `should_check_for_updates()` no
comprueba nunca en Linux ni con `BIFROST_CLUSTER=1` (el clúster: allí la app es
código instalado por ITS y no hay binarios de Linux en las releases, así que ni
con `--update`); con `--update` comprueba siempre; con la versión de desarrollo
(lleva `dev`, como el `0.0.0.dev` del repositorio) no comprueba; y no comprueba
si la app no está empaquetada, con SLURM o con un ejecutable `_cluster`. El
detalle y el porqué, en [operations.md](operations.md#autoupdate).
`check_update_version()` recibe `force_update` (lo pasa `--update`), pero no lo
usa: el bloque de prueba que simula la versión `999.999.999` está comentado.
`_parse_version()` solo entiende números (`1.1.0`, `1.1.0.412`): una versión
con sufijo (`1.1.0-rc1`) se lee como `0` y haría que la app pidiera actualizar
siempre. El versionado (SemVer, `X.Y.Z` / `X.Y.Z.N`) y la publicación están en
[build-and-ci.md](build-and-ci.md).
