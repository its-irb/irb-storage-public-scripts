# Arquitectura

## Problema que resuelve

Los investigadores del IRB Barcelona necesitan mover datos entre carpetas de
red (SMB/CIFS), servidores SFTP o máquinas locales y el servidor MinIO S3 del
instituto, y etiquetar esos datos con metadatos gestionados por laboratorio.
BIFROST proporciona dos aplicaciones de escritorio (y una variante web para el
clúster) que encapsulan ese flujo sin requerir conocimientos de S3 ni de
rclone.

## Componentes y responsabilidades

| Componente | Responsabilidad |
|---|---|
| `bifrost-transfer` | Copiar datos a buckets S3 con verificación de integridad, aplicar perfiles de metadatos, gestionar tags existentes (Tag Manager), ofrecer modo web para el clúster (Open OnDemand). |
| `bifrost-mount` | Montar cada servidor MinIO entero, en solo lectura y con sus buckets como carpetas: en una letra de unidad en Windows y en `~/rclone-mounts/<servidor>` en macOS/Linux. |
| `shared/bifrost_backend` | Toda la lógica no-UI: autenticación (LDAP por LDAPS), credenciales temporales (STS) y token de sesión, perfiles de rclone en memoria y su ejecución, acceso SMB/CIFS, tagging S3 vía boto3, autoupdate, helpers de concurrencia UI y constantes compartidas. Organizado en `common/`, `mount/` y `transfer/`; `backend.py` es una fachada que reexporta la API pública. |
| `ood-app-bifrost` (submódulo de git) | La app de Open OnDemand que lanza el job de `bifrost-transfer` en el clúster (formulario, `submit.yml.erb` y `template/script.sh.erb`, que arranca la app en modo web con Hypercorn). No se usa para desarrollar ni para los builds de escritorio. |
| `shared/bifrost_frontend` | Tema (paleta, fuentes), componentes Flet reutilizables y las vistas comunes a las dos apps (actualización, login, carga de credenciales tras el login, selección de MinIO, renovación de credenciales, margen y contraseña), para que ambas apps se vean y se comporten igual. `frontend.py` es una fachada que reexporta todo. |

## Por qué está estructurado así

- **Backend común en un wheel local (`bifrost-shared`)**: las dos apps son
  gemelas en su flujo base (login LDAP → MinIO → STS → acción). Extraer el
  backend evita duplicar la lógica crítica (rclone, STS, SMB) en dos
  `main.py`. El `pyproject.toml` de cada app referencia
  `bifrost-shared @ file:///__BUILDPATH__/shared`; el mecanismo `__BUILDPATH__`
  permite que tanto CI como builds locales sustituyan el placeholder por la
  ruta real del wheel generado. Por eso las apps versionan una plantilla
  (`pyproject-template.toml`) y el `pyproject.toml` efectivo es local.
- **`APP_INFO["flavour"]` y la ubicación de `config.py` en cada app**: el
  backend es un único paquete compartido por las dos apps. En desarrollo sin
  `flet run` (sin `FLET_ASSETS_DIR`), los assets de la app (rclone, fuente de
  emojis) se buscan junto a su `config.py` (`common/rclone.app_assets_dir()`),
  que siempre está en `bifrost-<flavour>/src/`. No se calculan subiendo carpetas
  desde `shared/`: con `bifrost-shared` instalado en el venv, ese código está
  en `site-packages`. El flavour se usa para el nombre del binario de
  actualización y para adaptar algunos textos.
- **Fachadas `backend.py` y `frontend.py`**: el backend y el frontend se
  dividieron en módulos por área, pero las apps siguen usando `backend.X` y
  `from bifrost_frontend.frontend import *`. Las fachadas reexportan los
  nombres para que esa división no obligue a cambiar las llamadas (así lo
  indican sus docstrings: "fachada de compatibilidad").
- **`ood-app-bifrost` como submódulo**: antes estaba en un repositorio aparte;
  ahora el repositorio de BIFROST lo incluye como submódulo para que la versión
  del lanzador de Open OnDemand vaya de la mano de la de la app. El submódulo
  apunta a un commit concreto de `its-irb/ood-app-bifrost`; para descargarlo en
  un clon: `git submodule update --init` (o clonar con `--recurse-submodules`).
- **Vistas compartidas en `shared/bifrost_frontend/views/`**: login, selección
  de MinIO y renovación de credenciales eran casi idénticas en las dos apps;
  ahora hay una sola versión y lo que cambia entre apps se pasa como parámetro
  (`no_ldap`, `is_web`, `prefill_user`, `done_message`, `on_back`,
  `on_cancel`). El diálogo de renovación manual (`views/renew_dialog.py`), el de
  "escribe tu contraseña" (`views/password_dialog.py`), el de margen antes de una
  copia (`views/margen.py`) y lo que pasa justo después del login
  (`views/entrada.py`) también son comunes. Los componentes que dibujan un servidor
  (`ServerIdentity`, `ChipCaducidad`) y la espera (`build_loading_content`) existen
  una sola vez, para que transfer y mount se vean igual y usen los mismos textos.
  Un arreglo en esas vistas se hace una vez para las dos apps.
- **Credenciales solo en memoria**: BIFROST no lee ni escribe el `rclone.conf` del
  usuario; los perfiles de MinIO, NetApp y SFTP viven en un almacén en memoria y
  rclone los recibe por variables de entorno (solo las que cada proceso necesita).
  La contraseña del usuario se suelta tras el login y se vuelve a pedir solo cuando
  hace falta. El porqué y el detalle, en [backend.md](backend.md#credenciales-y-secretos-en-memoria).
- **Backend que importa del frontend**: solo `safe_thread`
  (`common/ui_helpers.py`) importa `show_issue` de
  `bifrost_frontend.frontend`, para mostrar en un diálogo las excepciones no
  capturadas de los hilos. El import es diferido (dentro de la función) para
  evitar un import circular. Es un compromiso consciente (no es un backend
  totalmente desacoplado); separarlo exigiría rediseñar la propagación de
  errores.
- **`IS_WEB` calculado solo en el `main.py` de transfer**: depende de
  `__name__ != "__main__"` (Hypercorn importa `main.py`) y `main()` lo
  actualiza con `page.web`, así que no puede recalcularse en otro módulo. Los
  módulos que se sacaron de `main.py` y lo leen declaran `IS_WEB = False` y
  `_propagar_is_web()` les copia el valor real al importar y cada vez que
  `main()` lo cambia; así su código se pudo mover sin modificarlo.
- **Binarios empaquetados**: `rclone` (y `fuse-t` en macOS para mount) viajan
  dentro del ejecutable, de modo que el usuario final no instala nada. La
  excepción es WinFsp en Windows: incluye un driver de kernel y no puede
  empaquetarse, por lo que `bifrost-mount` detecta su ausencia y ofrece su
  instalación automática.
- **Modo web solo en transfer**: el caso de uso del clúster (Open OnDemand) es
  subir datos; el montado local no tiene sentido ahí. De ahí que el flujo
  compartido termine en `view_copy` y que transfer tenga mucho más código
  propio (`web_session.py` y las vistas `shares`, `rclone_browser`,
  `local_fs`, `copy` y `tag_manager`).

## Flujo completo (desktop)

```text
view_update (comprueba release)
  → view_login   (valida credenciales contra LDAP; BIFROST_NO_LDAP=1 se salta la validación)
transfer:
  ⇄ view_minio   (selección de servidor MinIO / perfil rclone; bloqueada hasta tener las credenciales de todos)
  ⇄ view_credentials (si al elegir el servidor hay que renovar sus credenciales STS)
  → view_copy (los shares de NetApp se abren desde la copia con el botón "NetApp", solo en web)
mount:
  ⇄ view_servers (una tarjeta por servidor; bloqueada hasta tener las credenciales de todos; cada servidor se monta entero, con sus buckets como carpetas)
  ⇄ view_credentials (al montar, si hay que renovar; vuelve a view_servers y monta)
```

Tras el login no hay pantalla de espera: se pasa directamente a la pantalla de servidores, que sale con las tarjetas apagadas
hasta que se han pedido las credenciales de **todos** los servidores MinIO con la contraseña recién escrita (10 s como
máximo por servidor), y esa contraseña se suelta. Cada tarjeta dice "Getting credentials…" y pasa a su caducidad, o al
motivo por el que falló (ámbar: un servidor que falla no impide usar los demás; se pedirá la contraseña la primera vez
que se use). Solo MinIO bloquea la pantalla: en OOD la lista de NetApp se prepara a la vez, en segundo plano. Detalle en
[frontend.md](frontend.md#flujo-tras-el-login).

Cada pantalla tiene arriba un botón para volver a la anterior y "Signed in as
<usuario>" (`nav_bar`), para que ninguna se quede sin salida: si la renovación
falla, se puede reintentar ("Try again") o volver sin cerrar la app. "Back to
login" **cierra la sesión**: descarta las credenciales en memoria y, si hay algo
montado (servidores en mount, shares de NetApp en OOD), pide confirmación y lo desmonta
antes, porque lo montado lleva las credenciales de la sesión.

Las credenciales STS duran 7 días en el equipo del usuario (`STS_DURACION_DIAS`) y, dentro de un job de Slurm (OOD),
lo que le queda al job. Se reutilizan si son del usuario que ha iniciado sesión y les queda margen; si no, se piden de
nuevo con la contraseña: `STS_MARGEN_DIAS` (3 días) antes de lanzar una copia o un check, `STS_MARGEN_MONTAJE_DIAS` (1 día)
para montar, y ninguno en OOD, donde no se renuevan. Cada tarjeta de servidor de mount y la vista de copia permiten
además renovarlas a mano (botón "Renew credentials", de 1 a 7 días). Detalle en
[backend.md](backend.md#credenciales-y-secretos-en-memoria).

## Límites y consecuencias de modificarlos

- **`config.py` top-level por app**: el backend y el frontend compartidos hacen
  `from config import APP_INFO`; mover `config.py` o convertirlo en paquete
  rompe la resolución de imports en todas las apps.
- **Las vistas no importan `main`**: `main.py` importa las vistas, así que el
  import inverso sería circular. Lo que necesitan a la vez una vista y
  `main.py` vive en `shared/` (p. ej. las constantes `STS_*` y `NO_LDAP` en
  `bifrost_backend.common.constants`, o el log técnico en
  `bifrost_backend.common.logs`) o en un módulo propio de la app
  (`web_session.py`).
- **`_propagar_is_web()`**: si un módulo nuevo de transfer lee `IS_WEB` y no se
  añade a la tupla de `_propagar_is_web()`, se comportará siempre como
  escritorio, sin dar ningún error.
- **`ui_call` como única vía de mutación UI desde hilos**: relajar esta regla
  reintroduce el `IndexError` del diff walker de Flet (ver
  [frontend.md](frontend.md), sección del bug).
- **`TAG_PROFILES`/`LAB_ACRONYMS` en `meta_fields.py` (solo transfer)**:
  formulario de copia y Tag Manager derivan de ahí y `LAB_ACRONYMS` debe
  coincidir con los tags `acronym` reales de los buckets; duplicar o divergir
  rompe el filtro por laboratorio y la detección de perfil. El nombre del
  perfil es además el valor del tag `provider`, y la validación de tags de las
  vistas está unificada en `validate_profile_tagset`.
- **Perfiles rclone con prefijo `sftp-src-`**: son efímeros por diseño: se
  guardan en memoria al conectar (`registrar_perfil_sftp`) y se olvidan al
  desconectar, si la conexión no valió o al salir de la copia (`olvidar_perfil_sftp`); cualquier código
  nuevo que cree perfiles debe garantizar un ciclo de vida equivalente.
- **Nada de credenciales en disco ni en argumentos**: un proceso rclone recibe sus perfiles solo por el entorno
  (`entorno_para(...)`), y una contraseña entra en `rclone obscure` por la entrada estándar. Un cambio que
  vuelva a escribir un `rclone.conf` o a pasar un secreto como argumento reabre lo que la fase 2 de seguridad cerró.
- **Filtro de shares de NetApp en el cliente (temporal)**: la ACL que devuelve el proxy no refleja los permisos NTFS ni si
  el share está publicado, así que `filtrar_shares_con_acceso` comprueba cada share contra el servidor. Es un parche
  hasta que el proxy devuelva la lista ya filtrada; ver [backend.md](backend.md#lista-de-shares-de-netapp--filtrar_shares_con_acceso).
- **Doble vía de listado**: el browser S3 destino usa `rclone_lsd` (solo
  carpetas) y el SFTP usa `rclone_lsjson` (carpetas + ficheros); el listado
  completo sobre MinIO/HDD es lento y esa es la razón documentada de la
  asimetría.

## Motivaciones no verificables desde el repositorio

- Por qué se eligió Hypercorn/Flet como stack ASGI frente a alternativas.
- Criterios históricos de la elección de rclone como motor único
  (mount/transfer/listing).
- Procedencia exacta de la lista de perfiles de metadatos frente a los
  requisitos de los laboratorios.

Estas cuestiones requieren confirmación humana; no documentarlas como hechos.
