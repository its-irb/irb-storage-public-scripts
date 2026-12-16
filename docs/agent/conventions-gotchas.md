# Critical rules and gotchas

Cross-cutting knowledge that constrains any change. Technical details in
[backend.md](backend.md) and [frontend.md](frontend.md).

## Threading and Flet

1. **`ui_call` is mandatory**: any mutation of `control.controls` or
   `page.update()` from a background thread must be wrapped in
   `backend.ui_call(page, fn)`. Using `page.run_thread()` directly causes
   `IndexError` in `_compare_lists` of Flet's diff walker. To create threads,
   use `backend.safe_thread(page, target)` — it catches exceptions and shows
   them in a dialog.
2. **`threading.Timer`**: wrap the callback (`lambda: ui_call(page, fn)`);
   never pass the navigation function directly.
3. **Windows console encoding**: `main.py` re-wraps `sys.stdout`/`sys.stderr`
   in UTF-8 at startup (`TextIOWrapper` block). Do not touch it.
4. **Translucent colours in Flet**: `f"{C_X}22"` does not give the colour
   at 13 % opacity: Flet reads `#RRGGBBAA` as `#AARRGGBB`, so it becomes another
   colour (the amber DESKTOP badge looked red). Use `tint(color, opacity)` from
   `bifrost_frontend.frontend` (`ft.Colors.with_opacity`).

## Structure and coupling

5. **The backend imports from the frontend in one place only**:
   `common/ui_helpers.safe_thread` imports `show_issue` from
   `bifrost_frontend.frontend` lazily (inside the function) to show unhandled
   exceptions. Keep it lazy: a top-level import creates a circular import.
6. **`config.py` must be importable as a top-level module** in each app — the
   frontend modules do `from config import APP_INFO`, and the backend
   (`common/rclone.app_assets_dir()`) finds the app's `src/assets/` next to the
   `config` module's file. Do not compute asset paths by climbing folders from
   `shared/`: once `bifrost-shared` is installed it lives in `site-packages`.
7. **`TAG_PROFILES` and `LAB_ACRONYMS` are canonical in
   `bifrost-transfer/src/meta_fields.py`**: the copy form and Tag Manager use
   `TAG_PROFILES`, `build_meta_fields`, `LAB_ACRONYMS`,
   `build_lab_filter_widget` and `detect_profile` from there. To add, rename or
   reorder a field, profile or lab, change it **only** in `meta_fields.py`.
   `LAB_ACRONYMS` must contain the exact acronyms of the `acronym` tag of the
   MinIO buckets. `detect_profile(tags)` finds which profile fits a
   `dict[str, str]` of tags; `build_meta_fields` accepts the optional
   `prefill_values: dict[str, str]` to pre-fill controls.
   - The profile name **is** the value of the `provider` tag. `provider` is not
     declared in `TAG_PROFILES`: `profile_fields` adds it (locked) and
     `apply_provider` forces it on prefill. Renaming a profile changes the value
     written on new objects; already-tagged objects fall back to key-subset
     detection.
   - Views validate **only** with `validate_profile_tagset` (characters, length
     of key ≤128 / value ≤256, required fields). Do not add validations in the
     views.
   - An object holds at most 10 tags: IRB Standard uses 8, Genomics 9 and
     Histopathology 10 (including `provider`), so Histopathology cannot get
     another field without removing one.
8. **`IS_WEB` lives only in `bifrost-transfer/src/main.py`** (it depends on
   `__name__ != "__main__"`, and `main()` updates it with `page.web`). Modules
   that read it declare `IS_WEB = False` and receive the real value from
   `_propagar_is_web()`. If a new module reads `IS_WEB`, add it to the tuple in
   `_propagar_is_web()`; otherwise it silently behaves as desktop.
9. **Views never import `main`** (`main.py` imports the views; the reverse is a
   circular import). Shared constants (`STS_*`, `NO_LDAP`) come from
   `bifrost_backend.common.constants`; the technical log is configured in
   `main.py` with `backend.setup_logging(...)` and every module writes with its
   own `logging.getLogger("bifrost.<area>")`; web sessions from `web_session.py`.

## Visible behaviour to preserve

10. **STS credentials** (`common/duracion_sts.py`, `common/auth.py`): on the user's computer they last
   `STS_DURACION_DIAS` (7); before launching a copy or a check they need `STS_MARGEN_DIAS` (3) left, and `STS_MARGEN_MONTAJE_DIAS`
   (1) to mount; with less, the UI asks for the password and renews them (`views/margen.py`). Inside a SLURM job
   (Open OnDemand) they last what is left of the job and are never renewed. At login the app asks for the credentials of
   **all** MinIO servers with the same password (10 s per server). A running rclone keeps the credentials it started
   with: when they expire it dies, and the app offers to renew and resume. Each server card in mount and the copy view
   also offer manual renewal ("Renew credentials", 1–7 days).
11. **WinFsp auto-install (`bifrost-mount` only, Windows)**: if WinFsp is
    missing when mounting, the backend raises `WinFspMissingError` (subclass of
    `EnvironmentError`) and the UI offers to download the latest official
    release (`github.com/winfsp/winfsp`) through
    `backend.install_winfsp_windows()`. It needs UAC; the MSI is cached in
    `%TEMP%`. The messages of this flow are in **English**. `bifrost-transfer`
    has no such flow.
12. **Language of the code**: follow the surrounding code (backend names,
    comments and docstrings are mostly Spanish; UI strings in the apps are
    mostly English).
13. **Conditional visibility in the copy form**: the METADATA section, action
    buttons and LOG OUTPUT (`bottom_col.visible=False`) stay hidden until a
    destination bucket is selected. The toggle lives in `on_browser_select`:
    non-empty `path` → visible; back to root → hidden.
14. **Lab filter in bucket browsers**: the destination browser of the copy view
    and the Tag Manager browser include "Filter by lab…"
    (`build_lab_filter_widget`), which reads the `acronym` tag of each bucket
    with `backend.get_bucket_tags` in parallel (`ThreadPoolExecutor`). It hides
    when navigating into a bucket and reappears at the root. It only filters at
    bucket level (root).
15. **Ephemeral SFTP source (`bifrost-transfer`)**: the "SFTP" button creates
    a temporary in-memory rclone profile (`sftp-src-<random>`, type `sftp`, password
    obscured with `rclone obscure`; nothing is written to disk). For security it **must not
    outlive the session**: it is dropped on Disconnect (✕) and on leaving the
    copy view (`on_back`) with `backend.olvidar_perfil_sftp`. The connection
    dialog only requires host and username (password optional; port defaults
    to 22). The SFTP browser (`allow_mkdir=False, show_files=True`) does not
    offer creating folders and lists files through `backend.rclone_lsjson`;
    the S3 destination browser only lists folders through `backend.rclone_lsd`
    because MinIO listing over HDD is slow. A folder or a single file can be
    chosen as the source (same `profile:path` format). Background in
    `docs/superpowers/specs/2026-07-30-sftp-source-design.md`.
16. **"NetApp" button (`bifrost-transfer`, web mode only)**: the copy
    view shows `NetApp` only when `IS_WEB` is true and the `on_cifs`
    callback exists; it opens the CIFS shares view (`go_cifs`). The list of shares is
    asked of the proxy in the background right after the login (`netapp_cargando`): if
    the button is pressed before it is ready, the screen shows "Loading your NetApp
    shares..." and enters by itself. When the list is opened, each share is checked
    with `rclone lsd` (`filtrar_shares_con_acceso`) and those the server refuses
    (`denied`) or does not publish (`notfound`) are hidden; they only appear in the
    log. The proxy's ACL is not enough: it is the share's ACL and does not reflect the
    NTFS permissions or whether the share exists. This filter is a temporary client-side
    workaround until the proxy returns the list already filtered.
17. **Known cluster limitation (from the maintainers)**: Bifrost mount in a DCV
    session fails straight away on node `ccn01`; use other nodes (for example
    `sphr`). This is not enforced in the repository code.
18. **Version strings**: `_parse_version` (autoupdate) only understands numbers
    (`1.1.0`, test builds `1.1.0.412`). A suffix such as `1.1.0-rc1` is read as
    `0` and makes the app always ask to update — that is why test builds carry a
    fourth number and not a suffix. A version containing `dev` (the repo's
    `0.0.0.dev`) disables the update check (except with `--update`).

## Credentials and secrets

23. **Credentials only in memory, never on disk or in arguments**: there is no
    `rclone.conf`; profiles live in `SESION` (`common/perfiles_rclone.py`) and each
    rclone process gets them through `env=entorno_para(<its profiles>)`. Never
    write a secret to a file, a log or a command line (`/proc/<pid>/cmdline` is
    readable by every user; `rclone obscure` gets the password on stdin). The LDAP
    password travels as `Contrasena` (`common/secreto.py`), is dropped after the
    login and asked again with `pedir_contrasena` when needed. Profile
    secrets are masked (`vista()`) in the technical log. "Back to login" discards
    the credentials in memory and, with something mounted, asks to unmount first.
24. **LDAPS with the IRB CA**: `common/ldap_server.py` verifies the server
    certificate against `IRB_CA_PEM` (a public CA certificate embedded in the
    code, valid until 2031-05-05, to be replaced before that date). Never fall back to an
    unencrypted connection.

## Repository hygiene

19. **Never `print()`**: every module logs with its own logger
    (`logging.getLogger("bifrost.<area>")`, list in
    `docs/development/operations.md#logs`), in English, one line per event,
    with `%s` arguments and no emojis, passwords, file listings or tag values.
    Anything printed by a library still reaches the log as `bifrost.print`
    (`common/logs.py`), but that is only a safety net.
20. **Do not commit** `.venv/`, `dist/`, `build/`, a `src/version.py` other than `0.0.0.dev` or
    the local `pyproject.toml` of the apps. See `.gitignore`.

## Documentation hygiene

25. `docs/wiki/` is referenced by old documentation but **does not exist**.
    Do not create new references to it.
26. Documentation is updated with the `docs-update` skill; the agent entry
    point is `AGENTS.md`.
