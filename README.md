# BIFROST
**MinIO S3 storage tools — IRB Barcelona**

This repository contains two desktop apps (Flet/Python) for interacting with IRB Barcelona's MinIO S3 server:

| App | Folder | Description |
|---|---|---|
| **bifrost-transfer** | `bifrost-transfer/` | Upload data from network shares (SMB/CIFS), SFTP servers (password optional; browse and pick either a folder or an individual file as the source), or local folders to MinIO S3 buckets, with integrity verification and metadata tagging by profile. Includes a **Tag Manager** to browse and edit S3 object tags without re-uploading. |
| **bifrost-mount** | `bifrost-mount/` | Mount each MinIO server whole, with its buckets as folders: a drive letter on Windows, `~/rclone-mounts/<server>` on macOS and Linux. Read-only. |

Both apps share the backend defined in `shared/bifrost_backend` (LDAP, rclone, SMB, S3). They also share part of the frontend in `shared/bifrost_frontend`, both imported as packages in each app's `main.py`.

---

## Requirements

- **Nexica VPN** (Forticlient) must be active.

**Binary dependencies**

Dependencies such as the `rclone` binary or the `fuse-t` framework (macOS only, used by `bifrost-mount`) are bundled inside the executable — no manual installation needed.

On Windows, `bifrost-mount` additionally requires **WinFsp** installed on the system (it cannot be bundled because it includes a kernel driver). If missing, the app detects its absence when mounting and offers to download and install the latest official version from [github.com/winfsp/winfsp](https://github.com/winfsp/winfsp/releases) (requires admin rights). Manual installation from [winfsp.dev](https://winfsp.dev) is also valid.

---

## Documentation

| Audience | Where | Language |
|---|---|---|
| Users (researchers, lab staff) | [docs/user/README.md](docs/user/README.md) | English |
| Developers and maintainers | [docs/development/README.md](docs/development/README.md) | Spanish |
| Coding agents | [AGENTS.md](AGENTS.md) and [docs/agent/README.md](docs/agent/README.md) | English |

The documentation is kept up to date with the `docs-update` skill (`/docs-update`).
This README is a quick reference for running and packaging the apps.

---

## Repository structure

```
bifrost-mount/            # MinIO folder mounting app
  src/
    main.py               # GUI (Flet). Entry point: startup, technical log, navigation, exit cleanup
    views/                # servers.py + server_card.py: one card per MinIO server; winfsp_dialog.py
    config.py             # APP_INFO
    version.py
    assets/bin/           # Bundled binaries (rclone) — downloaded, not versioned
  frameworks/             # fuse-t framework (macOS) — downloaded, not versioned
  pyproject-template.toml # Template; pyproject.toml is generated locally
  installer.iss           # Inno Setup (Windows installer)
  build-macos.sh

bifrost-transfer/         # Data copy app (desktop + web)
  src/
    main.py               # GUI (Flet). Entry point: web-mode detection, navigation, OOD ASGI app
    web_session.py        # Web-mode session store
    views/                # shares (NetApp), rclone_browser, local_fs, copy, tag_manager
    meta_fields.py        # Metadata profiles, lab filter
    config.py             # APP_INFO
    version.py
    assets/bin/           # Bundled binaries (rclone) — downloaded, not versioned
    storage/              # Temporary transfer data
  pyproject-template.toml
  installer.iss
  build-macos.sh

shared/                   # bifrost-shared package
  bifrost_backend/        # Shared business logic (LDAP, STS, rclone, SMB, S3)
    backend.py            #   facade re-exporting common/, mount/ and transfer/
    common/               #   auth, constants, rclone, logs, shutdown, updates... and the security modules:
                          #   perfiles_rclone (in-memory rclone profiles), secreto (password wrapper),
                          #   duracion_sts (credential lifetime), ldap_server (verified LDAPS), proceso_seguro (no core dumps)
    mount/                #   mounting of MinIO servers (s3_mount, mount_points, processes, preflight...)
    transfer/             #   copy/check, SFTP, SMB (NetApp), S3 tags, LDAP groups
  bifrost_frontend/       # Theme, shared Flet components and shared views
    frontend.py           #   facade re-exporting theme.py, components.py and views/
    views/                #   login, minio, entrada (post-login load), credentials, margen (credential margin before a
                          #   long operation), password_dialog, renew_dialog, update
  linux-assets-downloader.sh
  macos-assets-downloader.sh
  macos-rclone-downloader.sh
  windows-assets-downloader.sh

docs/                     # agent/ (English), development/ (Spanish), user/ (English)
AGENTS.md                 # Entry point for coding agents
old/                      # Legacy scripts (do not use)
build-windows.ps1         # Local Windows build or run (flet build / flet run with -run)
ood-app-bifrost/          # Git submodule: Open OnDemand app that launches the bifrost-transfer job
.github/workflows/main.yml  # CI: macOS/Windows build + release
```

---

## Metadata profiles (bifrost-transfer)

Metadata tags are organized in **profiles**. Both the copy form and the Tag Manager use the same profiles:

- **IRB Standard** — general metadata fields: project, host machine, sample type, data types, requester, research group.
- **Histopathology IRB Core Facility** — specialized fields for histopathology data: owner, users, date, instrument, species, sample type, sample origin, magnification, channels.
- **Advanced Genomic Technologies IRB Core Facility** — specialized fields for genomics data: owner, users, date, application, library kit, species, sample type and comments (optional).

The name of the profile is stored in the `provider` tag of every object, so the profile in use is always identifiable. The Provider field is filled in automatically and cannot be edited. Fields marked with `*` are required: the copy or the tag application does not start until they are filled in.

### Copy form

When uploading data, select a metadata profile from the dropdown at the top of the METADATA section. Fill in the fields and the tags will be applied automatically to the uploaded objects. Switching profiles clears the current fields (a confirmation dialog appears if any field has data).

The metadata fields, the copy/check buttons and the log panel only appear once a destination bucket has been selected in the browser.

The destination bucket browser includes a **"Filter by lab…"** field that lets you filter the bucket list by laboratory acronym. Start typing a lab name or acronym to see suggestions; select one to show only that lab's buckets. The filter disappears when navigating inside a bucket and reappears when returning to the root.

### Tag Manager

The Tag Manager lets you browse buckets, folders, and files in S3 and apply metadata tags in bulk — without re-uploading any data. Select a profile, fill in the fields, and apply the tagset to a file, a folder, or an entire bucket prefix.

When you select an individual file, if its existing tags match a known profile, the editor automatically switches to the profile view with the values pre-filled — so you can review and edit them using the same dropdowns, date pickers, and multi-value fields used during upload. A **"Show raw tags"** button lets you switch back to the raw key/value list at any time.

The Tag Manager bucket browser also includes the same **"Filter by lab…"** field, which works identically to the one in the copy form.

Like the copy screen, it has a **LOGS** panel and saves a report of each operation (`reports/tags-<date>.log`). Errors open a window with what happened and what to do (**Try again** / **Cancel**); a folder can be stopped with **Cancel** while its tags are being applied, and a file's editor only opens once its current tags have been read.

## Sign-in and credentials

After the LDAP check, both apps go straight to the servers screen (the MinIO server list in bifrost-transfer, the server cards in bifrost-mount). The screen appears at once but is **disabled until the credentials of every MinIO server have arrived**: each server shows "Getting credentials..." and then how long they last, or why they could not be obtained ("password not accepted", "could not connect"; the login waits at most 10 s per server). A server that failed can still be chosen and asks for the password when it is used. In web mode (Open OnDemand) the NetApp share list is prepared at the same time, in the background: it does not block the screen, and the **NetApp** button shows a loading indicator if it is pressed before the list is ready.

Security model:

- **No `rclone.conf`.** MinIO, NetApp (SMB) and SFTP credentials live only in memory (`bifrost_backend/common/perfiles_rclone.py`) and each rclone process receives just the profiles it needs through `RCLONE_CONFIG_<PROFILE>_<KEY>` environment variables. Nothing is written to, or read from, the user's rclone configuration file.
- **The password is dropped after sign-in** (it is wrapped in `Contrasena`, `common/secreto.py`, so it does not leak into logs or tracebacks). When it is needed again (renewing credentials, mounting a NetApp share, a long operation whose credentials are about to expire) a password dialog asks for it and checks it against LDAP.
- **LDAPS with a verified certificate**: the login sends the password only to `irbedir3`, whose certificate must be signed by the IRB CA bundled in `common/ldap_server.py`; if it cannot be verified the connection is cut before anything is sent.
- **Core dumps are disabled** at startup (`common/proceso_seguro.py`) so that a crash does not write the memory, with the passwords and credentials in it, to disk.
- **Back to login closes the session**: it discards the credentials in memory and, after confirmation, unmounts what was mounted.

Credential lifetime (`shared/bifrost_backend/common/constants.py`, `common/duracion_sts.py`): `STS_DURACION_DIAS = 7` on the user's machine; inside a Slurm job (Open OnDemand) it is what is left of the job, between 15 minutes and 7 days (MinIO's limits), and they are never renewed. `STS_MARGEN_DIAS = 3`: before launching a copy or a check, credentials with less than that left are offered for renewal (the sign-in always requests fresh ones); `STS_MARGEN_MONTAJE_DIAS = 1` is the margin before mounting. In Open OnDemand the margin is zero: they are only requested again if they already expired.

## Mounting (bifrost-mount)

After signing in, bifrost-mount shows one card per MinIO server (`minio`, `minio-archive`, `irbminio`). **Mount** (or a double-click on the card) mounts the whole server, read-only, with its buckets as folders: on Windows in the first free drive letter (`X:\<bucket>`), on macOS and Linux in `~/rclone-mounts/<server>/<bucket>`. Each card shows how long the server's MinIO credentials last and where it is mounted, and has **Unmount** and **Renew credentials**; credentials are renewed automatically when mounting if they have less than a day left, and if the renewal fails (for example without VPN) the screen offers **Try again** and **Back to servers**. Every screen has a back button at the top left and shows the signed-in user at the top right. **Back to login** asks to unmount whatever is mounted and closes the session. Closing the app unmounts the servers it mounted. Folder listings are cached for 12 hours, so a file just added to MinIO may need an unmount and mount to appear. User guide: [docs/user/mount-buckets.md](docs/user/mount-buckets.md).

---

## Auto-update

When a new release of bifrost-mount or bifrost-transfer is available, the app asks the user whether they want to upgrade. If so, the new release is downloaded from this git repo.

It only happens in the desktop apps built by CI. It never checks on Linux or on the cluster (Open OnDemand: transfer in web mode, mount in DCV sessions, `BIFROST_CLUSTER=1`), where ITS installs the code and releases have no Linux binaries, nor with the development version (`0.0.0.dev`), unless it is forced with `--update` (see "Running the app").

> **macOS:** releases include `bifrost-<app>-macos.dmg` (Apple Silicon) and
> `bifrost-<app>-macos-intel.dmg` (Intel). Autoupdate
> downloads the build matching the Mac's architecture (arm64 →
> `bifrost-<app>-macos.dmg`, Intel → `bifrost-<app>-macos-intel.dmg`). Intel
> Macs still on a release older than the Intel builds must install
> `bifrost-<app>-macos-intel.dmg` once, manually, from the release page.
>
> **Windows:** releases include the signed installer as a loose `.exe` and inside
> `.zip` files (browsers warn when downloading an `.exe`, not a `.zip`).
> Autoupdate downloads `bifrost-<app>-windows.zip`, extracts the installer and
> runs it; the loose `.exe` is kept for older versions, which still download it.

### Versioning

One version for both apps, [SemVer](https://semver.org) `MAJOR.MINOR.PATCH`, computed by CI (`.github/scripts/next_version.py`) from the conventional commits since the last release (the highest `vX.Y.Z` tag):

| Commits since the last release | Next version |
|---|---|
| any `!` (`feat!:`) or `BREAKING CHANGE:` in the body | major (`1.4.2` → `2.0.0`) |
| any `feat` | minor (`1.4.2` → `1.5.0`) |
| only `fix`, `perf`, `revert`, `build` | patch (`1.4.2` → `1.4.3`) |
| only `docs`, `style`, `refactor`, `test`, `ci`, `chore` | no release |
| `Release-As: X.Y.Z` in a commit body | exactly that version (it must be greater than the last release) |

Only `main` publishes a release (`vX.Y.Z`, with the commits as notes). Builds of other branches, or of `main` with nothing to release, carry `<last release>.<run number>` (e.g. `1.1.0.412`): newer than their release for the autoupdate, older than the next one. Every push to `develop` also replaces a single prerelease, **Develop: vX.Y.Z.N** (tag `develop-latest`), to download the current test build from the releases page; the apps never update to it (they only read the `Latest` release). To force a version, push an empty commit to the branch that goes to `main`:

```bash
git commit --allow-empty -m "chore(release): publica la 2.0.0" -m "Release-As: 2.0.0"
```

Details: [docs/development/build-and-ci.md](docs/development/build-and-ci.md).

---

## Running (development)

Steps are the same for both apps. Run from the app folder (`bifrost-mount/` or `bifrost-transfer/`).

### First time — create the virtual environment:

1. Create a copy of `pyproject-template.toml` named `pyproject.toml` inside each app folder (`bifrost-mount/` and `bifrost-transfer/`).
2. Update the `__BUILDPATH__` variable in `pyproject.toml` to point to your local absolute path:

```bash
# Inside bifrost-mount/ or bifrost-transfer/
cp pyproject-template.toml pyproject.toml

# Replace placeholder with current path:
sed -i '' "s|__BUILDPATH__|${PWD}/..|g" ./pyproject.toml # macOS
sed -i "s|__BUILDPATH__|${PWD}/..|g" ./pyproject.toml   # Linux / Git Bash

# Sync Python virtual environment
uv sync

# Activate virtual environment
source ./.venv/bin/activate          # macOS / Linux
```

On Windows (PowerShell), generate `pyproject.toml` as UTF-8 **without BOM**
(with `Set-Content -Encoding utf8`, PowerShell 5.1 adds a BOM and `flet run`
fails with `TOMLDecodeError`):

```powershell
# Inside bifrost-mount\ or bifrost-transfer\
$utf8 = New-Object System.Text.UTF8Encoding $false
$toml = [IO.File]::ReadAllText("$PWD\pyproject-template.toml", $utf8).Replace('__BUILDPATH__', ((Resolve-Path ..).Path -replace '\\','/'))
[IO.File]::WriteAllText("$PWD\pyproject.toml", $toml, $utf8)
uv sync
.\.venv\Scripts\Activate.ps1
```

On Windows, `build-windows.ps1` can do all of this for you (it also downloads
the assets and reinstalls `bifrost-shared`). Run it from the repo root; without
`-app` it uses `bifrost-mount`:

```powershell
.\build-windows.ps1 -app bifrost-transfer -run   # prepare the app and run it (uv run flet run)
.\build-windows.ps1 -app bifrost-transfer        # prepare the app and build it (flet build windows)
```

#### Downloading binaries and assets (`rclone` / `fuse-t`)

Run the appropriate script from inside the target app folder (`bifrost-mount/` or `bifrost-transfer/`):

##### For `bifrost-mount`:
```bash
cd bifrost-mount/src
# macOS
bash ../../shared/macos-assets-downloader.sh

# Linux
bash ../../shared/linux-assets-downloader.sh

# Windows (Git Bash)
bash ../../shared/windows-assets-downloader.sh
```
##### For `bifrost-transfer`:
```bash
cd bifrost-transfer/src
# macOS
bash ../../shared/macos-rclone-downloader.sh

# Linux
bash ../../shared/linux-assets-downloader.sh

# Windows
bash ../../shared/windows-assets-downloader.sh
```

> **macOS:** the macOS scripts download the `rclone` build matching the machine's
> architecture (`arm64` on Apple Silicon, `amd64` on Intel, detected via `uname -m`
> — overridable with the `RCLONE_ARCH` env var). No Rosetta is needed.

### Working with shared code (`bifrost-shared`)

Both apps depend on `bifrost-shared` (located in `shared/`).

> **Why run `--reinstall-package`?**
> When you modify files inside the `shared/` directory during local development, `uv` or Python's package manager may still use the previously cached/built version installed in `.venv`.
>
> Running the command below forces `uv` to completely reinstall `bifrost-shared` from the local `shared/` directory into your virtual environment. Use this whenever:
> - You make changes inside `shared/` (e.g., in backend or frontend logic) and want to test them in `bifrost-mount` or `bifrost-transfer`.
> - You switch git branches that contain different versions of the shared code.

```bash
uv sync --reinstall-package bifrost-shared
```

### Running the app (each time)
Each time — load the virtual environment and run.


```bash
# Activate the virtual environment
source .venv/bin/activate # macOS / Linux
source .venv/Scripts/activate # Windows (Git Bash)
.\.venv\Scripts\Activate.ps1 # Windows (PowerShell)
.\.venv\Scripts\activate.bat # Windows (Command Prompt - CMD)

# Launch Flet from the app directory (bifrost-mount/ or bifrost-transfer/)
flet run
```


To see the update screen (both apps), launch the app with Python from its folder
— `flet run --update` does not work, `flet run` rejects arguments it does not know:
```bash
python src/main.py --update
```

The development version (`0.0.0.dev`, the one in the repo's `version.py`) never
checks for updates, but `--update` forces the check, so any release is newer and
the update screen appears (except on Linux or with `BIFROST_CLUSTER=1`, where it
never checks). **"Update now" really installs the release** (on macOS it replaces
`/Applications/bifrost-<app>.app`); click "Continue anyway" to only look. The
username field of the login is always editable, so no option is needed to sign
in as a different user.

`bifrost-transfer` also supports web mode (Open OnDemand / Linux cluster):
```bash
flet run --web                              # Web mode for local development
BIFROST_CLUSTER=1 python src/main.py --web  # Simulate OOD production mode
```

With Flet 0.84, `flet run --web` fails with
`ModuleNotFoundError: No module named 'flet_desktop'` if `flet run` (desktop)
has never been run in that virtual environment; it also installs extra
packages (`flet-web`, `fastapi`, …) in it. Alternative, from
`bifrost-transfer/`, serving on port 8000 (open `http://localhost:8000` in the
browser; change the port with `FLET_SERVER_PORT`):

```bash
FLET_FORCE_WEB_SERVER=true python src/main.py --web
```

---

## Packaging

`flet build` uses the parameters defined in each app's `pyproject.toml`.

If virtual environment packages are updated add them into `pyproject.toml`:
```bash
uv add <package>
```

The Windows installer uses Inno Setup, which packages the entire folder generated by flet into a single `.exe`. The configuration file is `installer.iss`.

---

## BIFROST OOD — Web mode (OpenOnDemand)

This section documents the web mode architecture, used on the cluster via OpenOnDemand. It is substantially different from desktop mode and has its own session management, threading, and WebSocket resilience.

---

### How it launches on OOD

OpenOnDemand starts BIFROST as a standard Python process, passing `main.py` as an ASGI module. Flet detects it is being imported (not run as `__main__`) and activates web mode automatically.

The condition in the code is:

```python
IS_CLUSTER = os.environ.get("BIFROST_CLUSTER") == "1"
IS_WEB = ("--web" in sys.argv) or (__name__ != "__main__") or IS_CLUSTER
```

This means:
- If OOD imports `main.py` as an ASGI module → `__name__ != "__main__"` → `IS_WEB = True`
- If launched manually with `flet run --web` → `"--web" in sys.argv` → `IS_WEB = True`
- If `BIFROST_CLUSTER=1` is set in the environment → `IS_CLUSTER = True` and `IS_WEB = True`

**Why two variables.** `IS_WEB` answers "is there a browser?"; `IS_CLUSTER` answers
"is Hypercorn serving this under OOD?". Local web development (`flet run --web`)
is web but not the cluster:

| How it starts | `IS_WEB` | `IS_CLUSTER` |
|---|---|---|
| Desktop (`python main.py`) | False | False |
| Local web dev (`flet run --web`) | True | False |
| Cluster OOD (Hypercorn) | True | True |

`IS_CLUSTER` gates what must only happen on the cluster: building the `FastAPI`
app that Hypercorn loads as `main:app` (with `IS_WEB` it would clash with the server
Flet starts in local dev), and who manages shutdown (`server_managed`). That is why
`ood-app-bifrost/template/script.sh.erb` exports `BIFROST_CLUSTER=1`: without it
`main:app` does not exist and Hypercorn fails at startup.
- In addition, `main(page)` sets `IS_WEB = IS_WEB or page.web`: if Flet serves
  the page over the web, web mode is enabled even without `--web`

`IS_WEB` is computed only in `bifrost-transfer/src/main.py` (it depends on
`__name__`). The modules that were moved out of `main.py` and read it
(`web_session.py`, `views/shares.py`, `views/copy.py`, `views/tag_manager.py`, `views/rclone_browser.py`)
receive its value through `_propagar_is_web()`.

The ASGI server Flet uses for web mode is **Hypercorn**, which runs a single asyncio event loop for the entire application. Each browser tab opens an independent WebSocket with its own `page` instance.

For local development in web mode:

```bash
flet run --web
```

To simulate OOD production mode (with the NetApp flow, button **NetApp**):

```bash
BIFROST_CLUSTER=1 python src/main.py --web
```

---

### Session architecture (`_WEB_SESSIONS`)

In desktop mode, when the user closes the window the process dies. In web mode the Hypercorn process stays alive — the user can close the tab, the WebSocket connection breaks and Flet destroys the `page` object, but the rclone process that was running **keeps running**.

To handle this, `_WEB_SESSIONS` (defined in `bifrost-transfer/src/web_session.py`) is a global in-memory dictionary indexed by `username`:

```python
_WEB_SESSIONS: dict[str, dict] = {}
```

The TTL of a session is the lifetime of the Hypercorn process (i.e., the lifetime of the OOD job). The LDAP password is **never** stored here, and neither are the credentials: `perfil_rclone` is only the *name* of the rclone profile, whose credentials live in memory (see "Sign-in and credentials") and are requested again on restore.

Each entry contains:

| Field | Type | Description |
|---|---|---|
| `servidor_minio` | `str` | Selected MinIO server name |
| `perfil_rclone` | `str` | Corresponding rclone profile |
| `endpoint` | `str` | S3 endpoint URL |
| `extra_config` | `dict\|None` | Extra rclone config (if applicable) |
| `copy_log_buffer` | `list[str]` | All log lines since the copy started |
| `copy_origen` | `str` | Source path of the last copy |
| `copy_destino` | `str` | Destination path of the last copy |
| `copy_proceso` | `dict` | `{"proc": Popen \| None, "cancelled": bool, "status": "running" \| outcome}` — the live rclone subprocess and the state of the last copy/check; shared by reference across pages |
| `copy_log_callbacks` | `list[Callable]` | `log()` functions of currently subscribed pages |

#### Session management functions

- `_ws_save(usuario, state)` — saves/updates the session when navigating to the copy view
- `_ws_load(usuario)` → `dict | None` — returns the session if complete enough to restore (has `perfil_rclone` and `endpoint`)
- `_ws_clear(usuario)` — deletes the session; also cancels any pending throttle timer and clears callbacks to avoid firing on dead pages. There is no logout: it is used when a different username signs in, both when a previous session is being restored and on a normal login (the old session is discarded and the normal flow follows)

---

### Reconnection flow

When the user closes and reopens the tab:

1. Flet assigns a new `page` with a new WebSocket
2. `main(page)` re-executes from scratch for that page
3. On reaching login, `go_login()` (default `resume=True`) checks if a session exists for `_LAST_WEB_USER[0]`
4. If so, shows the login with `username` pre-filled and the `on_login_success_with_restore` callback
5. The user only enters the **password** (LDAP re-auth), skipping MinIO server selection; with that password the credentials of all servers (and, in OOD, the NetApp share list) are requested again, showing a simple "Signing you in..." wait
6. If the password is correct, jumps directly to the copy view (`_build_copy_content`)
7. `_build_copy_content` detects the active session and launches the `_replay` thread

This restore only happens when the tab is reopened. The **Back to login** button of the server selection calls `go_login(resume=False)`: a normal login that goes to the server selection (with the restore, signing in again would skip it and return to the copy view with the previous server). The session is kept for the same user, so a running copy stays attached when that server is chosen again; if another user signs in, the previous session is discarded (`_ws_clear`).

The `_replay` thread:
- Waits 200 ms for the control tree to stabilize
- Shows a reconnection banner with the current status
- Replays the last 200 lines from the buffer (the full log of each operation is in its report)
- If `copy_proceso["status"]` is `"running"`, starts the page's progress ticker, which shows the progress block, restores the Cancel button and re-enables the buttons when the operation ends
- `copy_proceso["status"]` says whether the last copy/check is still running or how it ended (`ok`, `partial`, `differences`, `failed`, `cancelled`…); a matching message is shown

---

### Log dispatcher and throttle (`_dispatch_log`)

The problem: rclone with 8 parallel transfers generates >15 log lines per second. Without throttling, each line would trigger an individual `page.update()`, saturating Hypercorn's event loop and preventing new WebSocket connections (the symptom was that reconnecting during a copy would hang forever at "checking for updates").

The solution is a dispatcher with a 150 ms throttle:

```
_dispatch_log(msg)
    │
    ├── Append to copy_log_buffer (capped at 5000 entries)
    ├── Append to _dispatch_pending
    │
    ├── If ≥ 150 ms since last flush → immediate flush
    └── If not → arm threading.Timer(0.2s) if none pending
                        │
                        └── _flush_log_callbacks()
                                │
                                └── Iterate copy_log_callbacks → cb(combined_lines)
                                        │
                                        └── log(msg) → ui_call(page, _add) → page.update()
```

`copy_log_callbacks` allows **multiple pages** (e.g. two tabs from the same user) to receive the same log simultaneously. Callbacks that fail (dead page) are removed automatically.

The lock `_dispatch_lock` protects access to `_dispatch_pending` and `_dispatch_last` against race conditions between the timer thread and the rclone thread that also calls `_dispatch_log`.

---

### The `IndexError: list index out of range` bug — what it was and why it's fixed

#### Symptom

```
Unhandled error in 'on_app_lifecycle_state_change' handler
...
File "object_patch.py", line 889, in _compare_lists
    target_key = dst_keys[i]
                 ~~~~~~~~^^^
IndexError: list index out of range
```

Occurred when focusing/unfocusing the browser tab while a copy was running, and especially frequently when starting a copy (the Copy button triggers a destination browser refresh).

#### Root cause

Flet maintains a "snapshot" of the previous control tree and, on each event, computes a diff (`ObjectPatch.from_diff`) to send only changes to the client. That diff walks the control lists (`controls`) **on the asyncio event loop thread**, without any lock.

The original code used `page.run_thread(fn)` for all UI updates from background threads (log callbacks, folder browser, etc.). `run_thread` launches `fn()` in a `ThreadPoolExecutor` that runs **in true parallel** with the asyncio event loop.

The collision:

```
asyncio event loop (diff walker):   counts controls: 0, 1, 2, 3, 4...
ThreadPoolExecutor worker:                                  ← controls.clear()
asyncio event loop (diff walker):                    ...5? → CRASH (list is empty)
```

Python's GIL doesn't help here because the diff iteration and `.clear()` span multiple bytecode opcodes between which the GIL can switch threads.

#### Fix

`page.run_thread(fn)` was replaced with `page.run_task(async_wrapper)` in `ui_call`:

```python
def ui_call(page: ft.Page, fn: Callable) -> None:
    async def _wrapper():
        fn()
    page.run_task(_wrapper)
```

`page.run_task` uses `asyncio.run_coroutine_threadsafe(coro, loop)`, which enqueues the coroutine in the **same single-threaded event loop** where the diff walker runs. Asyncio is cooperative: a coroutine only yields at an `await`. Since `_compare_lists` contains no `await`, it can never be interrupted by an enqueued coroutine — the diff always sees a stable list.

Two `threading.Timer` calls that were directly calling folder navigation functions without going through `ui_call` were also fixed:

```python
# Before (incorrect — timer thread mutates controls directly):
threading.Timer(0.1, dest_browser_refresh).start()
threading.Timer(0.1, refresh_fn).start()

# After (correct — enqueued in asyncio):
threading.Timer(0.1, lambda: ui_call(page, dest_browser_refresh)).start()
threading.Timer(0.1, lambda: ui_call(page, refresh_fn)).start()
```

#### General rule

> **Every mutation of `control.controls` or call to `page.update()` from outside Flet's event loop must be wrapped in `ui_call(page, fn)`.**

The only places where `page.update()` can be called directly without `ui_call` are Flet event handlers (buttons, dialogs, etc.) because Flet already executes them as asyncio tasks.

---

### Reports of each copy and check

At the end of each copy or check, the app saves a report (header, what the user saw and the full list of
files with problems) with `report_path()`: on desktop in `<log folder>/reports/`
(`~/Library/Logs/bifrost/transfer/reports/` on macOS), in web mode in the Open OnDemand session folder
(`$BIFROST_SESSION_DIR/reports/`, next to `output.log`). The last 30 reports of each type are kept. See
`docs/development/operations.md` for the technical log.

---

### Environment variables

| Variable | Value | Effect |
|---|---|---|
| `BIFROST_CLUSTER` | `1` | Sets `IS_CLUSTER` (and so `IS_WEB`): OOD production signal; builds the FastAPI/Hypercorn `app`. Distinct from `IS_WEB`, see "How it launches on OOD" |
| `BIFROST_NO_LDAP` | `1` | Skips LDAP validation at login. Applies to both apps. For machines without LDAP access but with MinIO access (e.g. IVIS). The user still enters username + password (required for STS). The header badge shows `DESKTOP (NO LDAP)`. Set as a Windows system variable (`setx BIFROST_NO_LDAP 1 /M`) so it applies to all users. |
