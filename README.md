<p align="center">
  <img src="assets/brasa.svg" alt="Brasa logo" width="84" height="84">
</p>

<h1 align="center">Brasa</h1>

<p align="center">
  A lightweight, privacy-focused Linux web browser built with <strong>PySide6</strong> and <strong>Qt WebEngine</strong>.
</p>

---

Brasa is a desktop browser for Linux designed around low memory usage, Wayland-friendly native UI, and built-in privacy tools — with no Python dependencies beyond `PySide6`.

> **Note:** The browser interface is currently in Brazilian Portuguese (`pt-BR`).

## Features

### Tabs & Memory Control
- **Automatic tab suspension:** Freezes and discards idle background tabs under configurable memory caps (512 MiB to 16 GiB, or unlimited) while protecting pinned tabs, audio tabs, and pages with unsaved form input.
- **Live memory monitor:** Inspects process-tree RAM usage (PSS/RSS) and lets you suspend background tabs on demand.
- **Temporary tabs:** Off-the-record tabs (`Ctrl+Shift+E` / `--temporary`) with configurable auto-expiration (5–60 minutes) that keep no history, cookies, extensions, or saved credentials.
- **Pinned tabs & session restore:** Compact pinned tabs locked to the left edge, session restore across restarts, and recently closed tab reopening (`Ctrl+Shift+T`).
- **Start page drawn natively in Qt:** Fast startup with customizable accent colors, wallpaper toggle, and quick shortcuts — zero remote asset requests.

### Ad & Tracker Blocker
- **Adblock Plus / uBlock Origin filter engine:** Supports network rules (`||domain^`, `$third-party`, `$script`, `$image`, `$stylesheet`, `$xhr`, `$subdocument`, `$media`, `$domain=`, exceptions `@@`), hosts lists, and cosmetic filters (`##`, `#@#`).
- **Offline protection out of the box:** Includes a built-in tracker blocklist plus optional subscriptions (EasyList, EasyPrivacy, uBlock Filters, Peter Lowe's list, EasyList Português) and custom filter lists.
- **Per-site controls & element picker:** One-click site allowlisting, live blocked-request log, and an interactive visual element picker.

### Encrypted Password Manager
- **AES-256-GCM local vault:** Encrypts saved credentials and "never save" exceptions atomically (`0600`) using system OpenSSL `libcrypto`.
- **Linux Secret Service + master password fallback:** Stores the vault key in KDE KWallet / GNOME Keyring via `libsecret` when available, or falls back to a `scrypt`-derived master password with manual lock.
- **Isolated autofill & generator:** Runs form detection and filling inside Qt WebEngine's isolated `ApplicationWorld`, includes a strong password generator, and supports CSV import/export.

### End-to-End Encrypted Cloud Sync
- **Zero-knowledge sync:** Compresses and encrypts sync payloads client-side with AES-256-GCM (`scrypt`), supporting **WebDAV** (Nextcloud, OwnCloud, etc.) or any **synced folder** (Syncthing, Dropbox, Nextcloud client, etc.).
- **3-way merge with tombstones:** Syncs bookmarks, preferences, shortcuts, per-domain zoom, translation exceptions, adblock rules, and optionally the unlocked password vault across devices.

### Integrated Translation
- **100% local language detection:** Detects page language on-device without sending any text over the network until you explicitly trigger translation.
- **On-demand page & selection translation:** Progressive text-node translation (skipping `<code>`, `<pre>`, form inputs, and `translate="no"`) with instant restore to original text.
- **Configurable providers:** Supports Google Translate, MyMemory, or a self-hosted **LibreTranslate** instance.

### Extensions & DRM
- **Chrome/Chromium extensions (MV2 & MV3):** Powered by `QWebEngineExtensionManager` — install unpacked directories, `.crx` (CRX2/CRX3), or `.zip` packages, open action popups and options pages, and keep extensions isolated from temporary tabs.
- **Widevine DRM:** Automatically detects installed `libwidevinecdm.so` binaries on the system, supports importing `.so`/`.zip`/`.crx` packages or downloading the CDM on demand, and includes an EME diagnostic check.

### Privacy & Desktop Integration
- **DNS-over-HTTPS (DoH):** Choose between System DNS, Cloudflare, Quad9, or Google.
- **HTTP(S)-only address bar:** Blocks `file://` navigation and embedded credentials in URLs.
- **Single-instance IPC:** Opening links from the desktop or CLI forwards them directly to the running window over a user-private Unix socket.
- **Full desktop toolbox:** SQLite bookmarks & history (with HTML import/export), bookmarks bar, downloads manager, per-domain zoom, find-in-page, save-as-PDF, built-in inspector + Chromium DevTools (`F12`), screen-sharing picker, HTTP auth prompt, File System Access prompt, and `.desktop` launcher installer.

## Requirements

- **Linux** (Wayland or X11)
- **Python 3.10+**
- **PySide6** with **Qt WebEngine** (Qt 6.10+ recommended for extension management and secure DNS APIs)
- **OpenSSL (`libcrypto`)** — included on standard Linux distributions
- **Optional:** `libsecret` + PyGObject (`gi.repository.Secret`) for system keyring integration (falls back to master password if unavailable)

## Installation

### Fedora / Nobara (DNF)

Install the RPM package directly from [GitHub Releases](https://github.com/FelipeVilas/Brasa/releases):

```bash
sudo dnf install https://github.com/FelipeVilas/Brasa/releases/download/v0.1.0/brasa-0.1.0-1.noarch.rpm
```

An RPM spec file ([`packaging/brasa.spec`](packaging/brasa.spec)) and COPR build recipe ([`.copr/Makefile`](.copr/Makefile)) are also included for building locally with `rpmbuild` or publishing via Fedora COPR.

### Arch Linux (PKGBUILD)

Build and install locally using the included [`packaging/PKGBUILD`](packaging/PKGBUILD):

```bash
git clone https://github.com/FelipeVilas/Brasa.git
cd Brasa/packaging
makepkg -si
```

### From Source

```bash
git clone https://github.com/FelipeVilas/Brasa.git
cd Brasa
```

If `PySide6` is not installed system-wide, create a local virtual environment (the `./brasa` launcher detects `.venv` automatically):

```bash
python3 -m venv .venv
.venv/bin/pip install PySide6
```

Run Brasa:

```bash
./brasa
```

You can also pass URLs or launch directly into a temporary tab:

```bash
./brasa https://example.com
./brasa --temporary
```

### Desktop Entry Installation

To add Brasa to your application menu and register it as an `http`/`https` handler:

```bash
./instalar-desktop.sh
```

To uninstall the desktop entry and icon:

```bash
./instalar-desktop.sh --desinstalar
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+T` / `Ctrl+W` | New tab / Close tab |
| `Ctrl+Shift+E` or `Ctrl+Shift+N` | New temporary tab |
| `Ctrl+Shift+T` | Reopen last closed tab |
| `Ctrl+Tab` / `Ctrl+1`–`9` | Switch tabs |
| `Ctrl+L` / `Alt+D` / `F6` | Focus address bar |
| `Ctrl+R` / `Ctrl+Shift+R` | Reload / Hard reload |
| `Ctrl+D` / `Ctrl+Shift+B` | Toggle bookmark / Bookmarks bar |
| `Ctrl+Shift+O` / `Ctrl+H` | Bookmarks / History |
| `Ctrl+Shift+P` / `Ctrl+Shift+L` | Password manager / Trigger autofill |
| `Ctrl+Shift+Y` | Translate page |
| `Ctrl+Shift+X` | Extensions manager |
| `Ctrl+F` / `Ctrl+G` | Find in page / Next match |
| `Ctrl+J` / `Ctrl+P` | Downloads / Save as PDF |
| `Ctrl+M` | Mute/unmute tab |
| `Ctrl++` / `Ctrl+-` / `Ctrl+0` | Zoom in / Zoom out / Reset zoom |
| `F12` or `Ctrl+Shift+I` | Developer Tools / Inspector |
| `F11` / `Ctrl+,` | Fullscreen / Preferences |

## Project Structure

```text
.
├── app.py                # Entry point, single-instance IPC, CLI handling, Widevine bootstrap
├── browser.py            # Main window, tab lifecycle, dialogs, menus, and shortcuts
├── chrome.py             # Native tab strip, toolbar, popups, and find bar
├── pages.py              # Profile ownership, tab state, and unsaved-input tracking
├── engine.py             # Address resolution, DoH configuration, request interceptor, RAM stats
├── adblock.py            # ABP/uBlock filter compiler, cosmetic injection, subscriptions, picker
├── passwords.py          # AES-256-GCM vault, Secret Service / scrypt, autofill, CSV I/O
├── sync.py               # E2EE cloud sync (WebDAV & synced folder) with 3-way merge
├── translator.py         # Local language detection and progressive page/selection translation
├── extensions.py         # QWebEngineExtensionManager integration, CRX/ZIP unpacker, UI
├── widevine.py           # Widevine CDM discovery, ELF/manifest validation, installer, EME check
├── library.py            # SQLite bookmarks & history, HTML import/export
├── downloads.py          # Session download manager
├── preferences.py        # Preferences storage, session persistence, settings dialog
├── home.py               # Native Qt start page
├── design.py             # Palette, themes, and inline SVG icon renderer
├── assets/               # Application icon and start page artwork
├── packaging/            # RPM spec (Fedora/COPR) and Arch PKGBUILD
├── tests/                # Unit and end-to-end test suite
├── brasa                 # Launcher script
├── brasa.desktop         # Freedesktop desktop entry
└── instalar-desktop.sh   # Desktop integration installer/uninstaller
```

## Running Tests

Run the full unit and end-to-end test suite headlessly using Qt's offscreen platform:

```bash
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests
```

## Data Storage & Security

- Profile data is stored under `$XDG_DATA_HOME/Brasa` (default `~/.local/share/Brasa`) with `0700` directory permissions and `0600` permissions on sensitive files (`senhas.vault`, `sync.json`).
- Temporary tabs run in in-memory off-the-record profiles and discard all session state upon closing or expiration.

## License

Released under the [MIT License](LICENSE).
