# Conduit: macOS -> Linux migration plan (Phase 1 audit + Phase 2 design)

Status: **approved 2026-12-14** (GTK4/libadwaita + Rust, reusing upstream's Rust host services; inherited
Release workflow disabled on GitHub). This file is kept up to date as work lands; see the progress log at
the end.

Audited: `Sandeepkg123/conduit-linux` at `9afdadd`, plus the original project's unmerged `linux` and
`windows` branches (read-only reference clone). Date: 2026-12-13.

What was read:

- In full: `CLAUDE.md`; `AGENTS.md` (diffed against `CLAUDE.md`, it mirrors the same rules); the
  manifests of all crates; the `conduit-ffi` public API.
- From `docs/HANDOFF.md`: sections 4-7 (architecture, feature inventory, protocol/RPC list, OEM quirks,
  bug register) and 10.8-12. Sections 8-9 (commit history and Mac perf baselines) were only skimmed.
- The Swift app and the Android app were surveyed by file inventory, line counts and targeted greps, not
  read line by line; the port reads each file as its feature is migrated.

---

## 1. Summary

- **The port is feasible without touching the protocol or the Android architecture.** The Rust core
  (`crates/`) has no macOS dependency; it talks to the phone over TCP and spawns `adb`. The Android app
  only needs wording changes ("your Mac" -> "your computer").
- **The macOS app is a 42k-line Swift front end.** About 6k lines of it are pure logic with tests and
  device fixtures: the scrcpy command builder, PC Mode tiling, shell-command builders, the shortcut model
  and similar. These are ported to Rust. The UI is rewritten in GTK4/libadwaita.
- **Upstream already has an unmerged Linux port.** The `linux` branch holds a Flutter app (Dart UI) plus
  a Rust crate `conduit_host` with Linux services: Secret Service credentials, Wayland/X11 clipboard,
  mDNS, adb rules, and X11/XWayland window management. It is based on an older `main` (27 commits
  behind) and was never tested against a phone on Linux. Outside its own `windows/` folder it changed only
  CI, README and contributor docs, not `crates/` or `android/`.
  **Recommendation:** keep GTK4 + Rust as your spec asks, reuse the Linux parts of `conduit_host` (about
  2.7k lines, no Flutter dependency), and use the Dart code only as a second reference.
- **Mostly portable as-is:** pairing, the encrypted tunnel, USB/Wi-Fi failover, notifications, files,
  scrcpy mirroring, camera, app windows, handoff, telemetry.
- **Needs Linux-specific work, with documented limits:** clipboard on GNOME Wayland, global shortcuts on
  GNOME 46, the tray on vanilla GNOME, PC Mode window docking on pure Wayland, and the macOS-only
  "theme studio" sources.
- **Baseline health of the imported code (CI on your repo):** 423 Rust tests and the Swift tests pass on
  the macOS runner. Android: 430 of 431 pass. One fails on the Ubuntu runner:
  `AdbBridgeSessionTest > an unreachable adbd closes the stream with ConnectFailed`, with a
  `SocketTimeoutException`. Upstream's CI passed it on the identical commit (`b2182b3`), so it is flaky
  (timing-sensitive) rather than broken by the import. It gets investigated and fixed in Phase 3.
- **The inherited Release workflow publishes a GitHub Release (macOS DMG + APK) on every code push to
  `main`.** The first run was cancelled before it published anything, and the workflow is now disabled.

---

## 2. Repository audit

### 2.1 Inventory

| Path | Size | What it is | Fate |
|---|---|---|---|
| `crates/conduit-protocol` | 20 files | 12-byte frames, v3 P-256 PFS handshake, ChaCha20-Poly1305, pairing, every RPC codec | **Keep unchanged** (wire-compatible) |
| `crates/conduit-transport` | 24 src + 17 test files | Tunnel state machine, USB-first/Wi-Fi failover, adb hooks, USB watch, ADB bridge, feeds | **Keep**; Linux fixes only if tests show them |
| `crates/conduit-vfs` | 10 files | Path jail, 2 s cache, streaming transfers, in-memory mock phone | **Keep** |
| `crates/conduit-webdav` | 14 files | Loopback WebDAV Class 2 server (Basic auth, Host/Origin checks) | **Keep**; Finder-only quirks reviewed in Phase 5 |
| `crates/conduit-ffi` | 10 files | `ConduitClient` facade with UniFFI attributes for Swift | **Keep as a Rust facade**; drop UniFFI in Phase 5 (section 4) |
| `macos/` | 213 files, 18 MB (15 MB is a font) | Swift 6 / SwiftUI / AppKit app, XcodeGen, SwiftPM tests and fixtures | Port logic and fixtures, then **delete in Phase 5** |
| `android/` | 189 files | Kotlin + Compose companion, 431 unit tests | **Keep**; wording changes only, CI fix |
| `scripts/` | 18 files | Mac build/run/sign scripts, scrcpy build and patches, probes, icon tools, script tests | Split: keep or port the Linux-relevant ones (2.5) |
| `docs/` | `HANDOFF.md` (1,093 lines), audit logs, perf baselines, PC Mode mock-ups | Rewrite `HANDOFF.md` for Linux; drop the author's audit and perf logs |
| `.github/workflows/` | `ci.yml` (macOS + Android jobs), `release.yml` (DMG + APK on every push) | Replace with Linux + Android CI and a Linux release |
| `CLAUDE.md`, `AGENTS.md`, `.kiro/` | Agent rules for the original author's setup (their phone, an Arduino, their worktrees) | Rewrite `CLAUDE.md`/`AGENTS.md` for Linux; delete `.kiro/` (stale by its own admission) |
| `branding/` | SVG sources plus exported icons (incl. `.icns`) | Keep the SVGs; add Linux icon sizes; drop `.icns` |

### 2.2 Shared functionality that must be preserved

- **Protocol and security.**
  - Protocol v3: P-256 ECDH pairing with a 6-digit SAS, ChaCha20-Poly1305 on every frame after the
    handshake, `LanAccessGuard` on the phone.
  - The phone listens on `127.0.0.1:27777` unless Wireless Mode is on **and** the phone is paired.
  - Desktop-side listeners (WebDAV, ADB bridge proxy) bind loopback only.
- **ADB safety** (`hooks.rs::android_usb_serials`, `valid_usb_serial`). Every device command uses
  `-s <serial>`. The serial must be a USB serial that has the companion installed; zero or several
  matches means "no phone". TCP port 5555 is never touched, so Shizuku keeps working.
- **Privacy.** No telemetry and no network use beyond the phone. Notification text, OTPs, clipboard and
  file contents, and keys never reach logs or disk. Secrets are zeroized.
- **Path jail.** Phone paths are jailed under `/sdcard` on both sides (`conduit-vfs/src/path.rs`,
  `PathJail.kt`), with a hard block on deleting or renaming the storage roots.
- **Sensitive-notification redaction in Rust** (`conduit-transport/src/notifications/`) and the "Hide
  Sensitive Apps" switch.

### 2.3 Upstream's unmerged Linux work (`linux` branch, `1b28c33`, 2026-12-06)

| Part | Contents | Use here |
|---|---|---|
| `windows/rust/host` (`conduit_host` crate) | `adb.rs` (locate adb, serial rules), `creds.rs` (Secret Service via `keyring`, zeroized payload `CNDW` v1), `clipboard.rs` (`arboard` + `wl-clipboard-rs` data-control, password-manager hint), `discovery.rs` (`mdns-sd`, TXT `v=3` + paired id), `lan.rs`/`gateway.rs` (interfaces, Wi-Fi gateway), `linux_desktop.rs` (XDG dirs, wallpaper, host name), `linux_x11.rs` (EWMH window management, RandR monitors, key grabs via `x11rb`), `hotkeys.rs`, `settings.rs`. 2,723 lines, 29 tests, no Flutter dependency. | **Import** the Linux-relevant modules as `crates/conduit-host`; drop the Windows/macOS code paths |
| `windows/lib` (Dart, 110 files) | Full Flutter UI: Home, Files, Apps, Alerts, Settings, theme studio, shortcuts, scrcpy manager, PC Mode | Second reference for behaviour; **not used** as code |
| `windows/rust/src/api` | flutter_rust_bridge wrappers over `conduit-ffi` | Not needed: a Rust GTK app calls the crates directly |
| `windows/linux` | Flutter GTK3 runner, desktop entry, `install.sh` | Desktop entry as reference only |
| `PORTING-STATUS.md` | Upstream's own findings on Fedora/Plasma: tray works through SNI; scrcpy is run as an X11 client so PC Mode can place windows; GVfs and KIO both work with the WebDAV server | Adopted below as starting facts, re-verified on Ubuntu |

What the reuse saves: about 2.7k lines of tested Linux services. What it costs: catching the import up to
current `main` (the host crate does not depend on the core crates, so this is small) and deleting the
Windows/macOS branches inside it.

### 2.4 macOS-specific inventory (removed or replaced in Phase 5)

| Kind | Items |
|---|---|
| Source | `macos/` entirely (Swift, SwiftUI, AppKit, NetFS, Keychain/Security, Carbon hotkeys, VideoToolbox, Network.framework/dnssd, `NSPanel` toasts, `NSVisualEffectView`) |
| Build | `macos/project.yml` (XcodeGen), `Conduit.xcodeproj`, `Package.swift`, `Info.plist`, `.icns` |
| Rust | UniFFI attributes and the `uniffi-bindgen` bin in `conduit-ffi`. `examples/rtt_probe.rs` reads the Keychain through `/usr/bin/security` and has Homebrew adb paths. `conduit-webdav` has a `WebDAVFS/` user-agent quota quirk; its `.DS_Store`/`._*` junk store is harmless and gets extended for Linux junk files (`.directory`, `.Trash-*`, `.hidden`). |
| Scripts | `run-macos.sh`, `build-rust-ffi.sh`, `create-local-signing-cert.sh`, `webdav-mount-check.swift` (+ `.sh`), `test-all.sh` (xcodebuild part), `android-env.sh` (macOS JDK/SDK paths), `build-scrcpy.sh` (Homebrew fallback), `probes/perf-baseline.sh` (`mac` mode), `tests/test_supply_chain.py` (checks `run-macos.sh` and the macOS workflows) |
| CI/CD | `ci.yml` macOS job (Xcode, `swift test`, xcodebuild); `release.yml` (DMG, ad-hoc signing, Gatekeeper notes) |
| Docs | `README.md` (Download/DMG/Gatekeeper/Homebrew/Finder sections), `CLAUDE.md`/`AGENTS.md` rules 4, 6, 9, 12, `docs/HANDOFF.md` 4.2/5.2/7.4 Mac rows, `macos/DESIGN.md`, `docs/audit/*`, `docs/perf/*` (Mac Release builds), `.kiro/steering/swift.md` |
| Android wording | 61 files mention "Mac": notification texts, QR pairing, share target "Send to Mac", the "Clipboard to Mac" tile, the "Match Mac" theme, settings text. Becomes "computer" or "PC"; the wording is decided in Phase 5. |

**Must not be renamed (wire format):** `INFO_PAIR_MAC = b"conduit-v3-pair-mac"` in
`conduit-protocol/src/pairing.rs` ("MAC" here is the message authentication code, and it is part of the
key derivation). The `theme.set` RPC payload layout also stays. Only Rust and Kotlin identifiers such as
`MacTheme` / `set_mac_theme` get renamed (`DesktopTheme`), with the bytes on the wire unchanged and
covered by the existing codec tests.

### 2.5 Known open issues carried over (from `HANDOFF.md` 7.1 / 7.4)

These are the ones relevant to Linux:

- ~~`resolve_phone_serial` can return a single `model:` candidate without the `pm path` check~~: already
  fixed on `main` (it checks `pm path` even for one candidate; HANDOFF 7.1 is stale here).
- `android_usb_serials` (`conduit-transport/src/hooks.rs`) requires `model:` but not `usb:`, so an
  emulator serial (`emulator-5554`) can pass when the companion is installed on it. Fixed in Phase 3 as
  its own commit (require `usb:`, as `conduit-host::adb` does).
- Notifications: earlier `MessagingStyle` messages don't arrive (B-2), no rebind after
  `onListenerDisconnected`, and `Notification.when` is unused (A-5). These are Android-side and are not
  regressions. They are logged, not fixed in this migration unless found blocking.
- API 29 "All Files" mismatch: the UI says granted while the backend denies (Android).

Swift-only issues (plain `adb` fallback, Keychain prompts, SwiftUI invalidation) disappear with the
Swift code. The Linux code must not reintroduce them; for the adb fallback, there is a unit test for it.

---

## 3. Linux technology evaluation

Targets: Ubuntu 24.04 LTS (GNOME 46, GTK 4.14, libadwaita 1.5, Mutter Wayland by default) and newer; KDE
Plasma 6 (Kubuntu, and Fedora 45 on this machine). Version numbers marked (v) get re-checked in an Ubuntu
24.04 container at the start of Phase 3.

| Area | Decision | Why / limits |
|---|---|---|
| UI | **GTK4 4.14 + libadwaita 1.5 via `gtk4-rs`/`libadwaita` crates**, features capped at `v4_14` / `v1_5` | Native on GNOME; acceptable on KDE. No Relm4: plain gtk-rs keeps one fewer abstraction. libadwaita 1.5 has no accent-colour API (1.6), so the theme follows the system light/dark only on 24.04 |
| Rust bindings | `gtk4`, `libadwaita`, `gio`, `glib` (all from gtk-rs) | `gio` also gives in-process GVfs mounting (below) |
| D-Bus | **`zbus`** (pure Rust, async); **`ashpd`** for portals | Notifications, MPRIS, `FileManager1`, portals |
| Notifications | **`org.freedesktop.Notifications` directly** (actions, `image-data`, KDE `inline-reply`) | `GNotification` has no reply and can't update or close by phone key. GNOME: Reply opens a small Conduit dialog; KDE: inline reply |
| Wayland/X11 | Conduit's own windows are native Wayland. **scrcpy windows run as X11 clients** (`SDL_VIDEODRIVER=x11`) under XWayland, so PC Mode and app windows can be placed and tiled through EWMH (`linux_x11.rs`) | Wayland gives no app the right to move other apps' windows. Without XWayland, PC Mode tiling and taskbar docking fall back to compositor placement (documented) |
| Clipboard | **`wl-clipboard-rs` data-control** on Wayland, **X11 selections** on X11 (both in `conduit_host::clipboard`); skip `x-kde-passwordManagerHint=secret` and concealed types | KDE Plasma: full background sync. **GNOME 46 on Wayland has no data-control protocol (v)**, so background watching and setting aren't possible. Linux-native fallback there: sync while a Conduit window is focused, plus a "Send clipboard to phone" tray/notification action and shortcut. Optional later: a small GNOME Shell extension, as GSConnect does |
| Multimedia | **GStreamer** (`gstreamer-rs`, `avdec_h264` or VA-API decode, `gtk4paintablesink` (v)) for the Wi-Fi H.264 fallback | Replaces VideoToolbox. scrcpy does its own decoding |
| Camera as a source | **`scrcpy --v4l2-sink`** into `v4l2loopback` = a real webcam for Zoom/Meet/OBS, and PipeWire exposes V4L2 devices as cameras | Needs the `v4l2loopback-dkms` kernel module (with Secure Boot, the user must enrol the DKMS key); optional, detected and explained in the UI. The preview window and MP4/MKV recording (`--record`) need nothing extra |
| xdg-desktop-portal | GlobalShortcuts (KDE yes; **GNOME only from 48**, so not on 24.04), Settings (`color-scheme`), OpenURI | GNOME 46 fallback for global shortcuts: in-app shortcuts plus `conduit --action <id>` commands the user binds in GNOME Settings > Keyboard > Custom Shortcuts. On X11, key grabs (`linux_x11.rs`) |
| Mounting | **Keep the loopback WebDAV server; mount it through GVfs in-process** with `gio::File::mount_enclosing_volume` and a `gio::MountOperation` that hands over the per-start token in memory (no argv, no stdin, no file). That is the NetFS equivalent. Files/Nautilus show it; other apps see `/run/user/$UID/gvfs/dav:...` through `gvfs-fuse`. KDE: the same GVfs mount when `gvfs-backends` is installed (declared as a dependency); Dolphin opens the FUSE path | **udisks2 does not apply** (block devices only). davfs2 rejected: it needs root or fstab and stores credentials in files |
| Background running | `GApplication` held in the background plus an XDG autostart entry (Settings toggle) | **No systemd user service** for milestone 1: a GUI process that owns the D-Bus name is simpler. Revisit if the window must restart independently |
| Tray | StatusNotifierItem via **`ksni`** | Ubuntu enables its AppIndicator extension by default; KDE native; vanilla GNOME (Fedora) shows no tray, so the app also works without one (window + notifications) |
| Secrets | **Secret Service** (GNOME Keyring, KWallet 6, KeePassXC) via `keyring` as in `conduit_host::creds` | Fails closed: no Secret Service means no pairing storage, with an explanation. There is never a plaintext fallback |
| mDNS | **`mdns-sd`** (as upstream) for `_conduit._tcp` with the same TXT `id`/`v=3` matching and no probe connections | Must coexist with `avahi-daemon` on port 5353 (v); fallback: Avahi over D-Bus |
| ADB | Ubuntu `adb` package (amd64 + arm64) with `android-sdk-platform-tools-common` udev rules; or Google platform-tools (x86_64 only) | The user needs the udev rules (and `plugdev` on older setups); the UI detects "no permissions" from `adb devices` and explains it |
| scrcpy | **Bundle a pinned scrcpy** (v5.0.1 + the repo's patches, built in CI for amd64 and arm64, server jar checked against its SHA-256), installed to `/usr/lib/conduit/` | Ubuntu 24.04's scrcpy (2.4 (v)) lacks `--new-display`, `--start-app` and the patched rotation, which PC Mode, app windows and camera rely on. A system scrcpy ≥ the pinned version is accepted as a fallback |
| Packaging | **`.deb` first** (cargo-deb; Depends: `libgtk-4-1`, `libadwaita-1-0`, `adb`, `gvfs-backends`, `gvfs-fuse`, GStreamer plugins), **AppImage second** (unsandboxed, so adb/USB/mount/X11 work) | **Flatpak not recommended:** it would need `--device=all` for USB, host adb or a bundled one, and has no GVfs/FUSE mount from the sandbox and no data-control. Documented as a known limitation |

---

## 4. `conduit-ffi` evaluation

- It is the right API for the Linux app. `ConduitClient` owns the tunnel, the VFS cache, the WebDAV
  server and the ADB bridge; the listener traits (`SessionListener`, `NotificationListener`, ...) are
  plain Rust traits; `examples/rtt_probe.rs` already drives it from Rust with no bindings.
- Threading: the async methods are written for UniFFI's `async_runtime = "tokio"`, and many expect a tokio
  context (timeouts, IO). The GTK app therefore runs every client call on a tokio runtime and sends
  results to the GTK main loop over `async-channel`; it never polls them on GLib's executor. Listener
  callbacks arrive on the client's tokio threads and are forwarded the same way.
- Phase 3-4: depend on it unchanged, so the Mac build keeps working until Phase 5. Checked: on current
  `main` it already re-exports every module (`media` and `share` included), so the Linux app needs no
  change to it to start.
- Phase 5: rename it to **`conduit-client`**, remove the `uniffi` dependency, attributes, the bindgen bin
  and the `uniffi` `cli` feature (HANDOFF 7.4 #14), and keep every test. Move `rtt_probe` to Secret
  Service and PATH-based adb.

---

## 5. Target architecture

```
crates/
  conduit-protocol   unchanged
  conduit-transport  unchanged (+ USB serial filter requires `usb:`)
  conduit-vfs        unchanged
  conduit-webdav     unchanged (+ Linux junk-file names; WebDAVFS quirk removed in Phase 5)
  conduit-client     = conduit-ffi without UniFFI (Phase 5)
  conduit-host       NEW, from upstream conduit_host, Linux only: adb, creds, clipboard, discovery,
                     lan/gateway, xdg/desktop, x11 window management, hotkeys
  conduit-desktop    NEW, pure logic ported from Swift Helpers/Scrcpy, no GTK:
                     scrcpy command builder + presets + camera rotation, phone shell-command builders,
                     `am stack list` parser (PhoneTasks), PC Mode core/taskbar/tray/tiling/display
                     planner, freeform-settings journal (FreeformSettingsGuard), shortcut model + store,
                     LAN endpoint ranking, pairing payload, Annex B, camera recording, handoff helpers,
                     file search, transfer rate meter, notification feed health, lifecycle gates
linux/               NEW GTK4/libadwaita app (binary `conduit`)
  main.rs            AdwApplication, single instance over D-Bus, command line (--send, --action, --headless)
  runtime.rs         tokio runtime <-> GTK main loop bridge
  state/             session, notifications, clipboard, files, telemetry, apps, handoff, mirror, pcmode
  services/          notify (zbus), tray (ksni), mount (gio), mpris (zbus), portal (ashpd), scrcpy runner
  ui/                window + Home, Files, Apps, Alerts, Mirror & Camera, Settings; pairing dialog,
                     reply dialog, PC Mode taskbar window
  data/              .desktop, metainfo, icons, autostart entry, Nautilus/Dolphin "Send to phone" entries
android/             unchanged except wording
packaging/           deb (cargo-deb metadata), AppImage recipe
```

Files: settings in `~/.config/conduit/`, caches (app icons) in `~/.cache/conduit/`, downloads in the XDG
Download directory under `Conduit/`, recordings in XDG Videos under `Conduit/`.

Linux-native extras that replace Mac features: phone media as an **MPRIS** player (desktop media keys and
widgets control the phone), "Send to phone" in Nautilus/Dolphin context menus, and the phone camera as a
**V4L2 webcam**.

---

## 6. Feature migration map

Legend for limits: G = GNOME, K = KDE, W = pure Wayland, X = X11/XWayland.

| Feature | macOS implementation | Linux implementation | Limits and alternatives |
|---|---|---|---|
| USB connection | `TunnelModel`, `AdbTarget` | `conduit-client` + `conduit-host::adb` | udev rules needed |
| Wi-Fi connection, failover | `LanDiscoveryController` (NWBrowser) | `mdns-sd` discovery -> `set_lan_endpoints` | Firewall must allow mDNS (Ubuntu ufw is off by default) |
| QR / code pairing, SAS | `PairingController`, `PairingQRPanel` | AdwDialog with QR (`qrcode` crate), interface picker | Pairing replaces the phone's previous computer |
| Transport modes (Auto / USB only / Wi-Fi only) | status menu, UserDefaults | tray + Settings, saved in `~/.config/conduit` | none |
| Phone kill switches (Paused / Off on the phone) | "PausedOnPhone" state | same state shown in tray, Home and Settings | none |
| "Local Network access denied" hint | macOS Local Network privacy | Not applicable on Linux. Replaced by a firewall hint when Wi-Fi dials fail with `EHOSTUNREACH`/`EPERM` | none |
| Phone permissions checklist | Settings | Settings page (`get_permissions`), with Android 15/16 Restricted Settings guidance | none |
| Secure key storage | Keychain | Secret Service (`conduit-host::creds`) | Fails closed if absent |
| Notifications | NSPanel toasts, Alerts tab | D-Bus notifications + Alerts page | G: reply via dialog; K: inline reply |
| Copy code (OTP) | toast button | notification action -> clipboard | G Wayland: the action briefly raises Conduit to own the clipboard (activation token) (v) |
| Reply, actions, dismiss, Open on Phone | toast/Alerts | notification actions + Alerts page | none |
| Hide sensitive apps | switch | switch (Rust redaction unchanged) | none |
| Clipboard text and images, echo guard | 0.75 s pasteboard poll | data-control watcher (K, X) | G W: focused-only sync + "Send clipboard" action (section 3) |
| Skip concealed content | `org.nspasteboard.ConcealedType` | `x-kde-passwordManagerHint=secret`, KeePassXC hint | Depends on the password manager setting the hint |
| Browse, upload, download | Files tab | Files page (drag and drop, file chooser portal) | none |
| Media categories, thumbnails, whole-phone search | Files tab (`media_query`, `media_thumbnail`, `vfs_search`) | Files page tabs and search | none |
| Phone quick actions (Back/Home/Recents, volume, screenshot to clipboard, screen off, system toggles, ringer) | `PhoneQuickActions`, `PhoneSystemControls` | Home and tray actions through the ported shell-command builders | Wi-Fi/Airplane toggles keep the hotspot-link guard |
| Keep phone screen off | PC Mode / Mirror shortcut / `--turn-screen-off` | same three mechanisms, restored at stop and quit | none |
| Flashlight | Mirror tab (`set_phone_torch`) | Mirror & Camera page | none |
| Mount | NetFS at `/Volumes` | GVfs `dav://` mount, in-process credentials | Needs `gvfs-backends`/`gvfs-fuse`; non-GVfs apps use the FUSE path |
| Mirror (USB + bridge), presets, bitrate, FPS | `ScrcpySessionManager` | scrcpy runner + `conduit-desktop::scrcpy` | Bundled scrcpy (section 3) |
| Encrypted ADB bridge (Wireless scrcpy) | `WirelessScrcpyController` | same calls into `conduit-client`; random port 49152-65535 | none (never port 5555) |
| Wi-Fi H.264 fallback | VideoToolbox | GStreamer decode into a GTK window | (v) gtk4paintablesink availability on 24.04 |
| PC Mode (virtual display, taskbar, drawer, tiling, Quick Settings) | AppKit windows around scrcpy | scrcpy as an X11 client + EWMH tiling; taskbar as a separate GTK window | W without XWayland: no docking or tiling, taskbar floats. Depends on the phone supporting freeform windows (probe on your phone) |
| App windows | scrcpy `--new-display --start-app` | same | none |
| Install APK, uninstall, app info | Apps tab | Apps page; install via file chooser / drag and drop | none |
| Camera preview, MP4/MKV recording | scrcpy camera + `--record` | same, recordings to XDG Videos | none |
| Camera as a video source | (window only on Mac) | `--v4l2-sink` webcam | Needs v4l2loopback (optional) |
| Screenshot/photo handoff | preview NSPanel | notification with image + Copy/Save/Open | none |
| Share from phone | toast panel, `~/Downloads/Conduit` | notification + Downloads/Conduit | none |
| Send URLs and files to phone | sheet / Finder | window drop target, Nautilus/Dolphin "Send to phone", `conduit --send` | none |
| Battery, Now Playing | Home | Home + tray tooltip + **MPRIS** | none |
| Ring phone, call awareness (opt-in) | menu/Home | tray/Home, call notification with Answer/End | none |
| Keyboard shortcuts | Carbon hotkeys, editor | in-app shortcuts + GlobalShortcuts portal (K, G ≥ 48) + X11 grabs + `conduit --action` | G 46: system custom shortcuts calling `conduit --action` |
| Theme integration | Theme studio: Monet presets, wallpaper, phone, Now Playing, 819 terminal themes, pushes the palette to the phone | Follow system light/dark (libadwaita); seed presets and phone/Now Playing seeds; push the desktop palette to the phone (same RPC). Wallpaper seed: KDE/GNOME wallpaper readers exist in `linux_desktop.rs` | Accent colour only with libadwaita ≥ 1.6 (newer than 24.04). Terminal theme library: kept as data, imported later (M3) |
| Activity feed, transfer panel | Activity tab, pill | Activity page + transfer progress popover | none |
| Floating alerts (max 4, non-activating) | NSPanel | native notifications (the compositor stacks them) | Exact Mac look not reproduced on purpose |

Nothing is dropped silently. Every limitation above goes into `docs/LINUX.md` ("Desktop environment
support") and is shown in the UI where it applies.

---

## 7. Phases and commits

Rule for every step: implement, then pass the Rust, Android and Linux tests, then do the live check with
your phone where the feature needs one, then **commit and push with a descriptive message**. Anything
verified only by unit tests says so in its commit message. You do the on-phone actions (USB debugging,
granting permissions, watching the phone); I run everything on the computer.

### Phase 3: Linux foundation

1. **CI safety first:** disable `release.yml` publishing (until the Linux release exists); add a Linux job
   (`ubuntu-24.04` + `ubuntu-24.04-arm`: `cargo test --workspace`, clippy); fix or stabilise the failing
   Android test. The macOS job stays until Phase 5.
2. **Toolchain** on this machine: rustup (home folder); `dnf` packages for GTK4/libadwaita/adb/GStreamer
   headers; an Ubuntu 24.04 container (podman/distrobox) to build against GTK 4.14 / libadwaita 1.5.
3. **Core green on Linux:** `cargo test --workspace` plus `rtt_probe` tests, here and in CI.
4. **`crates/conduit-host`:** import the Linux modules from upstream, adapted to current `main`, with tests.
   The commit message and `lib.rs` name the source (upstream branch `linux`, commit `1b28c33`). Imported
   in stages, each with the feature that exercises it: first adb, credentials, settings, host name,
   interfaces, discovery and gateways; the clipboard module with Phase 4 item 2; `linux_x11`,
   `winmgmt` and `hotkeys` with app windows, PC Mode and shortcuts. Upstream's `window.rs` (Flutter
   window styling) is not needed.
5. **`crates/conduit-desktop`:** created together with its first ported module in Phase 4, not as an
   empty skeleton. The three helpers first planned here are already covered: `AdbDeviceList` by
   `conduit-host::adb`, `LanEndpointHelpers` by `conduit-host::lan`/`discovery`, and
   `PairingSecretPayload` (the Keychain format) by `conduit-host::creds` (CNDW v2; the last Wi-Fi host
   is kept out of the secret, as the Mac app's audit F-02 requires). The Swift test fixtures are copied
   (not moved; `macos/` stays intact until Phase 5) with the module that uses them.
6. **`linux/` skeleton:** AdwApplication, runtime bridge, settings, single instance, Secret Service,
   adb/serial detection.
7. **Companion on your phone** (prebuilt APK from upstream Releases or our CI build), then **code pairing
   over USB, connect, ping**. *First live milestone.*

### Phase 4: feature migration (one commit-and-push per feature, in this order)

1. Notifications (+ Alerts page, reply dialog, OTP copy, hide-sensitive)
2. Clipboard (KDE live; GNOME fallback)
3. Tray + main window shell (Home, Settings basics, autostart)
4. Wi-Fi: discovery, QR pairing, transport modes, USB<->Wi-Fi failover
5. Files page + GVfs mount
6. Telemetry: battery, Now Playing + MPRIS, Ring, call awareness
7. Handoff: screenshots, shares from the phone, send URLs and files (+ Nautilus/Dolphin entries)
8. Apps: list, icons, launch, info, uninstall, install APK
9. scrcpy bundle + Mirror (presets, bitrate, FPS, USB)
10. Encrypted ADB bridge + Wireless scrcpy (auto-disarm)
11. Camera + recording + optional V4L2 webcam
12. App windows
13. Wi-Fi H.264 fallback (GStreamer)
14. PC Mode: freeform journal, virtual display, X11 tiling, taskbar, drawer, Quick Settings, hotkeys
15. Keyboard shortcuts (editor, portal, X11 grabs, `--action`)
16. Theme integration + activity feed

### Phase 5: remove macOS

Only after Phase 4 items 1-12 work on your phone:

- Delete `macos/` and the Mac scripts.
- Rename `conduit-ffi` -> `conduit-client` and strip UniFFI.
- Rename the `MacTheme` identifiers, keeping the wire format.
- Change the Android wording.
- Drop the WebDAVFS quirk.
- Remove the macOS CI job and Homebrew/DMG/Gatekeeper text.
- Final check: a repo-wide grep for `macOS|Mac\b|Finder|Keychain|Xcode|Swift|Homebrew|DMG|NetFS|AppKit` must
  leave only intentional, protocol-related hits.

### Phase 6: testing and release

- **Tests:** the full matrix of Rust, Linux desktop and Android unit tests. Live: USB, Wi-Fi, pairing and
  re-pairing, failover, transfers (large files), clipboard, notifications, mirror, camera, PC Mode.
- **Security re-check:** loopback-only listeners via `ss -ltnp`, no content in logs or journal, key wiped
  on unpair.
- **Packaging:** `.deb` installed on a clean Ubuntu 24.04 (VM), and the AppImage.
- **Release workflow:** Linux `.deb` + AppImage (amd64, arm64) + APK + SHA256SUMS.

### Phase 7: documentation

Rewrite:

- `README.md` (Linux + Android only)
- `CLAUDE.md` / `AGENTS.md` (Linux rules; your phone instead of the author's)
- `docs/HANDOFF.md` (architecture, protocol, Linux limits)

Add `docs/LINUX.md`:

- install and dependencies
- udev/adb setup
- USB and wireless pairing
- desktop environment support (GNOME/KDE, Wayland/X11)
- v4l2loopback
- troubleshooting

---

## 8. Test environment, and what I can and can't verify

- **This machine:** Fedora 45, KDE Plasma 6 on Wayland, x86_64. Good for the KDE + Wayland +
  XWayland paths.
- **Ubuntu 24.04 / GNOME 46:** build in a container here; full GNOME behaviour (clipboard limits, tray,
  notifications) needs an Ubuntu 24.04 VM (virt-manager/GNOME Boxes), with the phone passed through over
  USB or Wi-Fi on bridged networking.
- **ARM64:** CI builds and unit tests on `ubuntu-24.04-arm`; no live ARM test unless you have an ARM
  machine.
- **Phone-dependent features** are only marked working after a live check with your phone. PC Mode
  depends on your phone's freeform-window support (the original was tuned for a vivo V2437 on OriginOS 6);
  a probe step checks this first.

## 9. Risks

1. **GNOME 46 clipboard:** background sync impossible on Wayland (fallback defined; extension later).
2. **scrcpy bundling** for arm64 (build deps: ffmpeg, SDL, meson): build in CI with pinned sources.
3. **GVfs on KDE:** works when `gvfs-backends` is installed; verify with Dolphin.
4. **XWayland availability:** Ubuntu and KDE ship it; if absent, PC Mode runs without tiling.
5. **mdns-sd vs avahi-daemon** sharing port 5353; the Avahi D-Bus fallback is ready.
6. **The failing Android test** may hide a real timing bug in `AdbBridgeSession`; investigate before
   changing it.

## 10. Decisions

Made 2026-12-14:

1. **UI stack:** GTK4/libadwaita + Rust, reusing the Linux parts of upstream's `conduit_host`. Upstream's
   Flutter app is a behaviour reference only.
2. **Release workflow:** the inherited `release.yml` is disabled on GitHub (`gh workflow disable`). It is
   replaced by a Linux release workflow in Phase 6.

Defaults:

- Packaging: `.deb` first, then AppImage; Flatpak documented as not recommended.
- Development machine setup: rustup in the home folder; development packages via `sudo dnf install`
  (run by the user); a toolbox/podman Ubuntu 24.04 container to build against GTK 4.14 / libadwaita 1.5.

## 11. Progress log

| Date | Step | State |
|---|---|---|
| 2026-12-14 | Plan approved, Release workflow disabled | done |
| 2026-12-14 | Flaky `AdbBridgeSessionTest` fixed (test race, reproduced on Temurin 17: 1102/3000 vs 0/3000) | done; Android job green on 4 consecutive CI runs |
| 2026-12-14 | Linux CI jobs (Ubuntu 24.04 x86_64 + arm64) | done; green |
| 2026-12-14 | Core on Linux: 423 workspace + 6 `rtt_probe` + 18 script tests (Fedora 45, Rust 1.100.1) | done; no code changes needed |
| 2026-12-14 | `crates/conduit-host` stage 1 (adb, creds, settings, host, lan, discovery, gateway, wallpaper) | done; 31 unit tests; live check `examples/host_check.rs` on KDE: Secret Service round trip via ksecretd, Wi-Fi interface and gateway found, mDNS browse alongside avahi-daemon |
| 2026-12-14 | Transport USB filter requires `usb:` (emulators excluded) | done; red/green unit test |
| 2026-12-14 | Pairing payload CNDW v2 without the last Wi-Fi host (Mac audit F-02) | done; v1 still read |
