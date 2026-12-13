//! Linux host services for the Conduit desktop app: finding `adb` and the phone, the pairing
//! credentials in the Secret Service, Wi-Fi discovery of the paired phone, network interfaces for
//! QR pairing, Wi-Fi gateways (hotspot detection), the host name, the desktop wallpaper and the
//! settings file.
//!
//! Origin: adapted from the `conduit_host` crate (`windows/rust/host`) on the `linux` branch of the
//! original Conduit project, github.com/PavanGowda1906/Conduit, commit `1b28c33`
//! (GPL-3.0-or-later). Changes in this copy:
//! - Linux only: the Windows and macOS code paths are removed.
//! - `adb`: no `forward`/`remove_forward` (the transport's adb hooks own port forwarding), Linux adb
//!   locations only, `._tcp` serials rejected by the serial check (as in `conduit-transport`), and a
//!   device report for "unauthorized" and "no permissions" (udev) diagnostics.
//! - `creds`: the Secret Service backend is selected explicitly, never a fallback store.
//! - `lan`: Linux interface names (`wlp*`, `enp*`, `virbr*`, `veth*`, `wg*`, ...).
//! - `discovery`: allowed hosts use the protocol crate's LAN rule, minus loopback.
//! - Wi-Fi gateway parsing moved from `linux_desktop` to `gateway`; the clipboard, X11 window
//!   management and hotkey modules are added later, with the features that use them.
//!
//! Privacy: nothing here logs or writes phone content, session keys or credential payloads; secret
//! buffers are zeroized after use. Functions that block (adb, D-Bus, file reads) are documented as
//! such and must run off the UI thread.

#![cfg(target_os = "linux")]

pub mod adb;
pub mod creds;
pub mod discovery;
pub mod gateway;
pub mod host;
pub mod lan;
pub mod linux_desktop;
pub mod settings;
