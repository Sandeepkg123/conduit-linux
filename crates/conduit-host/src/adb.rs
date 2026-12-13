//! Finding `adb` and the phones on USB, and the adb calls the desktop app makes itself.
//!
//! Paired-phone-only rule: device commands always pass `-s <serial>`; serials come only from
//! `adb devices -l` lines in state `device` with `usb:` and `model:` fields, never TCP, mDNS or
//! bridge serials; never plain `adb <cmd>` against a device; never port 5555 (Shizuku).
//!
//! Picking the phone for a session is the transport's job (`conduit-transport` adb hooks, which
//! also require `pm path` of the companion to succeed). This module serves the UI (which phones
//! are attached, whether adb can reach them) and per-command calls to a known serial.
//!
//! Everything that spawns `adb` is async (tokio) with a timeout; output stays in memory and is
//! never logged.

use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

pub const COMPANION_PACKAGE: &str = "com.conduit.companion";

/// An attached, authorised Android phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbPhone {
    pub serial: String,
    pub model: String,
}

/// What `adb devices -l` shows on USB: usable phones plus the ones the user must act on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceReport {
    pub phones: Vec<UsbPhone>,
    /// USB devices waiting for "Allow USB debugging" on the phone.
    pub unauthorized: usize,
    /// USB devices adb may not open: missing udev rules or group membership.
    pub no_permissions: usize,
}

/// `[A-Za-z0-9._-]`, 1 to 64 characters, and not an mDNS (`._tcp`) serial. No `:`, so never
/// `host:port` (ADB over TCP, Shizuku's `:5555`, the Wi-Fi bridge's `127.0.0.1:<port>`). Same rule
/// as `conduit-transport`'s serial check.
pub fn is_valid_usb_serial(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("._tcp")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Parses `adb devices -l`.
///
/// A phone counts only in state `device`, with a `usb:` field and a non-empty `model:`. Devices
/// without `model:` (an Arduino or other ADB gadget) and network serials are never candidates.
/// `unauthorized` and `no permissions` lines with a `usb:` field are counted for the UI.
pub fn parse_report(output: &str) -> DeviceReport {
    let mut report = DeviceReport::default();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(serial), Some(state)) = (parts.next(), parts.next()) else { continue };
        let fields: Vec<&str> = parts.collect();
        let on_usb = fields.iter().any(|f| f.starts_with("usb:"));
        if !on_usb {
            continue;
        }
        match state {
            "device" => {}
            "unauthorized" => {
                report.unauthorized += 1;
                continue;
            }
            // "no permissions (missing udev rules? user is in the plugdev group); see [...]"
            "no" if fields.first().is_some_and(|f| f.starts_with("permissions")) => {
                report.no_permissions += 1;
                continue;
            }
            _ => continue,
        }
        if !is_valid_usb_serial(serial) {
            continue;
        }
        let Some(model) = fields.iter().find_map(|f| f.strip_prefix("model:")) else { continue };
        if model.is_empty() {
            continue;
        }
        report.phones.push(UsbPhone { serial: serial.to_string(), model: model.replace('_', " ") });
    }
    report
}

/// The usable phones of [`parse_report`].
pub fn parse_devices(output: &str) -> Vec<UsbPhone> {
    parse_report(output).phones
}

/// adb candidates in priority order: `CONDUIT_ADB` (absolute paths only), then `PATH` (the adb the
/// user runs in a terminal, so two adb versions don't fight over the server on port 5037), then
/// the Android SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, `~/Android/Sdk`).
pub fn adb_candidates() -> Vec<PathBuf> {
    let mut c = Vec::new();
    if let Some(p) = std::env::var_os("CONDUIT_ADB").map(PathBuf::from).filter(|p| p.is_absolute()) {
        c.push(p);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths).filter(|d| d.is_absolute()) {
            c.push(dir.join("adb"));
        }
    }
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk) = std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute()) {
            c.push(sdk.join("platform-tools").join("adb"));
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute()) {
        c.push(home.join("Android/Sdk/platform-tools/adb"));
    }
    c
}

fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The first existing, executable adb, or `None`. Blocking (file metadata only).
pub fn locate_adb() -> Option<PathBuf> {
    adb_candidates().into_iter().find(|p| is_executable_file(p))
}

/// An adb command with stdin closed that is killed if its future is dropped.
pub fn command(adb: &Path) -> Command {
    let mut cmd = Command::new(adb);
    cmd.stdin(std::process::Stdio::null()).kill_on_drop(true);
    cmd
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdbError {
    #[error("adb not found")]
    NotFound,
    #[error("invalid phone serial")]
    InvalidSerial,
    #[error("adb timed out")]
    Timeout,
    #[error("adb failed: {0}")]
    Failed(String),
}

async fn output(adb: &Path, args: &[&str], timeout: Duration) -> Result<std::process::Output, AdbError> {
    let mut cmd = command(adb);
    cmd.args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    match tokio::time::timeout(timeout, cmd.output()).await {
        Err(_) => Err(AdbError::Timeout),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Err(AdbError::NotFound),
        Ok(Err(e)) => Err(AdbError::Failed(e.to_string())),
        Ok(Ok(o)) => Ok(o),
    }
}

/// `adb devices -l` (a host query, so no `-s`).
pub async fn device_report(adb: &Path) -> Result<DeviceReport, AdbError> {
    let o = output(adb, &["devices", "-l"], Duration::from_secs(5)).await?;
    Ok(parse_report(&String::from_utf8_lossy(&o.stdout)))
}

/// The usable phones of [`device_report`].
pub async fn list_phones(adb: &Path) -> Result<Vec<UsbPhone>, AdbError> {
    device_report(adb).await.map(|r| r.phones)
}

/// Whether the companion is installed on `serial` (`pm path`).
pub async fn has_companion(adb: &Path, serial: &str) -> Result<bool, AdbError> {
    if !is_valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }
    let o = output(adb, &["-s", serial, "shell", "pm", "path", COMPANION_PACKAGE], Duration::from_secs(5)).await?;
    Ok(o.status.success() && String::from_utf8_lossy(&o.stdout).contains("package:"))
}

/// `>= 2` dot-separated segments of `[A-Za-z][A-Za-z0-9_]*`, at most 255 bytes (Android package).
pub fn is_valid_package(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let segs: Vec<&str> = name.split('.').collect();
    segs.len() >= 2
        && segs.iter().all(|s| {
            let mut c = s.chars();
            matches!(c.next(), Some(f) if f.is_ascii_alphabetic()) && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
        })
}

/// An absolute `.apk` path with no control characters.
pub fn is_installable_apk(path: &str) -> bool {
    Path::new(path).is_absolute()
        && path.to_ascii_lowercase().ends_with(".apk")
        && path.len() <= 4096
        && !path.chars().any(char::is_control)
}

/// `Failure [CODE...]` from adb output as a short sentence (`adb uninstall` exits 0 on failure).
pub fn failure_reason(output: &str) -> Option<String> {
    let start = output.find("Failure [")? + "Failure [".len();
    let code: String =
        output[start..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
    if code.is_empty() {
        return None;
    }
    Some(match code.as_str() {
        "INSTALL_FAILED_UPDATE_INCOMPATIBLE" => {
            "A version signed with a different key is installed; uninstall it first".into()
        }
        "INSTALL_FAILED_VERSION_DOWNGRADE" => "The phone has a newer version of this app".into(),
        "INSTALL_FAILED_INSUFFICIENT_STORAGE" => "Not enough storage on the phone".into(),
        "INSTALL_FAILED_OLDER_SDK" => "This APK needs a newer Android version".into(),
        "INSTALL_FAILED_NO_MATCHING_ABIS" => "This APK doesn't support the phone's processor".into(),
        "INSTALL_PARSE_FAILED_NO_CERTIFICATES" | "INSTALL_PARSE_FAILED_NOT_APK" => {
            "This file isn't a valid, signed APK".into()
        }
        "INSTALL_FAILED_USER_RESTRICTED" | "INSTALL_FAILED_ABORTED" => {
            "The phone blocked the install; allow USB installs and confirm on the phone".into()
        }
        "DELETE_FAILED_INTERNAL_ERROR" => "The phone refused to uninstall this app".into(),
        _ => code,
    })
}

/// `adb -s <serial> <args>` with a timeout; stdout and stderr in memory (never logged).
pub async fn run(adb: &Path, serial: &str, args: &[&str], timeout: Duration) -> Result<(bool, String), AdbError> {
    if !is_valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }
    let mut full = vec!["-s", serial];
    full.extend_from_slice(args);
    let o = output(adb, &full, timeout).await?;
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    Ok((o.status.success(), text))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two phones, an ADB gadget with no model, TCP / bridge / mDNS serials, an unauthorised
    /// phone, an offline one and one adb may not open (missing udev rules).
    const FIXTURE: &str = "List of devices attached
TESTSERIAL00001        device usb:17825792X product:V2437i model:V2437 device:V2437 transport_id:1300
PHONESERIAL0002        device usb:17825793X product:V2503i model:V2503 device:V2503 transport_id:1307
9000000001             device usb:1048576X transport_id:1293
192.168.1.20:5555      device product:V2437i model:V2437 device:V2437 transport_id:4
127.0.0.1:52344        device product:V2437i model:V2437 device:V2437 transport_id:5
adb-TESTSERIAL00001-abc._adb-tls-connect._tcp device product:V2437i model:V2437 device:V2437 transport_id:6
ZY22ABC                unauthorized usb:1-1 transport_id:7
OFFLINE1               offline usb:1-2 model:Pixel_8 transport_id:8
emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:9
NOPERM01               no permissions (missing udev rules? user is in the plugdev group); see [http://developer.android.com/tools/device.html] usb:3-2 transport_id:10
";

    #[test]
    fn keeps_only_authorised_usb_phones_with_a_model() {
        let phones = parse_devices(FIXTURE);
        assert_eq!(
            phones,
            vec![
                UsbPhone { serial: "TESTSERIAL00001".into(), model: "V2437".into() },
                UsbPhone { serial: "PHONESERIAL0002".into(), model: "V2503".into() },
            ]
        );
        // The ADB gadget (no model:) and the emulator (no usb:) are never candidates.
        assert!(!phones.iter().any(|p| p.serial == "9000000001" || p.serial == "emulator-5554"));
    }

    #[test]
    fn reports_devices_the_user_must_act_on() {
        let r = parse_report(FIXTURE);
        assert_eq!(r.unauthorized, 1);
        assert_eq!(r.no_permissions, 1);
        assert_eq!(parse_report("List of devices attached\n\n"), DeviceReport::default());
        assert_eq!(parse_report("* daemon started successfully\nbad;serial device usb:1 model:x\n").phones, vec![]);
    }

    #[test]
    fn serial_rules() {
        assert!(is_valid_usb_serial("PHONESERIAL0002"));
        assert!(!is_valid_usb_serial("192.168.1.20:5555"));
        assert!(!is_valid_usb_serial("adb-X-abc._adb-tls-connect._tcp"));
        assert!(!is_valid_usb_serial("a;b"));
        assert!(!is_valid_usb_serial(""));
        assert!(!is_valid_usb_serial(&"x".repeat(65)));
    }

    #[test]
    fn candidates_are_absolute_and_end_in_adb() {
        for p in adb_candidates() {
            assert!(p.is_absolute(), "{}", p.display());
            assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("adb"));
        }
    }

    #[tokio::test]
    async fn refuses_bad_serials_without_spawning() {
        let adb = Path::new("/nonexistent/adb");
        assert_eq!(has_companion(adb, "1.2.3.4:5555").await, Err(AdbError::InvalidSerial));
        assert_eq!(run(adb, "x;y", &["shell", "true"], Duration::from_secs(1)).await, Err(AdbError::InvalidSerial));
        assert_eq!(
            run(adb, "adb-X-abc._adb-tls-connect._tcp", &["shell", "true"], Duration::from_secs(1)).await,
            Err(AdbError::InvalidSerial)
        );
    }

    #[tokio::test]
    async fn a_missing_adb_is_not_found() {
        assert_eq!(device_report(Path::new("/nonexistent/adb")).await, Err(AdbError::NotFound));
    }

    #[test]
    fn package_grammar() {
        assert!(is_valid_package("com.whatsapp"));
        for bad in ["com.x;reboot", "com.x y", "com.x$(id)", "nodot", "", "com..x", "1com.x", "com.x|sh"] {
            assert!(!is_valid_package(bad), "{bad}");
        }
    }

    #[test]
    fn apk_paths() {
        assert!(is_installable_apk("/home/me/Downloads/My App (1).apk"));
        assert!(!is_installable_apk("relative.apk"));
        assert!(!is_installable_apk("/tmp/notes.txt"));
        assert!(!is_installable_apk("/tmp/a\nb.apk"));
    }

    #[test]
    fn failure_codes() {
        assert_eq!(
            failure_reason("adb: failed to install x: Failure [INSTALL_PARSE_FAILED_NOT_APK: Failed]").as_deref(),
            Some("This file isn't a valid, signed APK")
        );
        assert_eq!(
            failure_reason("Failure [DELETE_FAILED_INTERNAL_ERROR]").as_deref(),
            Some("The phone refused to uninstall this app")
        );
        assert_eq!(failure_reason("Performing Streamed Install\nSuccess"), None);
    }
}
