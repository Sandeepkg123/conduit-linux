//! Non-sensitive preferences (the Mac app's UserDefaults): one JSON object in
//! `$XDG_CONFIG_HOME/conduit/settings.json` (default `~/.config/conduit`). Never store secrets,
//! pairing data or phone content here. Blocking file I/O; run off the UI thread.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Largest settings file read or written.
pub const MAX_BYTES: usize = 256 * 1024;

/// `$XDG_CONFIG_HOME/conduit` when that is absolute, else `~/.config/conduit`.
pub fn app_dir() -> Option<PathBuf> {
    config_dir(std::env::var_os("XDG_CONFIG_HOME"), std::env::var_os("HOME"))
}

fn config_dir(xdg_config_home: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>) -> Option<PathBuf> {
    xdg_config_home
        .map(PathBuf::from)
        .filter(|d| d.is_absolute())
        .or_else(|| home.map(PathBuf::from).filter(|h| h.is_absolute()).map(|h| h.join(".config")))
        .map(|d| d.join("conduit"))
}

/// The settings file path.
pub fn file() -> Option<PathBuf> {
    app_dir().map(|d| d.join("settings.json"))
}

/// The JSON object stored at `path`, or `{}` when missing, too large or not an object.
pub fn load_from(path: &Path) -> String {
    std::fs::read_to_string(path)
        .ok()
        .filter(|s| s.len() <= MAX_BYTES && s.trim_start().starts_with('{'))
        .unwrap_or_else(|| "{}".to_string())
}

/// Atomically replaces `path` with `json` (private temp file, then rename). The folder is
/// created with mode 0700 and the file with 0600.
pub fn save_to(path: &Path, json: &str) -> std::io::Result<()> {
    if !json.trim_start().starts_with('{') || json.len() > MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "settings must be a JSON object under 256 KiB",
        ));
    }
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// [`load_from`] the default file.
pub fn load() -> String {
    file().map(|f| load_from(&f)).unwrap_or_else(|| "{}".to_string())
}

/// [`save_to`] the default file.
pub fn save(json: &str) -> std::io::Result<()> {
    let path = file().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no config folder"))?;
    save_to(&path, json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn picks_the_xdg_folder() {
        let p = |s: &str| Some(std::ffi::OsString::from(s));
        assert_eq!(config_dir(p("/x/cfg"), p("/home/me")), Some(PathBuf::from("/x/cfg/conduit")));
        // A relative XDG_CONFIG_HOME is ignored, as the spec requires.
        assert_eq!(config_dir(p("cfg"), p("/home/me")), Some(PathBuf::from("/home/me/.config/conduit")));
        assert_eq!(config_dir(None, p("/home/me")), Some(PathBuf::from("/home/me/.config/conduit")));
        assert_eq!(config_dir(None, p("relative")), None);
        assert_eq!(config_dir(None, None), None);
    }

    #[test]
    fn round_trips_privately_and_rejects_non_objects() {
        let dir = std::env::temp_dir().join(format!("conduit-settings-{}", std::process::id()));
        let path = dir.join("conduit").join("settings.json");
        assert_eq!(load_from(&path), "{}");
        save_to(&path, r#"{"mode":"auto"}"#).expect("save");
        assert_eq!(load_from(&path), r#"{"mode":"auto"}"#);
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(dir.join("conduit")).expect("meta").permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert!(save_to(&path, "[1,2]").is_err());
        assert!(save_to(&path, &format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_BYTES))).is_err());
        std::fs::write(&path, "not json").expect("write");
        assert_eq!(load_from(&path), "{}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
