//! This computer's display name (sent to the phone when pairing).

const FALLBACK: &str = "Linux PC";

/// The short host name, sanitised; "Linux PC" if unknown. Blocking (one small file read).
pub fn computer_name() -> String {
    sanitize(&crate::linux_desktop::host_name())
}

/// Printable, trimmed, at most 64 characters; [`FALLBACK`] when nothing is left.
pub fn sanitize(raw: &str) -> String {
    let s: String = raw.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    let s = s.trim().to_string();
    if s.is_empty() {
        FALLBACK.into()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_names() {
        assert_eq!(sanitize("  fedora-laptop\n"), "fedora-laptop");
        assert_eq!(sanitize(""), "Linux PC");
        assert_eq!(sanitize("\t\n"), "Linux PC");
        assert_eq!(sanitize("a\u{7}b"), "ab");
        assert_eq!(sanitize(&"x".repeat(100)).len(), 64);
    }
}
