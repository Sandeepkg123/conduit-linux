//! The pairing credentials, kept in the Secret Service (GNOME Keyring, KWallet, KeePassXC).
//!
//! There is no other store: if the Secret Service is missing or locked, load and save fail with
//! [`CredError::Unavailable`] and the app explains it. Nothing falls back to a file or to memory.
//! Every call talks D-Bus synchronously, so it must run off the UI thread
//! (`tokio::task::spawn_blocking` or a worker thread).
//!
//! Payload (little-endian): magic `CNDW`, version `2`, then `u16 len + bytes` for: session key
//! (>= 16 bytes), peer id (UTF-8, non-empty), device name, USB serial. Empty means none. The
//! buffer is zeroized after use.
//!
//! The last Wi-Fi host is not in the secret (the Mac app's audit finding F-02): it changes with
//! every route change, and rewriting the item that holds the session key that often is needless
//! risk. It lives in the settings file. Version 1 (upstream's Linux port, with a host field after
//! the device name) is still read; its host is ignored.

use zeroize::{Zeroize, Zeroizing};

/// Secret Service `service` attribute of the pairing item.
pub const SERVICE: &str = "com.conduit.linux.session";
pub const ACCOUNT: &str = "paired-device";
/// Label shown by Seahorse / KWallet Manager.
const LABEL: &str = "Conduit: paired phone";
const MAGIC: &[u8; 4] = b"CNDW";
const VERSION: u8 = 2;
/// Upstream's format: an extra last-LAN-host field before the USB serial.
const VERSION_V1: u8 = 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CredError {
    /// No Secret Service on the session bus, or it refused access (locked, denied).
    #[error("the Secret Service is unavailable: {0}")]
    Unavailable(String),
    #[error("credential store: {0}")]
    Store(String),
    #[error("stored pairing is unreadable")]
    Corrupt,
    #[error("invalid credentials: {0}")]
    Invalid(&'static str),
}

/// The paired phone. `Debug` never prints the key.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub session_key: Zeroizing<Vec<u8>>,
    pub peer_id: String,
    pub device_name: String,
    /// adb serial of the phone, learnt when pairing over USB; pins every adb call to it.
    pub usb_serial: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("peer_id", &short_peer(&self.peer_id))
            .field("device_name", &self.device_name)
            .field("has_usb_serial", &self.usb_serial.is_some())
            .finish_non_exhaustive()
    }
}

/// `first8…last4` of a peer id, for display.
pub fn short_peer(peer: &str) -> String {
    let chars: Vec<char> = peer.chars().collect();
    if chars.len() <= 12 {
        return peer.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<(), CredError> {
    let len = u16::try_from(field.len()).map_err(|_| CredError::Invalid("field too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn take<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], CredError> {
    if buf.len() < 2 {
        return Err(CredError::Corrupt);
    }
    let len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    if buf.len() < 2 + len {
        return Err(CredError::Corrupt);
    }
    let field = &buf[2..2 + len];
    *buf = &buf[2 + len..];
    Ok(field)
}

fn text(b: &[u8]) -> Result<String, CredError> {
    String::from_utf8(b.to_vec()).map_err(|_| CredError::Corrupt)
}

fn opt(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

impl Credentials {
    pub fn validate(&self) -> Result<(), CredError> {
        if self.session_key.len() < 16 {
            return Err(CredError::Invalid("session key shorter than 16 bytes"));
        }
        if self.peer_id.is_empty() {
            return Err(CredError::Invalid("empty peer id"));
        }
        Ok(())
    }

    /// The caller must not keep the returned buffer longer than needed (it is zeroized on drop).
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CredError> {
        self.validate()?;
        let mut out = Zeroizing::new(Vec::with_capacity(64 + self.session_key.len()));
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        put(&mut out, &self.session_key)?;
        put(&mut out, self.peer_id.as_bytes())?;
        put(&mut out, self.device_name.as_bytes())?;
        put(&mut out, self.usb_serial.as_deref().unwrap_or("").as_bytes())?;
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CredError> {
        if buf.len() < 5 || &buf[..4] != MAGIC || !matches!(buf[4], VERSION | VERSION_V1) {
            return Err(CredError::Corrupt);
        }
        let v1 = buf[4] == VERSION_V1;
        let mut rest = &buf[5..];
        let key = Zeroizing::new(take(&mut rest)?.to_vec());
        let peer_id = text(take(&mut rest)?)?;
        let device_name = text(take(&mut rest)?)?;
        if v1 {
            text(take(&mut rest)?)?; // last LAN host: no longer kept in the secret
        }
        let creds = Self { session_key: key, peer_id, device_name, usb_serial: opt(text(take(&mut rest)?)?) };
        if !rest.is_empty() {
            return Err(CredError::Corrupt);
        }
        creds.validate().map_err(|_| CredError::Corrupt)?;
        Ok(creds)
    }
}

fn store_error(e: keyring::Error) -> CredError {
    match e {
        keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
            CredError::Unavailable(e.to_string())
        }
        other => CredError::Store(other.to_string()),
    }
}

/// One Secret Service item (`service` attribute, account `paired-device`, default collection).
///
/// Built from the Secret Service backend directly rather than keyring's default builder, so a
/// build without that backend does not compile instead of silently using keyring's mock store.
#[derive(Debug, Clone)]
pub struct SecretStore {
    service: String,
}

impl SecretStore {
    /// The real pairing item.
    pub fn pairing() -> Self {
        Self { service: SERVICE.to_string() }
    }

    /// A separate item, for self-checks that must not touch the real pairing.
    pub fn with_service(service: &str) -> Self {
        Self { service: service.to_string() }
    }

    fn entry(&self) -> Result<keyring::Entry, CredError> {
        let mut cred = keyring::secret_service::SsCredential::new_with_target(None, &self.service, ACCOUNT)
            .map_err(store_error)?;
        cred.label = LABEL.to_string();
        Ok(keyring::Entry::new_with_credential(Box::new(cred)))
    }

    /// The saved pairing, or `None` when not paired. Blocking (D-Bus).
    pub fn load(&self) -> Result<Option<Credentials>, CredError> {
        match self.entry()?.get_secret() {
            Ok(mut bytes) => {
                let parsed = Credentials::decode(&bytes);
                bytes.zeroize();
                parsed.map(Some)
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(store_error(e)),
        }
    }

    /// Saves (or replaces) the pairing. Blocking (D-Bus).
    pub fn save(&self, creds: &Credentials) -> Result<(), CredError> {
        let payload = creds.encode()?;
        self.entry()?.set_secret(&payload).map_err(store_error)
    }

    /// Forgets the pairing on this computer (the phone keeps its side until it is unpaired there
    /// or re-paired). Deleting a missing item succeeds. Blocking (D-Bus).
    pub fn delete(&self) -> Result<(), CredError> {
        match self.entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(store_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Credentials {
        Credentials {
            session_key: Zeroizing::new((0u8..32).collect()),
            peer_id: "5eed5eed0123456789abcdef".into(),
            device_name: "V2503".into(),
            usb_serial: Some("PHONESERIAL0002".into()),
        }
    }

    #[test]
    fn roundtrips_with_and_without_optionals() {
        let c = sample();
        assert_eq!(Credentials::decode(&c.encode().expect("enc")).expect("dec"), c);
        let mut bare = sample();
        bare.usb_serial = None;
        assert_eq!(Credentials::decode(&bare.encode().expect("enc")).expect("dec"), bare);
    }

    #[test]
    fn rejects_bad_payloads() {
        let good = sample().encode().expect("enc").to_vec();
        assert_eq!(Credentials::decode(&good[..good.len() - 1]), Err(CredError::Corrupt));
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(Credentials::decode(&extra), Err(CredError::Corrupt));
        let mut magic = good.clone();
        magic[0] = b'X';
        assert_eq!(Credentials::decode(&magic), Err(CredError::Corrupt));
        let mut version = good;
        version[4] = 3;
        assert_eq!(Credentials::decode(&version), Err(CredError::Corrupt));
        let mut short = sample();
        short.session_key = Zeroizing::new(vec![1; 8]);
        assert!(short.encode().is_err());
        let mut no_peer = sample();
        no_peer.peer_id.clear();
        assert!(no_peer.encode().is_err());
    }

    #[test]
    fn debug_hides_the_key() {
        let d = format!("{:?}", sample());
        assert!(!d.contains("session_key"));
        assert!(d.contains("5eed5eed…cdef"));
    }

    /// Upstream's v1 payload: key, peer id, device name, last LAN host, USB serial.
    fn v1_payload(host: &str, serial: &str) -> Vec<u8> {
        let mut out = b"CNDW\x01".to_vec();
        for field in [
            &(0u8..32).collect::<Vec<u8>>()[..],
            b"5eed5eed0123456789abcdef",
            b"V2503",
            host.as_bytes(),
            serial.as_bytes(),
        ] {
            out.extend_from_slice(&u16::try_from(field.len()).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    #[test]
    fn reads_upstream_v1_and_drops_its_host() {
        let c = Credentials::decode(&v1_payload("192.168.1.20", "PHONESERIAL0002")).expect("v1");
        assert_eq!(c, sample());
        // Re-encoding writes v2, without any host.
        let again = c.encode().expect("enc");
        assert_eq!(again[4], 2);
        assert!(!again.windows(12).any(|w| w == b"192.168.1.20"));
        assert_eq!(Credentials::decode(&v1_payload("", "")).expect("v1").usb_serial, None);
    }

    #[test]
    fn shortens_peer_ids() {
        assert_eq!(short_peer("abc"), "abc");
        assert_eq!(short_peer("0123456789abcdef"), "01234567…cdef");
    }
}
