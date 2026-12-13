//! On-machine check of the Linux host services. Prints counts, names and states only: never
//! serials, keys or phone content.
//!
//! `cargo run -p conduit-host --example host_check`                  host name, adb, interfaces, gateways
//! `cargo run -p conduit-host --example host_check -- --secret-store` + Secret Service round trip
//!     (save, load in a new process, delete) on a separate test item, never the real pairing
//! `cargo run -p conduit-host --example host_check -- --mdns`         + 4 s browse for `_conduit._tcp`

#[cfg(target_os = "linux")]
mod check {
    use conduit_host::creds::{Credentials, SecretStore};
    use conduit_host::{adb, discovery, gateway, host, lan};
    use std::process::ExitCode;
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const TEST_SERVICE: &str = "com.conduit.linux.selftest";

    fn sample() -> Credentials {
        // A fixed, obviously fake key: the check proves storage works, it holds nothing secret.
        Credentials {
            session_key: Zeroizing::new(vec![0x5a; 32]),
            peer_id: "selftest0000000000000000".into(),
            device_name: "Conduit self-test".into(),
            last_lan_host: None,
            usb_serial: None,
        }
    }

    fn secret_store() -> bool {
        let store = SecretStore::with_service(TEST_SERVICE);
        if let Err(e) = store.save(&sample()) {
            println!("secret store: save FAILED: {e}");
            return false;
        }
        // Load in a fresh process, so the item really came from the Secret Service.
        let me = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                println!("secret store: no current exe: {e}");
                return false;
            }
        };
        let loaded = std::process::Command::new(me).arg("--secret-store-load").status();
        let loaded_ok = matches!(loaded, Ok(s) if s.success());
        println!("secret store: save ok, load in a new process {}", if loaded_ok { "ok" } else { "FAILED" });
        let deleted = store.delete().is_ok() && matches!(store.load(), Ok(None));
        println!("secret store: delete {}", if deleted { "ok (item gone)" } else { "FAILED" });
        loaded_ok && deleted
    }

    fn secret_store_load() -> ExitCode {
        match SecretStore::with_service(TEST_SERVICE).load() {
            Ok(Some(c)) if c == sample() => ExitCode::SUCCESS,
            Ok(Some(_)) => {
                println!("secret store: loaded item differs");
                ExitCode::FAILURE
            }
            Ok(None) => {
                println!("secret store: item missing in the new process");
                ExitCode::FAILURE
            }
            Err(e) => {
                println!("secret store: load failed: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn mdns() {
        let Ok((daemon, rx)) = discovery::browse().map_err(|e| println!("mdns: browse failed: {e}")) else { return };
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut resolved = 0usize;
        let mut v3 = 0usize;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(left) {
                Ok(discovery::ServiceEvent::ServiceResolved(info)) => {
                    resolved += 1;
                    if info.get_property_val_str("v") == Some("3") {
                        v3 += 1;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = daemon.shutdown();
        println!("mdns: {resolved} _conduit._tcp advert(s) resolved, {v3} with v=3");
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.iter().any(|a| a == "--secret-store-load") {
            return secret_store_load();
        }
        println!("computer name: {}", host::computer_name());
        match adb::locate_adb() {
            None => println!("adb: not found (install android-tools / adb, or set CONDUIT_ADB)"),
            Some(path) => {
                println!("adb: {}", path.display());
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        println!("tokio: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match rt.block_on(adb::device_report(&path)) {
                    Ok(r) => println!(
                        "adb devices: {} usable phone(s), {} unauthorized, {} without permission (udev)",
                        r.phones.len(),
                        r.unauthorized,
                        r.no_permissions
                    ),
                    Err(e) => println!("adb devices: {e}"),
                }
            }
        }
        let ifaces = lan::pairing_interfaces();
        println!("pairing interfaces: {}", ifaces.len());
        for i in &ifaces {
            println!("  {}", i.label);
        }
        match gateway::wifi_gateways_v4() {
            None => println!("wi-fi gateways: unknown"),
            Some(g) => println!("wi-fi gateways: {}", g.len()),
        }
        let mut ok = true;
        if args.iter().any(|a| a == "--secret-store") {
            ok &= secret_store();
        }
        if args.iter().any(|a| a == "--mdns") {
            mdns();
        }
        if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    check::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("host_check runs on Linux only");
}
