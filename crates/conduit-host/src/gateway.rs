//! This computer's Wi-Fi default gateways (IPv4). When the computer is on the phone's Mobile
//! Hotspot, the gateway is the phone itself (port of the Mac app's
//! `LanHostInspector.wifiDefaultGatewayIPv4`), and the app must never toggle the phone's Wi-Fi or
//! Airplane Mode then.
//!
//! `None` means "could not tell"; callers treat that as possibly on the hotspot. `Some(vec![])`
//! means no Wi-Fi interface has a default gateway.

use std::net::Ipv4Addr;
use std::path::Path;

/// Keeps usable gateway addresses: not unspecified, loopback, broadcast or multicast; no duplicates.
pub fn usable(ips: impl IntoIterator<Item = Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for ip in ips {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

/// Default IPv4 gateways from `/proc/net/route` text, for interfaces where `is_wifi(iface)`.
/// Columns: Iface Destination Gateway Flags ... (hex, little-endian addresses).
pub fn gateways_from_proc_route(text: &str, is_wifi: impl Fn(&str) -> bool) -> Vec<Ipv4Addr> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [iface, dest, gw, flags, ..] = cols.as_slice() else { continue };
        let (Ok(dest), Ok(gw), Ok(flags)) =
            (u32::from_str_radix(dest, 16), u32::from_str_radix(gw, 16), u32::from_str_radix(flags, 16))
        else {
            continue;
        };
        if dest != 0 || flags & (RTF_UP | RTF_GATEWAY) != (RTF_UP | RTF_GATEWAY) || !is_wifi(iface) {
            continue;
        }
        out.push(Ipv4Addr::from(gw.swap_bytes()));
    }
    out
}

/// A wireless interface has `wireless/` or `phy80211` in sysfs. Odd names are rejected before
/// they reach a path. Blocking (sysfs reads).
pub fn is_wifi_interface(iface: &str) -> bool {
    if iface.is_empty() || iface.contains('/') || iface.starts_with('.') {
        return false;
    }
    let base = Path::new("/sys/class/net").join(iface);
    base.join("wireless").exists() || base.join("phy80211").exists()
}

/// Default routes of wireless interfaces from `/proc/net/route`. Blocking (file reads).
pub fn wifi_gateways_v4() -> Option<Vec<Ipv4Addr>> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    Some(usable(gateways_from_proc_route(&text, is_wifi_interface)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_usable_unique_gateways() {
        let ips =
            ["192.168.43.1", "0.0.0.0", "127.0.0.1", "192.168.43.1", "255.255.255.255", "224.0.0.1", "172.18.0.1"]
                .iter()
                .filter_map(|s| s.parse().ok());
        let out: Vec<String> = usable(ips).iter().map(|i| i.to_string()).collect();
        assert_eq!(out, vec!["192.168.43.1", "172.18.0.1"]);
    }

    #[test]
    fn reads_wifi_default_gateways() {
        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlp1s0\t00000000\t012BA8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            wlp1s0\t002BA8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
            enp2s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            wlp1s0\t00000000\t0101A8C0\t0001\t0\t0\t600\t00000000\t0\t0\t0\n";
        let gws = gateways_from_proc_route(route, |i| i.starts_with("wl"));
        assert_eq!(gws, vec![Ipv4Addr::new(192, 168, 43, 1)]);
        assert!(gateways_from_proc_route("", |_| true).is_empty());
        assert!(gateways_from_proc_route("header\ngarbage line\n", |_| true).is_empty());
    }

    #[test]
    fn rejects_odd_interface_names() {
        assert!(!is_wifi_interface(""));
        assert!(!is_wifi_interface("../etc"));
        assert!(!is_wifi_interface(".."));
    }
}
