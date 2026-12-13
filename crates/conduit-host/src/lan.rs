//! Local network interfaces for QR pairing (port of the Mac app's
//! `LanEndpointHelpers.pairingInterfaceOptions`): private IPv4 only (RFC 1918), no loopback,
//! link-local, CGNAT, containers, VMs or tunnels; Wi-Fi ranked first.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInterface {
    pub name: String,
    pub ip: Ipv4Addr,
    /// "Wi-Fi (wlp1s0) · 192.168.1.20"
    pub label: String,
    pub rank: u8,
}

pub fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// Linux interfaces that never reach the phone: loopback, container and VM bridges, virtual
/// Ethernet pairs, VPN and overlay tunnels.
pub fn is_virtual(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "lo",
        "docker",
        "br-",
        "virbr",
        "veth",
        "vnet",
        "vmnet",
        "vboxnet",
        "lxcbr",
        "lxdbr",
        "incusbr",
        "podman",
        "cni",
        "flannel",
        "cali",
        "cilium",
        "waydroid",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "zt",
        "nordlynx",
        "proton",
        "ham",
        "ipsec",
        "gre",
        "sit",
        "ip6tnl",
        "dummy",
    ];
    let n = name.to_ascii_lowercase();
    PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Wi-Fi 0, Ethernet 1, USB tethering 2, bridges 3, anything else 4. `wifi` is the sysfs answer
/// for this interface ([`crate::gateway::is_wifi_interface`]).
pub fn rank(name: &str, wifi: bool) -> u8 {
    let n = name.to_ascii_lowercase();
    if wifi || n.starts_with("wl") {
        0
    } else if n.starts_with("en") || n.starts_with("eth") {
        1
    } else if n.starts_with("usb") || n.starts_with("rndis") {
        2
    } else if n.starts_with("br") || n.starts_with("ap") {
        3
    } else {
        4
    }
}

pub fn label(name: &str, ip: Ipv4Addr, rank: u8) -> String {
    let kind = match rank {
        0 => "Wi-Fi",
        1 => "Ethernet",
        2 => "USB tethering",
        3 => "Bridge",
        _ => "Network",
    };
    format!("{kind} ({name}) · {ip}")
}

/// Keeps pairing candidates from `(interface, address)` pairs, best first, one per address.
pub fn select(
    addrs: impl IntoIterator<Item = (String, Ipv4Addr)>,
    is_wifi: impl Fn(&str) -> bool,
) -> Vec<PairingInterface> {
    let mut out: Vec<PairingInterface> = addrs
        .into_iter()
        .filter(|(name, ip)| !ip.is_loopback() && !is_virtual(name) && is_private_v4(*ip) && !is_cgnat(*ip))
        .map(|(name, ip)| {
            let rank = rank(&name, is_wifi(&name));
            PairingInterface { label: label(&name, ip, rank), rank, name, ip }
        })
        .collect();
    out.sort_by(|a, b| a.rank.cmp(&b.rank).then(a.name.cmp(&b.name)));
    let mut seen = Vec::new();
    out.retain(|i| {
        let fresh = !seen.contains(&i.ip);
        seen.push(i.ip);
        fresh
    });
    out
}

/// Candidate interfaces, best first. Blocking (`getifaddrs` and sysfs reads).
pub fn pairing_interfaces() -> Vec<PairingInterface> {
    let addrs = if_addrs::get_if_addrs().unwrap_or_default().into_iter().filter_map(|i| match i.ip() {
        std::net::IpAddr::V4(ip) => Some((i.name, ip)),
        std::net::IpAddr::V6(_) => None,
    });
    select(addrs, crate::gateway::is_wifi_interface)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    #[test]
    fn private_ranges() {
        assert!(is_private_v4(v4("10.1.2.3")));
        assert!(is_private_v4(v4("172.18.4.103")));
        assert!(is_private_v4(v4("192.168.1.20")));
        assert!(!is_private_v4(v4("172.32.0.1")));
        assert!(!is_private_v4(v4("8.8.8.8")));
        assert!(is_cgnat(v4("100.64.0.1")));
    }

    #[test]
    fn ranks_linux_names() {
        assert_eq!(rank("wlp1s0", false), 0);
        assert_eq!(rank("wlan0", false), 0);
        assert_eq!(rank("mywifi", true), 0);
        assert_eq!(rank("enp2s0", false), 1);
        assert_eq!(rank("eth0", false), 1);
        assert_eq!(rank("usb0", false), 2);
        assert_eq!(rank("br0", false), 3);
        assert_eq!(rank("ppp0", false), 4);
        for virt in ["lo", "docker0", "br-1a2b3c", "virbr0", "veth12ab", "wg0", "tailscale0", "tun0", "zt5u4"] {
            assert!(is_virtual(virt), "{virt}");
        }
        for real in ["wlp1s0", "enp2s0", "eth0", "usb0", "br0"] {
            assert!(!is_virtual(real), "{real}");
        }
    }

    #[test]
    fn selects_and_orders_interfaces() {
        let addrs = vec![
            ("enp2s0".to_string(), v4("192.168.1.30")),
            ("wlp1s0".to_string(), v4("192.168.1.20")),
            ("docker0".to_string(), v4("172.17.0.1")),
            ("virbr0".to_string(), v4("192.168.122.1")),
            ("lo".to_string(), v4("127.0.0.1")),
            ("tailscale0".to_string(), v4("100.101.1.2")),
            ("enx00e04c".to_string(), v4("10.0.0.9")),
            ("wlp1s0".to_string(), v4("192.168.1.20")),
            ("ppp0".to_string(), v4("8.8.4.4")),
        ];
        let out = select(addrs, |n| n.starts_with("wl"));
        let names: Vec<&str> = out.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["wlp1s0", "enp2s0", "enx00e04c"]);
        assert_eq!(out[0].label, "Wi-Fi (wlp1s0) · 192.168.1.20");
    }
}
