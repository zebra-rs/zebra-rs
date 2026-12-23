use sysctl::Sysctl;

const CTLNAMES: &[(&str, &str)] = &[
    ("net.ipv4.ip_forward", "1"),
    // Loosen IPv4 reverse-path filtering. An SRv6 L3VPN egress (End.DT46)
    // decapsulates an inner IPv4 packet and re-injects it on the SR dummy
    // (`sr0`), whose interface is asymmetric to the packet source's return
    // path (a separate H.Encap route) — strict RPF (the common distro
    // default of `1`) would silently drop it, so VPNv4-over-SRv6 forwarding
    // would black-hole while VPNv6 (no RPF) worked. A router forwards
    // asymmetric traffic by design, so disable it globally (matches FRR's
    // SRv6 guidance). `all` is the max with the per-interface value, so it
    // must be `0` for any interface to be loose.
    ("net.ipv4.conf.all.rp_filter", "0"),
    ("net.ipv4.conf.default.rp_filter", "0"),
    ("net.ipv6.conf.all.forwarding", "1"),
    ("net.ipv6.conf.all.seg6_enabled", "1"),
    ("net.ipv6.conf.default.seg6_enabled", "1"),
    ("net.ipv6.conf.all.keep_addr_on_down", "1"),
    ("net.ipv6.conf.default.keep_addr_on_down", "1"),
    ("net.vrf.strict_mode", "1"),
    // Let the global unbound `:179` BGP listener accept inbound TCP
    // connections that arrive on a VRF (l3mdev) interface. Without it the
    // kernel drops the SYN — there is no listener in the VRF's routing
    // table — and a per-VRF BGP peer (e.g. a PE-CE session inside a VRF,
    // as in Inter-AS MPLS/VPN Option A) can never accept and stays stuck
    // in Active. The accept dispatcher then routes the connection to the
    // owning VRF task by source IP. Mirrors FRR's `bgp_vrf` enablement.
    ("net.ipv4.tcp_l3mdev_accept", "1"),
    // The same for UDP, and for the same reason: BFD has one socket per
    // port, in no VRF, for the sessions of every VRF. Without this the
    // kernel does not deliver it a control packet that arrives on a VRF
    // interface, and the BFD session of a neighbor in a VRF (a PE-CE
    // session under `router bgp vrf`) never leaves Down. The packet's
    // interface, which the socket is told, is what finds the session.
    // One sysctl for both address families.
    ("net.ipv4.udp_l3mdev_accept", "1"),
    // The kernel's ceiling: it caps the sysctl at 2^20 - 1, and an ILM's
    // label must be below it, so 1048574 is the last usable label. The
    // dynamic label space ends there (`rib::label_space::PLATFORM_LABELS`).
    ("net.mpls.platform_labels", "1048575"),
];

/// Set a single sysctl node to `value`. Fails when the node is absent —
/// the module backing it isn't loaded (e.g. `mpls_router` for the
/// `net.mpls.*` tree, the `vrf` module for `net.vrf.*`) or the kernel
/// lacks the feature entirely — or when the write is rejected.
fn sysctl_set(ctlname: &str, value: &str) -> anyhow::Result<()> {
    let ctl = sysctl::Ctl::new(ctlname)?;
    let _ = ctl.set_value_string(value)?;
    Ok(())
}

/// Apply the router's baseline sysctls, returning one human-readable
/// message per knob that could not be set.
///
/// Kernel features are optional: a sysctl node is missing when its module
/// isn't loaded or the kernel was built without it. Bailing at the first
/// failure would leave every later knob in `CTLNAMES` unset, so we try
/// each independently and accumulate the failures instead of returning
/// early. The caller surfaces the collected messages via `tracing::warn!`
/// so the operator knows which feature isn't active — an empty vector
/// means everything applied.
pub fn sysctl_enable() -> Vec<String> {
    let mut errors = Vec::new();
    for (ctlname, value) in CTLNAMES.iter() {
        if let Err(e) = sysctl_set(ctlname, value) {
            errors.push(format!("sysctl {ctlname} = {value}: {e}"));
        }
    }
    errors
}

/// The `/proc/sys` path of the per-interface sysctl `<tree>.<ifname>.<leaf>`.
/// A dotted name cannot express it: an interface name may hold a dot
/// (`eth0.100`), which the dotted form splits into two path components.
fn iface_sysctl_path(tree: &str, ifname: &str, leaf: &str) -> std::path::PathBuf {
    std::path::Path::new("/proc/sys")
        .join(tree.replace('.', "/"))
        .join(ifname)
        .join(leaf)
}

/// Set a per-interface sysctl by its path. Every per-interface knob on an
/// interface with a dot in its name used to fail, MPLS input among them.
fn sysctl_set_iface(tree: &str, ifname: &str, leaf: &str, value: &str) -> anyhow::Result<()> {
    std::fs::write(iface_sysctl_path(tree, ifname, leaf), value)?;
    Ok(())
}

pub fn sysctl_mpls_enable(ifname: &str) -> anyhow::Result<()> {
    sysctl_set_iface("net.mpls.conf", ifname, "input", "1")
}

/// Set the global kernel MPLS→IP TTL propagation for locally-originated
/// traffic (`net.mpls.ip_ttl_propagate`): `true` = uniform (copy the inner IP
/// TTL into the imposed label so the LSP is visible), `false` = pipe (seed the
/// label TTL independently, hiding the LSP). This governs the host kernel's
/// own MPLS imposition — the lwtunnel MPLS encap routes zebra installs for the
/// router's own traffic — which is the `propagate-local` half of RFC 3443's
/// forwarded/local split. The cradle data plane imposes only forwarded/transit
/// traffic, so the forwarded half is teed there instead. The sysctl exists
/// once the mpls_router module is loaded (`net.mpls.platform_labels`).
pub fn sysctl_mpls_ip_ttl_propagate(propagate: bool) -> anyhow::Result<()> {
    sysctl_set(
        "net.mpls.ip_ttl_propagate",
        if propagate { "1" } else { "0" },
    )
}

pub fn sysctl_seg6_enable(ifname: &str) -> anyhow::Result<()> {
    sysctl_set_iface("net.ipv6.conf", ifname, "seg6_enabled", "1")
}

pub fn sysctl_keep_addr_on_down(ifname: &str) -> anyhow::Result<()> {
    sysctl_set_iface("net.ipv6.conf", ifname, "keep_addr_on_down", "1")
}

/// Whether the kernel keeps the secondary IPv4 addresses of a subnet on
/// `ifname` when the primary one is deleted, and makes one of them the
/// primary. Set for all interfaces or for this one.
pub fn sysctl_promote_secondaries(ifname: &str) -> bool {
    ["all", ifname].into_iter().any(|name| {
        std::fs::read_to_string(iface_sysctl_path(
            "net.ipv4.conf",
            name,
            "promote_secondaries",
        ))
        .is_ok_and(|value| value.trim() != "0")
    })
}

#[cfg(test)]
mod tests {
    use super::{CTLNAMES, iface_sysctl_path};
    use crate::rib::label_space::PLATFORM_LABELS;

    /// An interface name with a dot stays one path component.
    #[test]
    fn iface_sysctl_path_keeps_a_dotted_name_whole() {
        assert_eq!(
            iface_sysctl_path("net.mpls.conf", "eth0.100", "input"),
            std::path::Path::new("/proc/sys/net/mpls/conf/eth0.100/input")
        );
        assert_eq!(
            iface_sysctl_path("net.ipv6.conf", "eth0", "seg6_enabled"),
            std::path::Path::new("/proc/sys/net/ipv6/conf/eth0/seg6_enabled")
        );
    }

    #[test]
    fn platform_labels_matches_the_label_space() {
        let value = CTLNAMES
            .iter()
            .find(|(name, _)| *name == "net.mpls.platform_labels")
            .map(|(_, value)| *value);
        assert_eq!(value, Some(PLATFORM_LABELS.to_string().as_str()));
    }
}
