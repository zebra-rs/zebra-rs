//! A neighbor that takes path identifiers (ADD-PATH) must be told of a
//! change to the IPv4 and VPN routes this router puts into the Loc-RIB
//! itself: a `network`, a redistributed route, what a VRF exports.
//!
//! These wrote the Loc-RIB and then ran the plain fan-out alone, which
//! leaves ADD-PATH neighbors out. Such a neighbor got the routes there were
//! when its session came up and heard nothing of them again.
use super::addpath_nht_review_tests::{
    Rx, add_peer, announce_v4, fib_ack, fresh_bgp, resolve, withdrawn_v4,
};
use super::*;
use crate::bgp::vrf::BgpGlobalMsg;
use crate::rib::RibType;
use bgp_packet::{Afi, AfiSafi, BgpAttr, Med, RouteDistinguisher, Safi};
use ipnet::{IpNet, Ipv4Net};

const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};
const VPNV4: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::MplsVpn,
};
const VPNV6: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::MplsVpn,
};
const PREFIX: &str = "10.70.1.0/24";
const RD: &str = "65001:1";

fn p4() -> Ipv4Net {
    PREFIX.parse().unwrap()
}

/// A neighbor that takes path identifiers and one that does not.
fn topology(fams: &[AfiSafi]) -> (Bgp, usize, usize, Rx) {
    let mut bgp = fresh_bgp();
    let (addpath, rx) = add_peer(&mut bgp, "10.0.0.4", 65004, fams, fams);
    let (plain, rx_plain) = add_peer(&mut bgp, "10.0.0.5", 65005, fams, &[]);
    Box::leak(Box::new(rx_plain));
    (bgp, addpath, plain, rx)
}

/// What `ident` holds for `prefix` (under `RD`, for a VPN family) in its
/// Adj-RIB-Out: each path's identifier and MED, in the order of the first.
fn held(bgp: &Bgp, ident: usize, fam: AfiSafi, prefix: &str) -> Vec<(u32, Option<u32>)> {
    let rd: RouteDistinguisher = RD.parse().unwrap();
    let out = &bgp.peers.get_by_idx(ident).unwrap().adj_out;
    let rows = match (prefix.parse::<IpNet>().unwrap(), fam.safi) {
        (IpNet::V4(p), Safi::Unicast) => out.v4.0.get(&p),
        (IpNet::V4(p), _) => out.v4vpn.get(&rd).and_then(|t| t.0.get(&p)),
        (IpNet::V6(p), _) => out.v6vpn.get(&rd).and_then(|t| t.0.get(&p)),
    };
    let mut rows: Vec<_> = rows
        .into_iter()
        .flatten()
        .map(|r| (r.local_id, r.attr.med.as_ref().map(|m| m.med)))
        .collect();
    rows.sort();
    rows
}

fn ids(bgp: &Bgp, ident: usize, fam: AfiSafi, prefix: &str) -> Vec<u32> {
    held(bgp, ident, fam, prefix).iter().map(|r| r.0).collect()
}

/// A `network` comes and goes.
#[tokio::test]
async fn a_network_reaches_an_addpath_neighbor_and_leaves_it() {
    let (mut bgp, addpath, plain, mut rx) = topology(&[V4U]);
    bgp.route_add(p4());
    assert_eq!(ids(&bgp, plain, V4U, PREFIX).len(), 1, "control");
    let sent = ids(&bgp, addpath, V4U, PREFIX);
    assert_eq!(sent.len(), 1);
    assert_ne!(sent[0], 0, "under an identifier");
    assert!(withdrawn_v4(&mut rx).is_empty());

    bgp.route_del(p4());
    assert!(ids(&bgp, plain, V4U, PREFIX).is_empty(), "control");
    assert!(ids(&bgp, addpath, V4U, PREFIX).is_empty());
    assert_eq!(withdrawn_v4(&mut rx), sent, "withdrawn by its identifier");
}

/// A redistributed route changes in place, next to a `network` for the same
/// prefix, and goes. It keeps its identifier, nothing is withdrawn before it
/// goes, and the other path stays where it is.
#[tokio::test]
async fn a_redistributed_route_is_a_path_of_its_own() {
    let (mut bgp, addpath, _plain, mut rx) = topology(&[V4U]);
    bgp.route_redist_inject(RibType::Kernel, p4(), 70);
    let sent = held(&bgp, addpath, V4U, PREFIX);
    let [(kernel, Some(70))] = sent[..] else {
        panic!("one path with the metric as MED: {sent:?}");
    };

    bgp.route_add(p4());
    let both = ids(&bgp, addpath, V4U, PREFIX);
    assert_eq!(both.len(), 2, "the `network` is a second path");
    assert!(both.contains(&kernel));

    bgp.route_redist_inject(RibType::Kernel, p4(), 60);
    assert!(
        held(&bgp, addpath, V4U, PREFIX).contains(&(kernel, Some(60))),
        "the new metric, under the same identifier"
    );
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX), both);
    assert!(withdrawn_v4(&mut rx).is_empty(), "nothing went so far");

    bgp.route_redist_withdraw(RibType::Kernel, p4());
    let network: Vec<u32> = both.into_iter().filter(|id| *id != kernel).collect();
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX), network);
    assert_eq!(withdrawn_v4(&mut rx), [kernel]);
}

/// Our own route next to one a neighbor sent: both reach the ADD-PATH
/// neighbor, and when ours goes the other stays.
#[tokio::test]
async fn a_neighbors_path_stays_when_the_network_goes() {
    let (mut bgp, addpath, plain, mut rx) = topology(&[V4U]);
    let (a, _ra) = add_peer(&mut bgp, "10.0.0.2", 65002, &[V4U], &[]);
    announce_v4(&mut bgp, a, PREFIX, "65002", "10.0.0.2");
    resolve(&mut bgp, "10.0.0.2", true);
    let theirs = ids(&bgp, addpath, V4U, PREFIX);
    assert_eq!(theirs.len(), 1);

    bgp.route_add(p4());
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX).len(), 2);
    let _ = withdrawn_v4(&mut rx);
    bgp.route_del(p4());
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX), theirs);
    assert_eq!(withdrawn_v4(&mut rx).len(), 1);
    assert_eq!(ids(&bgp, plain, V4U, PREFIX).len(), 1, "control");
}

/// `suppress-fib-pending`: our route's end makes a neighbor's path the best
/// one, which waits for the forwarding plane. The withdrawal does not.
#[tokio::test]
async fn a_withdrawal_does_not_wait_for_the_fib_ack() {
    let (mut bgp, addpath, plain, mut rx) = topology(&[V4U]);
    let (a, _ra) = add_peer(&mut bgp, "10.0.0.2", 65002, &[V4U], &[]);
    announce_v4(&mut bgp, a, PREFIX, "65002", "10.0.0.2");
    resolve(&mut bgp, "10.0.0.2", true);
    let theirs = ids(&bgp, addpath, V4U, PREFIX);
    bgp.route_add(p4());
    let _ = withdrawn_v4(&mut rx);

    bgp.local_rib.suppress_fib_pending = true;
    bgp.route_del(p4());
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX), theirs);
    assert_eq!(withdrawn_v4(&mut rx).len(), 1, "at once");
    fib_ack(&mut bgp, PREFIX);
    assert_eq!(ids(&bgp, addpath, V4U, PREFIX), theirs);
    assert_eq!(ids(&bgp, plain, V4U, PREFIX).len(), 1);
}

/// What a VRF exports, as VPNv4 and VPNv6: added, changed, withdrawn.
#[tokio::test]
async fn a_vrf_export_reaches_an_addpath_neighbor_and_leaves_it() {
    let vrf = || "vrf-blue".to_string();
    for (fam, prefix) in [(VPNV4, "10.71.1.0/24"), (VPNV6, "2001:db8:71:1::/64")] {
        let (mut bgp, addpath, plain, _rx) = topology(&[VPNV4, VPNV6]);
        // A VPNv6 route leaves with our IPv6 address as next hop.
        for ident in [addpath, plain] {
            let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
            peer.param.local_addr = Some("[2001:db8::9]:179".parse().unwrap());
        }
        bgp.rib_known_vrfs.insert(vrf(), Default::default());
        let cfg = crate::bgp::vrf_config::BgpVrfConfig {
            rd: Some(RD.parse().unwrap()),
            ..Default::default()
        };
        bgp.vrfs.insert(vrf(), cfg);
        let export = |bgp: &mut Bgp, med: u32| {
            let mut attr = BgpAttr::new();
            attr.med = Some(Med::new(med));
            let (vrf, label) = (vrf(), 100);
            bgp.process_vrf_global_msg(match prefix.parse().unwrap() {
                IpNet::V4(prefix) => BgpGlobalMsg::Export {
                    vrf,
                    prefix,
                    attr,
                    label,
                    to: crate::bgp::vrf::ExportTo::Both,
                    via_ibgp: false,
                },
                IpNet::V6(prefix) => BgpGlobalMsg::ExportV6 {
                    vrf,
                    prefix,
                    attr,
                    label,
                    to: crate::bgp::vrf::ExportTo::Both,
                    via_ibgp: false,
                },
            });
        };
        export(&mut bgp, 70);
        assert_eq!(ids(&bgp, plain, fam, prefix).len(), 1, "control: {prefix}");
        let sent = held(&bgp, addpath, fam, prefix);
        let [(id, Some(70))] = sent[..] else {
            panic!("{prefix}: one path: {sent:?}");
        };
        assert_ne!(id, 0, "{prefix}: under an identifier");

        export(&mut bgp, 60);
        assert_eq!(held(&bgp, addpath, fam, prefix), [(id, Some(60))]);

        bgp.process_vrf_global_msg(match prefix.parse().unwrap() {
            IpNet::V4(prefix) => BgpGlobalMsg::WithdrawExport {
                vrf: vrf(),
                prefix,
                to: crate::bgp::vrf::ExportTo::Both,
            },
            IpNet::V6(prefix) => BgpGlobalMsg::WithdrawExportV6 {
                vrf: vrf(),
                prefix,
                to: crate::bgp::vrf::ExportTo::Both,
            },
        });
        assert!(
            ids(&bgp, plain, fam, prefix).is_empty(),
            "control: {prefix}"
        );
        assert!(ids(&bgp, addpath, fam, prefix).is_empty(), "{prefix}");
    }
}
