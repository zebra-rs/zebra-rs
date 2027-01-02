//! A CE that takes path identifiers (ADD-PATH) must be told of a change to
//! the IPv4 routes the VRF puts into its Loc-RIB itself: its `network`
//! routes and what it imports from the VPN tables. The twin of
//! `bgp/tests/addpath_local_routes.rs`, which covers the default instance.
use super::rpki_tests::Vrf;
use super::*;
use bgp_packet::{Afi, AfiSafi, BgpAttr, Safi};
use ipnet::Ipv4Net;

const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};

/// The path identifiers `ident` holds for `prefix`.
fn held(vrf: &Vrf, ident: usize, prefix: Ipv4Net) -> Vec<u32> {
    let out = &vrf.vrf.peers.get_by_idx(ident).unwrap().adj_out;
    let rows = out.v4.0.get(&prefix).into_iter().flatten();
    let mut ids: Vec<u32> = rows.map(|r| r.local_id).collect();
    ids.sort();
    ids
}

/// A `network` and the imports of two RDs are three paths to a prefix. Each
/// reaches the CE as it comes, and only the one that goes is withdrawn.
#[tokio::test]
async fn an_addpath_ce_is_told_of_every_local_path() {
    let prefix: Ipv4Net = "10.71.1.0/24".parse().unwrap();
    let mut vrf = Vrf::unattached("vrf-blue");
    let ce = vrf.peer("10.1.0.2", 65101, |peer| {
        peer.opt.add_path.entry(V4U).or_default().send = true;
    });
    let plain = vrf.peer("10.2.0.2", 65102, |_| {});
    let rds = ["65002:1", "65003:1"].map(|rd| rd.parse().unwrap());

    vrf.vrf.originate_self_network_v4(prefix);
    assert_eq!(held(&vrf, plain, prefix).len(), 1, "control");
    let network = held(&vrf, ce, prefix);
    assert_eq!(network.len(), 1);
    assert_ne!(network[0], 0, "under an identifier");

    let import = |vrf: &mut Vrf, rd| {
        let attr = BgpAttr::new();
        vrf.vrf
            .handle_import_v4(rd, ImportSource::Vpn, prefix, attr, 100, &[], false);
    };
    import(&mut vrf, rds[0]);
    assert_eq!(held(&vrf, ce, prefix).len(), 2);
    import(&mut vrf, rds[1]);
    let all = held(&vrf, ce, prefix);
    assert_eq!(all.len(), 3);

    vrf.vrf
        .handle_withdraw_import(rds[0], ImportSource::Vpn, prefix);
    let left = held(&vrf, ce, prefix);
    assert_eq!(left.len(), 2, "the import of the other RD stays");
    assert!(left.contains(&network[0]));

    vrf.vrf.withdraw_self_network_v4(prefix);
    let left = held(&vrf, ce, prefix);
    assert_eq!(left.len(), 1);
    assert_ne!(left, network, "the import is what is left");

    vrf.vrf
        .handle_withdraw_import(rds[1], ImportSource::Vpn, prefix);
    assert!(held(&vrf, ce, prefix).is_empty());
    assert!(held(&vrf, plain, prefix).is_empty(), "control");
}
