//! Review finding #24: a route-target change must take effect on the
//! routes already in the VPN tables.
//!
//! - An import-RT change on a VRF re-evaluates nothing: import RTs are
//!   read only when a route arrives, so an added RT imports none of the
//!   matching routes already held, and a removed one leaves the routes it
//!   imported in the VRF.
//! - An export-RT change re-tags the VRF's own VPN rows and re-advertises
//!   them to the peers, but never re-runs the import: a sibling VRF on the
//!   same PE keeps a route it no longer imports, and one that now imports
//!   it does not get it.
//! - A VPN peer that filters by RT Constraint (RFC 4684) is skipped when
//!   a route's RTs leave its membership — skipped without a withdraw, so
//!   it keeps the old advertisement.
use super::*;
use crate::bgp::peer::{Peer, PeerType, State};
use crate::bgp::route::{
    BgpRib, BgpRibType, ORIGINATED_PEER, VpnNexthop, route_advertise_to_peers,
    route_advertise_to_peers_vpnv6,
};
use crate::bgp::vrf::msg::{BgpVrfMsg, ImportSource};
use crate::bgp::vrf_config::BgpVrfConfig;
use crate::context::Task;
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, BgpPacket, CapMultiProtocol, ExtCommunityValue,
    Label, MpUnreachAttr, Origin, ParseOption, RouteDistinguisher, Safi, Vpnv4Nexthop,
    Vpnv6Nexthop,
};
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use tokio::sync::mpsc;

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const VPNV4: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::MplsVpn,
};
const VPNV6: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::MplsVpn,
};

fn fresh_bgp() -> Bgp {
    let (bgp, rib) = fresh_bgp_and_rib();
    Box::leak(Box::new(rib));
    bgp
}

/// What a BGP instance asks of the RIB.
pub(super) type RibAsked = mpsc::UnboundedReceiver<crate::rib::Message>;

/// A BGP instance, and what it asks of the RIB.
pub(super) fn fresh_bgp_and_rib() -> (Bgp, RibAsked) {
    let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
    let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
    let client =
        crate::rib::client::RibClient::new(inbound_tx, crate::rib::client::ProtoId::from_raw(0));
    Box::leak(Box::new(inbound_rx));
    let ctx = crate::context::ProtoContext::default_table(client);
    let (rib_tx, rib_out_rx) = mpsc::unbounded_channel();
    let (rib_inbound_tx, sub_inbound_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(sub_inbound_rx));
    let subscriber = crate::config::RibSubscriber::for_test(
        rib_tx,
        rib_inbound_tx,
        std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1)),
    );
    let (policy_tx, policy_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(policy_rx));
    let mut bgp = Bgp::new(
        ctx,
        rib_rx,
        subscriber,
        policy_tx,
        None,
        None,
        mpsc::channel(1).0,
    );
    bgp.router_id = ROUTER_ID;
    (bgp, rib_out_rx)
}

fn rt(s: &str) -> RouteDistinguisher {
    RouteDistinguisher::from_str(s).unwrap()
}

fn rts(list: &[&str]) -> BTreeSet<RouteDistinguisher> {
    list.iter().map(|s| rt(s)).collect()
}

pub(super) type VrfRx = crate::bgp::vrf::inst::BgpVrfReceiver;

/// The route-targets of one VRF, per family.
#[derive(Default, Clone, Copy)]
pub(super) struct Rts<'a> {
    pub(super) import_v4: &'a [&'a str],
    pub(super) export_v4: &'a [&'a str],
    pub(super) import_v6: &'a [&'a str],
    pub(super) export_v6: &'a [&'a str],
    pub(super) import_evpn: &'a [&'a str],
}

/// Register VRF `name` (RD `rd`) with the instance — its task handle, its
/// RT sets, its config — and return the receiving end of its inbox.
pub(super) fn add_vrf(bgp: &mut Bgp, name: &str, rd: &str, rts_: Rts) -> VrfRx {
    let (inbox, rx) = crate::bgp::vrf::inst::BgpVrfInbox::channel();
    let (show_tx, show_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(show_rx));
    bgp.vrf_registry.insert(
        name.to_string(),
        crate::bgp::vrf::BgpVrfHandle {
            inbox,
            router_id: ROUTER_ID,
            asn: 65000,
            bfd_client_tx: None,
            bfd_client: String::new(),
            show_tx,
            task: Task::spawn(async {}),
            label: 100,
            ilm_decap_ifindex: None,
            srv6_sid: None,
            rd: Some(rt(rd)),
            bmp_scope: None,
            bmp_peers_up: Default::default(),
        },
    );
    bgp.rib_known_vrfs.insert(
        name.to_string(),
        RibKnownVrf {
            import_rts_v4: rts(rts_.import_v4),
            export_rts_v4: rts(rts_.export_v4),
            import_rts_v6: rts(rts_.import_v6),
            export_rts_v6: rts(rts_.export_v6),
            evpn_import_rts: rts(rts_.import_evpn),
            ..Default::default()
        },
    );
    let cfg = BgpVrfConfig {
        rd: Some(rt(rd)),
        ..Default::default()
    };
    bgp.vrfs.insert(name.to_string(), cfg);
    rx
}

/// A committed RT change for VRF `name`, as the RIB delivers it.
pub(super) fn set_rts(bgp: &mut Bgp, name: &str, rts_: Rts) {
    bgp.process_rib_msg(RibRx::VrfRouteTargets {
        name: name.to_string(),
        ipv4_import_rts: rts(rts_.import_v4),
        ipv4_export_rts: rts(rts_.export_v4),
        ipv6_import_rts: rts(rts_.import_v6),
        ipv6_export_rts: rts(rts_.export_v6),
        mup_import_rts: BTreeSet::new(),
        mup_export_rts: BTreeSet::new(),
        evpn_import_rts: rts(rts_.import_evpn),
        evpn_export_rts: BTreeSet::new(),
    });
}

/// What a VRF task was told: `("import" | "withdraw", rd, prefix)`.
pub(super) fn told(rx: &mut VrfRx) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            BgpVrfMsg::ImportV4 { rd, prefix, .. } => {
                out.push(("import", rd.to_string(), prefix.to_string()))
            }
            BgpVrfMsg::WithdrawImport { rd, prefix, .. } => {
                out.push(("withdraw", rd.to_string(), prefix.to_string()))
            }
            BgpVrfMsg::ImportV6 { rd, prefix, .. } => {
                out.push(("import", rd.to_string(), prefix.to_string()))
            }
            BgpVrfMsg::WithdrawImportV6 { rd, prefix, .. } => {
                out.push(("withdraw", rd.to_string(), prefix.to_string()))
            }
            _ => {}
        }
    }
    out.sort();
    out
}

fn vpn_attr(nexthop: BgpNexthop, rts_: &[&str]) -> BgpAttr {
    tag_attr_with_export_rts(
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            nexthop: Some(nexthop),
            ..Default::default()
        },
        &rts(rts_),
    )
}

/// A received EVPN Type-5 route imports through the VRF's IPv4 / IPv6
/// import RTs like a VPN route, but its selected path lives in
/// `local_rib.evpn`, not in the shard's VPN tables (review of #24). Hold
/// one for `prefix` carrying RT 65000:200 and imported per blue's current
/// RTs, then change blue's import RTs — adding 65000:200 must import the
/// route, removing it must withdraw it.
fn check_type5_import_rt_change(prefix: ipnet::IpNet, remove: bool) {
    let shared = match prefix {
        ipnet::IpNet::V4(_) => Rts {
            import_v4: &["65000:200"],
            ..Default::default()
        },
        ipnet::IpNet::V6(_) => Rts {
            import_v6: &["65000:200"],
            ..Default::default()
        },
    };
    // The EVPN import RTs, where there are any, are read in their place.
    let evpn = Rts {
        import_evpn: &["65000:200"],
        ..Default::default()
    };
    let other = Rts {
        import_evpn: &["65000:300"],
        ..shared
    };
    for (matching, not) in [
        (shared, Rts::default()),
        (evpn, Rts::default()),
        (evpn, other),
    ] {
        check_type5_import(prefix, matching, not, remove);
    }
}

fn check_type5_import(prefix: ipnet::IpNet, matching: Rts, not: Rts, remove: bool) {
    let mut bgp = fresh_bgp();
    let mut blue = add_vrf(
        &mut bgp,
        "blue",
        "65000:2",
        if remove { matching } else { not },
    );
    let rd = rt("65000:9");
    let attr = vpn_attr(
        BgpNexthop::Ipv4("10.0.0.2".parse().unwrap()),
        &["65000:200"],
    );
    let rib = BgpRib::new(
        2,
        "10.0.0.2".parse().unwrap(),
        BgpRibType::IBGP,
        0,
        0,
        &attr,
        Some(Label::new(100, 0, true)),
        None,
        false,
    );
    bgp.local_rib.update_evpn(
        rd,
        bgp_packet::EvpnPrefix::IpPrefix { eth_tag: 0, prefix },
        rib,
    );
    // As for a received Type-5 best path.
    let key = bgp_packet::EvpnPrefix::IpPrefix { eth_tag: 0, prefix };
    let selected = bgp.local_rib.select_best_path_evpn(&rd, &key);
    bgp.vrfs_follow_type5(rd, &key, &selected);
    let before = told(&mut blue);
    assert_eq!(
        before.len(),
        usize::from(remove),
        "initial import follows the old RTs"
    );
    set_rts(&mut bgp, "blue", if remove { not } else { matching });
    assert_eq!(
        told(&mut blue),
        vec![(
            if remove { "withdraw" } else { "import" },
            rd.to_string(),
            prefix.to_string()
        )],
        "the RT change must also reconcile a held Type-5 route"
    );
}

#[tokio::test]
async fn type5_v4_import_rt_added_imports_the_held_route() {
    check_type5_import_rt_change("10.24.99.0/24".parse().unwrap(), false);
}

/// A VPN route and a received Type-5 route share `(RD, prefix)` with
/// different RTs: the VPN route 65000:100, the Type-5 route 65000:200. The
/// VRF holds one imported path per `(RD, source)`, so it holds the Type-5
/// route and, with `vpn_already_matched`, the VPN route beside it. Blue's
/// import RTs become 65000:100 alone — from 65000:200 (a switch), or from
/// both (a removal: the VPN route's own match does not change). Applying
/// the messages in delivery order, as the VRF does, blue must end up
/// holding the VPN route and only it (reviews of #24). While the VRF held
/// one path per `(RD, prefix)`, whichever table it came from, the
/// per-route replay imported the VPN route and then sent the Type-5
/// route's withdraw for the same key, erasing it; after a removal it sent
/// nothing, so blue kept the Type-5 route.
fn check_rt_switch_between_vpn_and_type5(prefix: ipnet::IpNet, vpn_already_matched: bool) {
    let mut bgp = fresh_bgp();
    let policy = |rt_value: &'static str| match prefix {
        ipnet::IpNet::V4(_) => Rts {
            import_v4: if rt_value == "old" && vpn_already_matched {
                &["65000:100", "65000:200"]
            } else if rt_value == "old" {
                &["65000:200"]
            } else {
                &["65000:100"]
            },
            ..Default::default()
        },
        ipnet::IpNet::V6(_) => Rts {
            import_v6: if rt_value == "old" && vpn_already_matched {
                &["65000:100", "65000:200"]
            } else if rt_value == "old" {
                &["65000:200"]
            } else {
                &["65000:100"]
            },
            ..Default::default()
        },
    };
    let mut blue = add_vrf(&mut bgp, "blue", "65000:2", policy("old"));
    let rd = rt("65000:9");
    match prefix {
        ipnet::IpNet::V4(_) => {
            put_vpnv4(&mut bgp, 2, "65000:9", &prefix.to_string(), &["65000:100"])
        }
        ipnet::IpNet::V6(_) => {
            put_vpnv6(&mut bgp, 2, "65000:9", &prefix.to_string(), &["65000:100"])
        }
    }
    let attr = vpn_attr(
        BgpNexthop::Ipv4("10.0.0.2".parse().unwrap()),
        &["65000:200"],
    );
    let rib = BgpRib::new(
        2,
        "10.0.0.2".parse().unwrap(),
        BgpRibType::IBGP,
        0,
        0,
        &attr,
        Some(Label::new(100, 0, true)),
        None,
        false,
    );
    bgp.local_rib.update_evpn(
        rd,
        bgp_packet::EvpnPrefix::IpPrefix { eth_tag: 0, prefix },
        rib,
    );
    set_rts(&mut bgp, "blue", policy("new"));
    // The paths blue holds, one per source, named by their RTs: the Type-5
    // route, imported under the old RTs, and the VPN route when those
    // matched it too.
    let mut held: std::collections::BTreeMap<ImportSource, Vec<String>> =
        std::collections::BTreeMap::from([(ImportSource::Evpn, vec!["65000:200".to_string()])]);
    if vpn_already_matched {
        held.insert(ImportSource::Vpn, vec!["65000:100".to_string()]);
    }
    while let Ok(msg) = blue.try_recv() {
        match msg {
            BgpVrfMsg::ImportV4 { source, attr, .. } | BgpVrfMsg::ImportV6 { source, attr, .. } => {
                held.insert(
                    source,
                    route_rts_from_ecom(&attr.ecom)
                        .iter()
                        .map(|r| r.to_string())
                        .collect(),
                );
            }
            BgpVrfMsg::WithdrawImport { source, .. }
            | BgpVrfMsg::WithdrawImportV6 { source, .. } => {
                held.remove(&source);
            }
            _ => {}
        }
    }
    assert_eq!(
        held,
        std::collections::BTreeMap::from([(ImportSource::Vpn, vec!["65000:100".to_string()])]),
        "blue holds the VPN route the new RT matches, and not the Type-5 route"
    );
}

#[tokio::test]
async fn v4_rt_switch_from_type5_to_vpn_leaves_the_vpn_route_imported() {
    check_rt_switch_between_vpn_and_type5("10.24.99.0/24".parse().unwrap(), false);
}

#[tokio::test]
async fn v6_rt_switch_from_type5_to_vpn_leaves_the_vpn_route_imported() {
    check_rt_switch_between_vpn_and_type5("2001:db8:99::/64".parse().unwrap(), false);
}

#[tokio::test]
async fn v4_rt_removal_switches_to_the_vpn_route_that_still_matches() {
    check_rt_switch_between_vpn_and_type5("10.24.99.0/24".parse().unwrap(), true);
}

#[tokio::test]
async fn v6_rt_removal_switches_to_the_vpn_route_that_still_matches() {
    check_rt_switch_between_vpn_and_type5("2001:db8:99::/64".parse().unwrap(), true);
}

#[tokio::test]
async fn type5_v4_import_rt_removed_withdraws_the_held_route() {
    check_type5_import_rt_change("10.24.99.0/24".parse().unwrap(), true);
}

#[tokio::test]
async fn type5_v6_import_rt_added_imports_the_held_route() {
    check_type5_import_rt_change("2001:db8:99::/64".parse().unwrap(), false);
}

#[tokio::test]
async fn type5_v6_import_rt_removed_withdraws_the_held_route() {
    check_type5_import_rt_change("2001:db8:99::/64".parse().unwrap(), true);
}

/// Control: our own originated Type-5 route is left to the VRF export's
/// local leak, as on the ingest path — an import-RT change does not
/// import it.
#[tokio::test]
async fn import_rt_change_leaves_our_own_type5_to_the_local_leak() {
    let mut bgp = fresh_bgp();
    let mut blue = add_vrf(&mut bgp, "blue", "65000:2", Rts::default());
    let rd = rt("65000:1");
    let attr = vpn_attr(
        BgpNexthop::Ipv4("10.0.0.9".parse().unwrap()),
        &["65000:200"],
    );
    let rib = BgpRib::new(
        ORIGINATED_PEER,
        ROUTER_ID,
        BgpRibType::Originated,
        0,
        0,
        &attr,
        Some(Label::new(100, 0, true)),
        None,
        false,
    );
    bgp.local_rib.update_evpn(
        rd,
        bgp_packet::EvpnPrefix::IpPrefix {
            eth_tag: 0,
            prefix: "10.24.98.0/24".parse().unwrap(),
        },
        rib,
    );
    set_rts(
        &mut bgp,
        "blue",
        Rts {
            import_v4: &["65000:200"],
            ..Default::default()
        },
    );
    assert!(told(&mut blue).is_empty(), "our own Type-5 is not imported");
}

/// A VPNv4 row for `prefix` under `rd` carrying `rts_`, learned from
/// peer `ident` (or originated by a local VRF: `ORIGINATED_PEER`).
fn put_vpnv4(bgp: &mut Bgp, ident: usize, rd: &str, prefix: &str, rts_: &[&str]) {
    let rd = rt(rd);
    let nh = Vpnv4Nexthop {
        rd,
        nhop: "10.0.0.2".parse().unwrap(),
    };
    let attr = vpn_attr(BgpNexthop::Vpnv4(nh.clone()), rts_);
    let mut rib = BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, 2),
        if ident == ORIGINATED_PEER {
            BgpRibType::Originated
        } else {
            BgpRibType::IBGP
        },
        0,
        0,
        &attr,
        Some(Label::new(100, 0, true)),
        Some(VpnNexthop::V4(nh)),
        false,
    );
    rib.nexthop_reachable = true;
    bgp.shard
        .v4vpn
        .entry(rd)
        .or_default()
        .update(prefix.parse().unwrap(), rib);
}

/// The VPNv6 twin of [`put_vpnv4`].
fn put_vpnv6(bgp: &mut Bgp, ident: usize, rd: &str, prefix: &str, rts_: &[&str]) {
    let rd = rt(rd);
    let nh = Vpnv6Nexthop {
        rd,
        nhop: "2001:db8::2".parse().unwrap(),
    };
    let attr = vpn_attr(BgpNexthop::Vpnv6(nh.clone()), rts_);
    let mut rib = BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, 2),
        if ident == ORIGINATED_PEER {
            BgpRibType::Originated
        } else {
            BgpRibType::IBGP
        },
        0,
        0,
        &attr,
        Some(Label::new(100, 0, true)),
        Some(VpnNexthop::V6(nh)),
        false,
    );
    rib.nexthop_reachable = true;
    bgp.shard
        .v6vpn
        .entry(rd)
        .or_default()
        .update(prefix.parse().unwrap(), rib);
}

// -------------------------------------------------------------------------
// Import-RT change
// -------------------------------------------------------------------------

/// VRF blue adds import RT 65000:200: the VPNv4 route already held with
/// that RT must be imported into blue; removing the RT again must withdraw
/// it. VRF gold, whose RTs do not change, is told nothing either time.
#[tokio::test]
async fn vpnv4_import_rt_change_imports_and_withdraws_held_routes() {
    let mut bgp = fresh_bgp();
    let mut blue = add_vrf(&mut bgp, "blue", "65000:2", Rts::default());
    let mut gold = add_vrf(
        &mut bgp,
        "gold",
        "65000:3",
        Rts {
            import_v4: &["65000:200"],
            ..Default::default()
        },
    );
    put_vpnv4(&mut bgp, 0, "65002:1", "10.24.1.0/24", &["65000:200"]);

    set_rts(
        &mut bgp,
        "blue",
        Rts {
            import_v4: &["65000:200"],
            ..Default::default()
        },
    );
    assert_eq!(
        told(&mut blue),
        vec![("import", "65002:1".into(), "10.24.1.0/24".into())],
        "the added import RT imports the held route"
    );
    assert!(told(&mut gold).is_empty(), "gold's RTs did not change");

    set_rts(&mut bgp, "blue", Rts::default());
    assert_eq!(
        told(&mut blue),
        vec![("withdraw", "65002:1".into(), "10.24.1.0/24".into())],
        "the removed import RT withdraws what it imported"
    );
    assert!(told(&mut gold).is_empty());
}

/// The VPNv6 twin.
#[tokio::test]
async fn vpnv6_import_rt_change_imports_and_withdraws_held_routes() {
    let mut bgp = fresh_bgp();
    let mut blue = add_vrf(&mut bgp, "blue", "65000:2", Rts::default());
    put_vpnv6(&mut bgp, 0, "65002:1", "2001:db8:24:1::/64", &["65000:200"]);

    set_rts(
        &mut bgp,
        "blue",
        Rts {
            import_v6: &["65000:200"],
            ..Default::default()
        },
    );
    assert_eq!(
        told(&mut blue),
        vec![("import", "65002:1".into(), "2001:db8:24:1::/64".into())]
    );
    set_rts(&mut bgp, "blue", Rts::default());
    assert_eq!(
        told(&mut blue),
        vec![("withdraw", "65002:1".into(), "2001:db8:24:1::/64".into())]
    );
}

/// A route VRF red originated is not re-imported into red itself when
/// red's import set comes to include red's own export RT.
#[tokio::test]
async fn import_rt_change_does_not_import_a_vrfs_own_route() {
    let mut bgp = fresh_bgp();
    let mut red = add_vrf(
        &mut bgp,
        "red",
        "65000:1",
        Rts {
            export_v4: &["65000:100"],
            ..Default::default()
        },
    );
    put_vpnv4(
        &mut bgp,
        ORIGINATED_PEER,
        "65000:1",
        "10.24.2.0/24",
        &["65000:100"],
    );
    set_rts(
        &mut bgp,
        "red",
        Rts {
            import_v4: &["65000:100"],
            export_v4: &["65000:100"],
            ..Default::default()
        },
    );
    assert!(told(&mut red).is_empty(), "no self-import");
}

// -------------------------------------------------------------------------
// Export-RT change
// -------------------------------------------------------------------------

/// VRF red exports 10.24.3.0/24 with RT 65000:100, which sibling VRF blue
/// imports. Red's export changes to 65000:300, which green imports: blue
/// must lose the route and green must get it.
#[tokio::test]
async fn vpnv4_export_rt_change_moves_the_route_between_sibling_vrfs() {
    let mut bgp = fresh_bgp();
    let mut red = add_vrf(
        &mut bgp,
        "red",
        "65000:1",
        Rts {
            export_v4: &["65000:100"],
            ..Default::default()
        },
    );
    let mut blue = add_vrf(
        &mut bgp,
        "blue",
        "65000:2",
        Rts {
            import_v4: &["65000:100"],
            ..Default::default()
        },
    );
    let mut green = add_vrf(
        &mut bgp,
        "green",
        "65000:3",
        Rts {
            import_v4: &["65000:300"],
            ..Default::default()
        },
    );
    put_vpnv4(
        &mut bgp,
        ORIGINATED_PEER,
        "65000:1",
        "10.24.3.0/24",
        &["65000:100"],
    );

    set_rts(
        &mut bgp,
        "red",
        Rts {
            export_v4: &["65000:300"],
            ..Default::default()
        },
    );
    assert_eq!(
        told(&mut blue),
        vec![("withdraw", "65000:1".into(), "10.24.3.0/24".into())],
        "blue no longer imports red's route"
    );
    assert_eq!(
        told(&mut green),
        vec![("import", "65000:1".into(), "10.24.3.0/24".into())],
        "green now imports it"
    );
    assert!(told(&mut red).is_empty(), "no self-import");
}

/// The VPNv6 twin.
#[tokio::test]
async fn vpnv6_export_rt_change_moves_the_route_between_sibling_vrfs() {
    let mut bgp = fresh_bgp();
    let _red = add_vrf(
        &mut bgp,
        "red",
        "65000:1",
        Rts {
            export_v6: &["65000:100"],
            ..Default::default()
        },
    );
    let mut blue = add_vrf(
        &mut bgp,
        "blue",
        "65000:2",
        Rts {
            import_v6: &["65000:100"],
            ..Default::default()
        },
    );
    let mut green = add_vrf(
        &mut bgp,
        "green",
        "65000:3",
        Rts {
            import_v6: &["65000:300"],
            ..Default::default()
        },
    );
    put_vpnv6(
        &mut bgp,
        ORIGINATED_PEER,
        "65000:1",
        "2001:db8:24:3::/64",
        &["65000:100"],
    );

    set_rts(
        &mut bgp,
        "red",
        Rts {
            export_v6: &["65000:300"],
            ..Default::default()
        },
    );
    assert_eq!(
        told(&mut blue),
        vec![("withdraw", "65000:1".into(), "2001:db8:24:3::/64".into())]
    );
    assert_eq!(
        told(&mut green),
        vec![("import", "65000:1".into(), "2001:db8:24:3::/64".into())]
    );
}

// -------------------------------------------------------------------------
// RT Constraint
// -------------------------------------------------------------------------

/// An Established VPN neighbor of AS 65000 (a reflector client) with `fam`
/// negotiated, a member of the RT Constraint group for `membership`.
fn add_rtc_peer(
    bgp: &mut Bgp,
    fam: AfiSafi,
    membership: &[&str],
) -> (usize, mpsc::UnboundedReceiver<bytes::BytesMut>) {
    add_vpn_peer(bgp, fam, false, membership)
}

/// An Established VPN neighbor of AS 65000 (a reflector client) with `fam`
/// negotiated, AddPath send on it when `addpath`, and RT Constraint
/// membership `membership` (none when empty).
fn add_vpn_peer(
    bgp: &mut Bgp,
    fam: AfiSafi,
    addpath: bool,
    membership: &[&str],
) -> (usize, mpsc::UnboundedReceiver<bytes::BytesMut>) {
    let (tx, rx) = mpsc::channel(64);
    Box::leak(Box::new(rx));
    let ip: IpAddr = "10.0.0.4".parse().unwrap();
    let mut peer = Peer::new(
        0,
        65000,
        ROUTER_ID,
        65000,
        ip,
        None,
        tx,
        crate::context::ProtoContext::default_table_no_rib(),
    );
    peer.state = State::Established;
    peer.peer_type = PeerType::IBGP;
    // A reflector client, so the iBGP-learned route is reflected to it.
    peer.reflector_client = true;
    peer.remote_id = Ipv4Addr::new(10, 0, 0, 4);
    let entry = peer
        .cap_map
        .entries
        .entry(CapMultiProtocol::new(&fam.afi, &fam.safi))
        .or_default();
    entry.send = true;
    entry.recv = true;
    if addpath {
        peer.opt.add_path.entry(fam).or_default().send = true;
    }
    peer.param.local_addr = Some("10.0.0.99:179".parse().unwrap());
    let set: BTreeSet<ExtCommunityValue> = membership
        .iter()
        .map(|s| {
            let mut v: ExtCommunityValue = rt(s).into();
            v.low_type = 0x02;
            v
        })
        .collect();
    if fam.afi == Afi::Ip {
        peer.rtcv4 = set;
    } else {
        peer.rtcv6 = set;
    }
    let (ptx, prx) = mpsc::unbounded_channel();
    peer.packet_tx = Some(ptx);
    bgp.peers.insert(ip, peer);
    let id = bgp.peers.get(&ip).unwrap().ident;
    bgp.peers.membership_enroll(id);
    crate::bgp::update_group::attach(&mut bgp.update_groups, &mut bgp.peers, id, ROUTER_ID, false);
    (id, prx)
}

/// The route-level view of `bgp` next to its peers.
fn split(bgp: &mut Bgp) -> (BgpTop<'_>, &mut PeerMap) {
    (
        BgpTop {
            router_id: &bgp.router_id,
            srv6_ipv6_export: bgp.srv6_ipv6_export.as_ref(),
            local_rib: &mut bgp.local_rib,
            shard: &mut bgp.shard,
            tx: &bgp.tx,
            rib_client: &bgp.ctx.rib,
            attr_store: &mut bgp.attr_store,
            update_groups: &mut bgp.update_groups,
            interface_addrs: &bgp.interface_addrs,
            vrf_export: None,
            color_policy: None,
            flex_algo_routes: None,
            flex_algo_srv6_routes: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: bgp.as_sets_withdraw,
        },
        &mut bgp.peers,
    )
}

/// The prefixes of every VPN withdraw on `rx`.
fn vpn_withdrawn(rx: &mut mpsc::UnboundedReceiver<bytes::BytesMut>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(bytes) = rx.try_recv() {
        let (_, packet) = BgpPacket::parse_packet(&bytes, false, Some(ParseOption::default()))
            .expect("a well-formed UPDATE");
        if let BgpPacket::Update(update) = packet {
            match update.mp_withdraw {
                Some(MpUnreachAttr::Vpnv4(rows)) => {
                    out.extend(rows.iter().map(|r| r.nlri.prefix.to_string()))
                }
                Some(MpUnreachAttr::Vpnv6(rows)) => {
                    out.extend(rows.iter().map(|r| r.nlri.prefix.to_string()))
                }
                _ => {}
            }
        }
    }
    out
}

/// A VPNv4 neighbor whose RT Constraint membership is 65000:100 holds P,
/// tagged 65000:100. P is re-tagged 65000:300, outside the membership:
/// the neighbor must be withdrawn P, not left holding the old route.
#[tokio::test]
async fn vpnv4_rtc_member_is_withdrawn_a_route_that_leaves_its_rts() {
    let mut bgp = fresh_bgp();
    let (c, mut rc) = add_rtc_peer(&mut bgp, VPNV4, &["65000:100"]);
    let rd = rt("65002:1");
    let prefix: Ipv4Net = "10.24.4.0/24".parse().unwrap();
    let held = |bgp: &Bgp| {
        bgp.peers
            .get_by_idx(c)
            .unwrap()
            .adj_out
            .v4vpn
            .get(&rd)
            .is_some_and(|t| t.0.contains_key(&prefix))
    };
    put_vpnv4(&mut bgp, 1, "65002:1", "10.24.4.0/24", &["65000:100"]);
    let selected = bgp.shard.select_best_path_vpn(&rd, prefix);
    {
        let (mut top, peers) = split(&mut bgp);
        route_advertise_to_peers(Some(rd), prefix, &selected, 1, &mut top, peers);
    }
    assert!(held(&bgp), "C holds P while P carries a member RT");
    let _ = vpn_withdrawn(&mut rc);

    put_vpnv4(&mut bgp, 1, "65002:1", "10.24.4.0/24", &["65000:300"]);
    let selected = bgp.shard.select_best_path_vpn(&rd, prefix);
    {
        let (mut top, peers) = split(&mut bgp);
        route_advertise_to_peers(Some(rd), prefix, &selected, 1, &mut top, peers);
    }
    assert!(!held(&bgp), "C no longer holds P");
    assert_eq!(vpn_withdrawn(&mut rc), vec!["10.24.4.0/24".to_string()]);
}

/// The VPNv6 twin.
#[tokio::test]
async fn vpnv6_rtc_member_is_withdrawn_a_route_that_leaves_its_rts() {
    let mut bgp = fresh_bgp();
    let (c, mut rc) = add_rtc_peer(&mut bgp, VPNV6, &["65000:100"]);
    let rd = rt("65002:1");
    let prefix: Ipv6Net = "2001:db8:24:4::/64".parse().unwrap();
    let held = |bgp: &Bgp| {
        bgp.peers
            .get_by_idx(c)
            .unwrap()
            .adj_out
            .v6vpn
            .get(&rd)
            .is_some_and(|t| t.0.contains_key(&prefix))
    };
    put_vpnv6(&mut bgp, 1, "65002:1", "2001:db8:24:4::/64", &["65000:100"]);
    let selected = bgp.shard.select_best_path_vpn_v6(&rd, prefix);
    {
        let (mut top, peers) = split(&mut bgp);
        route_advertise_to_peers_vpnv6(rd, prefix, &selected, &mut top, peers);
    }
    assert!(held(&bgp), "C holds P while P carries a member RT");
    let _ = vpn_withdrawn(&mut rc);

    put_vpnv6(&mut bgp, 1, "65002:1", "2001:db8:24:4::/64", &["65000:300"]);
    let selected = bgp.shard.select_best_path_vpn_v6(&rd, prefix);
    {
        let (mut top, peers) = split(&mut bgp);
        route_advertise_to_peers_vpnv6(rd, prefix, &selected, &mut top, peers);
    }
    assert!(!held(&bgp), "C no longer holds P");
    assert_eq!(
        vpn_withdrawn(&mut rc),
        vec!["2001:db8:24:4::/64".to_string()]
    );
}

// -------------------------------------------------------------------------
// Export-RT change toward AddPath neighbors
// -------------------------------------------------------------------------

/// The route-targets on the row `ident` holds for `prefix` under `rd`.
fn held_rts_v4(bgp: &Bgp, ident: usize, rd: &str, prefix: &str) -> Vec<String> {
    let prefix: Ipv4Net = prefix.parse().unwrap();
    let adj = &bgp.peers.get_by_idx(ident).unwrap().adj_out;
    adj.v4vpn
        .get(&rt(rd))
        .and_then(|t| t.0.get(&prefix))
        .and_then(|rows| rows.first())
        .map_or(Vec::new(), |row| {
            route_rts_from_ecom(&row.attr.ecom)
                .iter()
                .map(|r| r.to_string())
                .collect()
        })
}

/// The VPNv6 twin of [`held_rts_v4`].
fn held_rts_v6(bgp: &Bgp, ident: usize, rd: &str, prefix: &str) -> Vec<String> {
    let prefix: Ipv6Net = prefix.parse().unwrap();
    let adj = &bgp.peers.get_by_idx(ident).unwrap().adj_out;
    adj.v6vpn
        .get(&rt(rd))
        .and_then(|t| t.0.get(&prefix))
        .and_then(|rows| rows.first())
        .map_or(Vec::new(), |row| {
            route_rts_from_ecom(&row.attr.ecom)
                .iter()
                .map(|r| r.to_string())
                .collect()
        })
}

/// VRF red's route, tagged 65000:100, is held by the AddPath VPNv4
/// neighbor C. Red's export RT becomes 65000:300: C must be sent the
/// re-tagged route — the re-tag re-advertised to plain neighbors only, so C
/// kept the old RT.
#[tokio::test]
async fn vpnv4_export_rt_change_re_tags_the_route_toward_addpath_neighbors() {
    let mut bgp = fresh_bgp();
    let _red = add_vrf(
        &mut bgp,
        "red",
        "65000:1",
        Rts {
            export_v4: &["65000:100"],
            ..Default::default()
        },
    );
    let (c, _rc) = add_vpn_peer(&mut bgp, VPNV4, true, &[]);
    put_vpnv4(
        &mut bgp,
        ORIGINATED_PEER,
        "65000:1",
        "10.24.5.0/24",
        &["65000:100"],
    );
    {
        let (mut top, peers) = split(&mut bgp);
        crate::bgp::route::route_sync_vpnv4(peers.get_mut_by_idx(c).unwrap(), &mut top);
    }
    assert_eq!(
        held_rts_v4(&bgp, c, "65000:1", "10.24.5.0/24"),
        vec!["65000:100".to_string()]
    );
    set_rts(
        &mut bgp,
        "red",
        Rts {
            export_v4: &["65000:300"],
            ..Default::default()
        },
    );
    assert_eq!(
        held_rts_v4(&bgp, c, "65000:1", "10.24.5.0/24"),
        vec!["65000:300".to_string()],
        "the AddPath neighbor holds the re-tagged route"
    );
}

/// The VPNv6 twin.
#[tokio::test]
async fn vpnv6_export_rt_change_re_tags_the_route_toward_addpath_neighbors() {
    let mut bgp = fresh_bgp();
    let _red = add_vrf(
        &mut bgp,
        "red",
        "65000:1",
        Rts {
            export_v6: &["65000:100"],
            ..Default::default()
        },
    );
    let (c, _rc) = add_vpn_peer(&mut bgp, VPNV6, true, &[]);
    put_vpnv6(
        &mut bgp,
        ORIGINATED_PEER,
        "65000:1",
        "2001:db8:24:5::/64",
        &["65000:100"],
    );
    {
        let (mut top, peers) = split(&mut bgp);
        crate::bgp::route::route_sync_vpnv6(peers.get_mut_by_idx(c).unwrap(), &mut top);
    }
    assert_eq!(
        held_rts_v6(&bgp, c, "65000:1", "2001:db8:24:5::/64"),
        vec!["65000:100".to_string()]
    );
    set_rts(
        &mut bgp,
        "red",
        Rts {
            export_v6: &["65000:300"],
            ..Default::default()
        },
    );
    assert_eq!(
        held_rts_v6(&bgp, c, "65000:1", "2001:db8:24:5::/64"),
        vec!["65000:300".to_string()],
        "the AddPath neighbor holds the re-tagged route"
    );
}

/// A VRF about to be deleted (`RibRx::VrfGoing`) is handed to the BGP
/// instance that runs in it, with the hold the RIB waits for: the
/// instance closes its sessions under it. Where BGP has no instance in
/// the VRF nothing holds it.
#[tokio::test]
async fn a_vrf_about_to_go_is_handed_to_its_instance_with_the_hold() {
    let mut bgp = fresh_bgp();
    let mut blue = add_vrf(&mut bgp, "blue", "65000:1", Rts::default());
    let mut gold = add_vrf(&mut bgp, "gold", "65000:2", Rts::default());
    while blue.try_recv().is_ok() {}
    while gold.try_recv().is_ok() {}

    let (hold, mut released) = crate::rib::api::vrf_hold();
    bgp.process_rib_msg(RibRx::VrfGoing {
        name: "blue".to_string(),
        hold,
    });
    let mut held = None;
    while let Ok(msg) = blue.try_recv() {
        if let BgpVrfMsg::VrfGoing { hold } = msg {
            held = Some(hold);
        }
    }
    let held = held.expect("the instance of the VRF is told");
    assert!(gold.try_recv().is_err(), "and no other instance");
    assert!(!released.is_released(), "the instance holds the VRF");
    drop(held);
    assert!(released.is_released());

    let (hold, mut released) = crate::rib::api::vrf_hold();
    bgp.process_rib_msg(RibRx::VrfGoing {
        name: "green".to_string(),
        hold,
    });
    assert!(released.is_released(), "no instance, no hold");
}

/// A VRF's task started while the VRF's deletion is announced
/// (`RibRx::VrfGoing`) and not yet done (`RibRx::VrfDel`) is started
/// without the VRF, as one started after the deletion is: the task that
/// was told of it has closed its sessions, and an instance without its
/// VRF runs no session. That is the task of an instance whose `rd`
/// changes in the commit that deletes the VRF. When the VRF is there
/// again, so is it for a task.
///
/// What tells here is the label's decapsulation into the VRF, which a
/// task is given only with the VRF's device.
#[tokio::test]
async fn a_task_started_while_its_vrf_is_going_is_started_without_it() {
    const IFINDEX: u32 = 7;
    let mut bgp = fresh_bgp();
    bgp.process_rib_msg(RibRx::VrfAdd {
        name: "blue".to_string(),
        table_id: 10,
        ifindex: IFINDEX,
    });
    let cfg = crate::bgp::vrf_config::BgpVrfConfig {
        rd: Some(rt("65000:1")),
        ..Default::default()
    };
    let started = |bgp: &Bgp| {
        let kernel = bgp.rib_known_vrfs.get("blue").cloned();
        bgp.spawn_vrf_task("blue", &cfg, 100, kernel, None)
            .ilm_decap_ifindex
    };
    assert_eq!(started(&bgp), Some(IFINDEX), "in the VRF");

    let (hold, _released) = crate::rib::api::vrf_hold();
    bgp.process_rib_msg(RibRx::VrfGoing {
        name: "blue".to_string(),
        hold,
    });
    assert_eq!(started(&bgp), None, "the VRF is going");

    bgp.process_rib_msg(RibRx::VrfDel {
        name: "blue".to_string(),
    });
    assert_eq!(started(&bgp), None, "the VRF is gone");

    bgp.process_rib_msg(RibRx::VrfAdd {
        name: "blue".to_string(),
        table_id: 10,
        ifindex: IFINDEX,
    });
    assert_eq!(started(&bgp), Some(IFINDEX), "and there again");
}

// -------------------------------------------------------------------------
// An instance without its VRF holds nothing
// -------------------------------------------------------------------------

/// What the instance of a VRF holds for it: its label, the device the
/// label is decapsulated into, and its SID.
type Held = (u32, Option<u32>, Option<std::net::Ipv6Addr>);

const NOTHING: Held = (0, None, None);

fn held(bgp: &Bgp, name: &str) -> Held {
    let handle = &bgp.vrf_registry[name];
    (
        handle.label,
        handle.ilm_decap_ifindex,
        handle.srv6_sid.map(|(addr, _)| addr),
    )
}

/// What BGP asked of the RIB since the last look, of labels and SIDs: a
/// label's decapsulation installed (`ilm+`) or deleted (`ilm-`), a SID
/// installed (`sid+`) or withdrawn (`sid-`).
fn asked(rib: &mut RibAsked) -> Vec<String> {
    let mut asked = Vec::new();
    while let Ok(msg) = rib.try_recv() {
        match msg {
            crate::rib::Message::IlmAdd { label, .. } => asked.push(format!("ilm+{label}")),
            crate::rib::Message::IlmDel { label, .. } => asked.push(format!("ilm-{label}")),
            crate::rib::Message::SidAdd { sid } => asked.push(format!("sid+{}", sid.addr)),
            crate::rib::Message::SidDel { addr } => asked.push(format!("sid-{addr}")),
            _ => {}
        }
    }
    asked
}

/// The locator the SRv6 VRFs take their SIDs from, as the RIB resolves
/// it to `prefix`.
pub(super) fn locator(bgp: &mut Bgp, prefix: &str) {
    bgp.srv6_locator_name = Some("LOC1".to_string());
    bgp.process_sr_rx(crate::rib::RibSrRx::Locator {
        name: "LOC1".to_string(),
        locator: Some(crate::rib::Locator {
            prefix: Some(prefix.parse().unwrap()),
            behavior: Some(crate::rib::LocatorBehavior::Usid),
            ..Default::default()
        }),
    });
}

/// `router bgp vrf <name>` with `rd`, in MPLS mode or in SRv6 mode,
/// committed.
pub(super) fn instance(bgp: &mut Bgp, name: &str, rd: &str, srv6: bool) {
    let cfg = BgpVrfConfig {
        rd: Some(rt(rd)),
        encapsulation: if srv6 {
            crate::bgp::vrf_config::BgpVrfEncapsulation::Srv6
        } else {
            Default::default()
        },
        ..Default::default()
    };
    bgp.vrfs.insert(name.to_string(), cfg);
    bgp.apply_vrf_commit_diff();
}

/// The kernel VRF `name` is created.
pub(super) fn vrf_created(bgp: &mut Bgp, name: &str, table_id: u32, ifindex: u32) {
    bgp.process_rib_msg(RibRx::VrfAdd {
        name: name.to_string(),
        table_id,
        ifindex,
    });
}

/// The deletion of the kernel VRF `name` is announced.
fn vrf_going(bgp: &mut Bgp, name: &str) {
    let (hold, _released) = crate::rib::api::vrf_hold();
    bgp.process_rib_msg(RibRx::VrfGoing {
        name: name.to_string(),
        hold,
    });
}

/// The kernel VRF `name` is deleted.
fn vrf_deleted(bgp: &mut Bgp, name: &str) {
    vrf_going(bgp, name);
    bgp.process_rib_msg(RibRx::VrfDel {
        name: name.to_string(),
    });
}

/// The instance of VRF `vrf` exports `prefix`, with the label it holds.
pub(super) fn export(bgp: &mut Bgp, vrf: &str, prefix: &str) {
    let label = bgp.vrf_registry[vrf].label;
    let vrf = vrf.to_string();
    let attr = BgpAttr::default();
    let msg = match prefix.parse().unwrap() {
        ipnet::IpNet::V4(prefix) => crate::bgp::vrf::BgpGlobalMsg::Export {
            to: crate::bgp::vrf::ExportTo::Both,
            vrf,
            prefix,
            attr,
            label,
            via_ibgp: false,
        },
        ipnet::IpNet::V6(prefix) => crate::bgp::vrf::BgpGlobalMsg::ExportV6 {
            to: crate::bgp::vrf::ExportTo::Both,
            vrf,
            prefix,
            attr,
            label,
            via_ibgp: false,
        },
    };
    bgp.process_vrf_global_msg(msg);
}

/// The prefixes in the VPNv4 and VPNv6 tables under `rd`.
fn exported(bgp: &Bgp, rd: &str) -> Vec<String> {
    let rd = rt(rd);
    let v4 = bgp.shard.v4vpn.get(&rd);
    let v6 = bgp.shard.v6vpn.get(&rd);
    let v4 = v4
        .iter()
        .flat_map(|t| t.0.iter().map(|(p, _)| p.to_string()));
    let v6 = v6
        .iter()
        .flat_map(|t| t.0.iter().map(|(p, _)| p.to_string()));
    v4.chain(v6).collect()
}

/// An instance whose VRF does not exist is given no label and no SID,
/// when it is configured and when its task is started anew, and asks
/// nothing of the RIB. It is given them when the VRF is created: a
/// label, with its decapsulation into the VRF's device, in MPLS mode,
/// and a SID of the locator in SRv6 mode.
#[tokio::test]
async fn an_instance_without_its_vrf_is_given_no_label_and_no_sid() {
    let (mut bgp, mut rib) = fresh_bgp_and_rib();
    locator(&mut bgp, "fd00:1::/48");
    instance(&mut bgp, "blue", "65000:1", false);
    instance(&mut bgp, "red", "65000:2", true);
    assert_eq!(held(&bgp, "blue"), NOTHING);
    assert_eq!(held(&bgp, "red"), NOTHING);

    bgp.replace_vrf_tasks(vec!["blue".to_string()], vec!["blue".to_string()]);
    assert_eq!(held(&bgp, "blue"), NOTHING, "started anew");
    assert_eq!(asked(&mut rib), Vec::<String>::new());

    vrf_created(&mut bgp, "blue", 10, 7);
    let (label, device, sid) = held(&bgp, "blue");
    assert_ne!(label, 0, "a label, in the VRF");
    assert_eq!((device, sid), (Some(7), None));
    assert_eq!(asked(&mut rib), [format!("ilm+{label}")]);

    vrf_created(&mut bgp, "red", 11, 8);
    let (red_label, device, sid) = held(&bgp, "red");
    assert_ne!(red_label, 0);
    assert_ne!(red_label, label);
    let sid = sid.expect("a SID, in the VRF");
    assert!(
        "fd00:1::/48".parse::<Ipv6Net>().unwrap().contains(&sid),
        "of the locator: {sid}"
    );
    assert_eq!(device, None, "no label is decapsulated in SRv6 mode");
    assert_eq!(asked(&mut rib), [format!("sid+{sid}")]);
}

/// When the VRF is deleted the instance gives back what it held for it:
/// the routes it exported leave the VPN tables, the label's
/// decapsulation is deleted and the label is free for another, the SID
/// is withdrawn and its function free. The instance stays, with
/// nothing, and is given all of it anew when the VRF is created again.
/// The deletion of a VRF BGP has no instance in changes nothing.
#[tokio::test]
async fn the_instance_of_a_deleted_vrf_gives_back_what_it_held() {
    let (mut bgp, mut rib) = fresh_bgp_and_rib();
    locator(&mut bgp, "fd00:1::/48");
    vrf_created(&mut bgp, "blue", 10, 7);
    vrf_created(&mut bgp, "red", 11, 8);
    instance(&mut bgp, "blue", "65000:1", false);
    instance(&mut bgp, "red", "65000:2", true);
    let (label, device, _) = held(&bgp, "blue");
    let (red_label, _, sid) = held(&bgp, "red");
    assert_ne!(label, 0);
    assert_eq!(device, Some(7));
    let sid = sid.expect("the SID of the SRv6 VRF");
    let function = bgp.vrf_registry["red"].srv6_sid.unwrap().1;
    assert_eq!(
        asked(&mut rib),
        [format!("ilm+{label}"), format!("sid+{sid}")]
    );
    export(&mut bgp, "blue", "10.1.0.0/24");
    export(&mut bgp, "blue", "2001:db8:1::/64");
    export(&mut bgp, "red", "10.2.0.0/24");
    assert_eq!(
        exported(&bgp, "65000:1"),
        ["10.1.0.0/24", "2001:db8:1::/64"]
    );
    assert_eq!(exported(&bgp, "65000:2"), ["10.2.0.0/24"]);

    vrf_deleted(&mut bgp, "green");
    assert_eq!(bgp.vrf_registry.len(), 2, "no instance in that VRF");
    assert_eq!(asked(&mut rib), Vec::<String>::new());
    assert_eq!(exported(&bgp, "65000:1").len(), 2);

    vrf_deleted(&mut bgp, "blue");
    assert_eq!(held(&bgp, "blue"), NOTHING, "the instance stays");
    assert_eq!(exported(&bgp, "65000:1"), Vec::<String>::new());
    assert_eq!(asked(&mut rib), [format!("ilm-{label}")]);
    assert_eq!(exported(&bgp, "65000:2"), ["10.2.0.0/24"], "the other's");

    vrf_deleted(&mut bgp, "red");
    assert_eq!(held(&bgp, "red"), NOTHING);
    assert_eq!(exported(&bgp, "65000:2"), Vec::<String>::new());
    assert_eq!(asked(&mut rib), [format!("sid-{sid}")]);
    assert!(!bgp.srv6_sid_pool.is_used(function), "the function is free");

    // Both labels are free: the next two handed out are those.
    let mut free = [bgp.alloc_vrf_label(), bgp.alloc_vrf_label()];
    free.sort_unstable();
    let mut were = [label, red_label];
    were.sort_unstable();
    assert_eq!(free, were);
    bgp.free_service_labels(free.to_vec());

    vrf_created(&mut bgp, "blue", 12, 9);
    let (label, device, _) = held(&bgp, "blue");
    assert_ne!(label, 0, "held anew");
    assert_eq!(device, Some(9));
    assert_eq!(asked(&mut rib), [format!("ilm+{label}")]);
    export(&mut bgp, "blue", "10.1.0.0/24");
    assert_eq!(exported(&bgp, "65000:1"), ["10.1.0.0/24"]);
}

/// What an instance without its VRF exports is not taken into the VPN
/// tables, IPv4 or IPv6: not before the VRF is created, and not once
/// its deletion is announced. A withdrawal is taken at any time.
#[tokio::test]
async fn what_an_instance_without_its_vrf_exports_is_not_taken() {
    let mut bgp = fresh_bgp();
    instance(&mut bgp, "blue", "65000:1", false);
    export(&mut bgp, "blue", "10.1.0.0/24");
    export(&mut bgp, "blue", "2001:db8:1::/64");
    assert_eq!(exported(&bgp, "65000:1"), Vec::<String>::new());

    vrf_created(&mut bgp, "blue", 10, 7);
    export(&mut bgp, "blue", "10.1.0.0/24");
    export(&mut bgp, "blue", "2001:db8:1::/64");
    assert_eq!(
        exported(&bgp, "65000:1"),
        ["10.1.0.0/24", "2001:db8:1::/64"]
    );

    vrf_going(&mut bgp, "blue");
    export(&mut bgp, "blue", "10.3.0.0/24");
    export(&mut bgp, "blue", "2001:db8:3::/64");
    assert_eq!(
        exported(&bgp, "65000:1"),
        ["10.1.0.0/24", "2001:db8:1::/64"],
        "the VRF is going"
    );
    bgp.process_vrf_global_msg(crate::bgp::vrf::BgpGlobalMsg::WithdrawExport {
        to: crate::bgp::vrf::ExportTo::Both,
        vrf: "blue".to_string(),
        prefix: "10.1.0.0/24".parse().unwrap(),
    });
    bgp.process_vrf_global_msg(crate::bgp::vrf::BgpGlobalMsg::WithdrawExportV6 {
        to: crate::bgp::vrf::ExportTo::Both,
        vrf: "blue".to_string(),
        prefix: "2001:db8:1::/64".parse().unwrap(),
    });
    assert_eq!(exported(&bgp, "65000:1"), Vec::<String>::new());
}

/// Room for a label, after the dynamic range was full, labels the
/// instance that went without one in its VRF, and not the instance
/// whose VRF does not exist: that one is label-less by rule.
#[tokio::test]
async fn room_for_a_label_gives_none_to_an_instance_without_its_vrf() {
    let (mut bgp, mut rib) = fresh_bgp_and_rib();
    instance(&mut bgp, "blue", "65000:1", false);
    // An instance in its VRF that found the range full.
    vrf_created(&mut bgp, "gold", 11, 8);
    let cfg = BgpVrfConfig {
        rd: Some(rt("65000:3")),
        ..Default::default()
    };
    bgp.vrfs.insert("gold".to_string(), cfg.clone());
    let kernel = bgp.vrf_there("gold");
    let handle = bgp.spawn_vrf_task("gold", &cfg, 0, kernel, None);
    bgp.vrf_registry.insert("gold".to_string(), handle);
    assert_eq!(held(&bgp, "gold"), NOTHING);

    bgp.service_labels_reconcile();
    assert_eq!(held(&bgp, "blue"), NOTHING);
    let (label, device, _) = held(&bgp, "gold");
    assert_ne!(label, 0);
    assert_eq!(device, Some(8));
    assert_eq!(asked(&mut rib), [format!("ilm+{label}")]);
}

/// A locator that moves gives every SRv6 instance in its VRF a SID of
/// the new prefix, and none to the instance whose VRF does not exist.
/// The instance whose VRF is being deleted loses the SID it had, which
/// was of the old prefix, and gets none; the deletion that follows does
/// not free its function a second time. The others keep their functions.
#[tokio::test]
async fn a_locator_that_moves_gives_no_sid_to_an_instance_without_its_vrf() {
    let (mut bgp, mut rib) = fresh_bgp_and_rib();
    locator(&mut bgp, "fd00:1::/48");
    instance(&mut bgp, "red", "65000:2", true);
    locator(&mut bgp, "fd00:2::/48");
    assert_eq!(held(&bgp, "red"), NOTHING, "no VRF, no SID");
    assert_eq!(asked(&mut rib), Vec::<String>::new());

    // red is the first to take a function, gold the second.
    vrf_created(&mut bgp, "red", 10, 7);
    let (red_sid, red_function) = bgp.vrf_registry["red"].srv6_sid.expect("in the VRF");
    vrf_created(&mut bgp, "gold", 11, 8);
    instance(&mut bgp, "gold", "65000:3", true);
    let gold_was = bgp.vrf_registry["gold"].srv6_sid.unwrap().1;
    asked(&mut rib);

    vrf_going(&mut bgp, "red");
    locator(&mut bgp, "fd00:3::/48");
    assert_eq!(held(&bgp, "red").2, None, "going: the old SID, and no new");
    let (gold_sid, gold_function) = bgp.vrf_registry["gold"].srv6_sid.unwrap();
    assert!(
        "fd00:3::/48"
            .parse::<Ipv6Net>()
            .unwrap()
            .contains(&gold_sid)
    );
    assert_eq!(gold_function, gold_was);
    assert!(!bgp.srv6_sid_pool.is_used(red_function));
    let asked_now = asked(&mut rib);
    assert!(
        asked_now.contains(&format!("sid-{red_sid}")),
        "{asked_now:?}"
    );
    assert!(
        asked_now.contains(&format!("sid+{gold_sid}")),
        "{asked_now:?}"
    );

    bgp.process_rib_msg(RibRx::VrfDel {
        name: "red".to_string(),
    });
    assert_eq!(held(&bgp, "red"), NOTHING);
    assert!(
        bgp.srv6_sid_pool.is_used(gold_function),
        "the function is the other instance's"
    );
    let asked_now = asked(&mut rib);
    assert!(
        !asked_now.iter().any(|a| a.starts_with("sid-")),
        "{asked_now:?}"
    );
}

/// The routes a VRF exports through a policy can have route targets of the
/// policy's: with other export route targets the VRF is asked for them once
/// more, for the tables that have a policy, and those here are left alone.
#[tokio::test]
async fn a_vrf_with_an_export_policy_exports_again() {
    use crate::bgp::vrf::{BgpGlobalMsg, ExportTo, VrfPolicyDir, VrfPolicyTable, VrfPolicyUse};
    for table in [VrfPolicyTable::Ipv4, VrfPolicyTable::Ipv6] {
        let mut bgp = fresh_bgp();
        let old = Rts {
            export_v4: &["65000:1"],
            export_v6: &["65000:1"],
            ..Default::default()
        };
        let mut red = add_vrf(&mut bgp, "red", "65000:10", old);
        let at = VrfPolicyUse::new(table, VrfPolicyDir::Export);
        let cfg = bgp.vrfs.get_mut("red").unwrap();
        cfg.policies.insert(at, "P".to_string());
        bgp.process_vrf_global_msg(BgpGlobalMsg::Export {
            vrf: "red".to_string(),
            prefix: "10.1.0.0/24".parse().unwrap(),
            attr: BgpAttr::default(),
            label: 100,
            to: ExportTo::Vpn,
            via_ibgp: false,
        });
        set_rts(
            &mut bgp,
            "red",
            Rts {
                export_v4: &["65000:2"],
                export_v6: &["65000:2"],
                ..Default::default()
            },
        );
        let mut asked = Vec::new();
        while let Ok(msg) = red.try_recv() {
            if let BgpVrfMsg::Reexport(table) = msg {
                asked.push(table);
            }
        }
        assert_eq!(asked, [table]);
        let (_, row) = bgp.shard.v4vpn[&rt("65000:10")].1.iter().next().unwrap();
        let has = row.attr.ecom.as_ref().unwrap().to_string();
        let left = table == VrfPolicyTable::Ipv4;
        let expected = if left { "rt:65000:1" } else { "rt:65000:2" };
        assert_eq!(has, expected, "{table:?}");
    }
}
