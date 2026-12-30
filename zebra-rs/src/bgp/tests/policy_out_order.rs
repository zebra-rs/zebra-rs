//! The egress AS_PATH changes (`remove-private-as`, `as-override`, the
//! prepend of this router's AS) come after the outbound policy, as in
//! FRR. So toward an eBGP neighbor:
//!
//! * a policy matches the path this router holds: `match as-path ^$` is
//!   "originated here", and a private AS is there to be matched;
//! * `set as-path-prepend` goes behind this router's AS, which stays the
//!   first AS the neighbor sees (its RFC 4271 first-AS check).
//!
//! The expected paths are what FRR 10.3.1 sends for the same policies.

use std::net::IpAddr;
use std::str::FromStr;

use super::*;
use crate::bgp::InOut;
use crate::bgp::peer::{LocalAs, RemovePrivateAs, State};
use crate::policy::{AsPathMatcher, AsPathPrependConfig, AsPathSet, PolicyAction, PolicyList};

const REMOVE_ALL: Option<RemovePrivateAs> = Some(RemovePrivateAs {
    all: true,
    replace_as: false,
});

/// The families whose routes an outbound policy sees, one per builder
/// and policy function.
#[derive(Debug, Clone, Copy)]
enum Family {
    V4,
    Vpnv4,
    LabelV4,
    V6,
    Vpnv6,
    LabelV6,
    Evpn,
}
use Family::*;
const FAMILIES: [Family; 7] = [V4, Vpnv4, LabelV4, V6, Vpnv6, LabelV6, Evpn];

impl Family {
    fn afi_safi(self) -> AfiSafi {
        let (afi, safi) = match self {
            V4 => (Afi::Ip, Safi::Unicast),
            Vpnv4 => (Afi::Ip, Safi::MplsVpn),
            LabelV4 => (Afi::Ip, Safi::MplsLabel),
            V6 => (Afi::Ip6, Safi::Unicast),
            Vpnv6 => (Afi::Ip6, Safi::MplsVpn),
            LabelV6 => (Afi::Ip6, Safi::MplsLabel),
            Evpn => (Afi::L2vpn, Safi::Evpn),
        };
        AfiSafi::new(afi, safi)
    }
}

/// An eBGP neighbor in AS 65002 of this router in AS 65001, with `list`
/// as the outbound policy of every family.
fn peer(list: Option<PolicyList>) -> Peer {
    let mut peer = crate::bgp::peer::test_peer(false);
    peer.state = State::Established;
    peer.peer_type = PeerType::EBGP;
    peer.param.local_addr = Some("10.0.0.1:179".parse().unwrap());
    for family in FAMILIES {
        let slot = peer.policy_list_slot(family.afi_safi(), InOut::Output);
        slot.name = list.is_some().then(|| "OUT".to_string());
        slot.policy_list = list.clone();
    }
    peer
}

/// Permit what matches `pattern`, deny the rest — FRR's
/// `bgp as-path access-list A permit <pattern>` + `route-map … permit 10 /
/// match as-path A`.
fn only(pattern: &str) -> Option<PolicyList> {
    let mut set = AsPathSet::default();
    set.vals.insert(AsPathMatcher::from_str(pattern).unwrap());
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list.entry(10).as_path_set_name = Some("A".to_string());
    list.entry(10).as_path_set = Some(set);
    list.entry(99).action = PolicyAction::Deny;
    Some(list)
}

fn prepend(asn: u32, repeat: u8) -> Option<PolicyList> {
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list.entry(10).set_as_path_prepend = Some(AsPathPrependConfig { asn, repeat });
    Some(list)
}

/// The AS_PATH `peer` is sent a route with whose path here is `path`:
/// the family's builder, then its outbound policy, as each advertise
/// path runs them. `None`: the policy denies the route.
fn sent_as(family: Family, peer: &mut Peer, path: &str, no_sets: bool) -> Option<String> {
    let v4: IpAddr = "10.0.0.3".parse().unwrap();
    let v6 = "2001:db8::3".parse().unwrap();
    let mut attr = BgpAttr {
        aspath: Some(As4Path::from_str(path).unwrap()),
        ..Default::default()
    };
    attr.nexthop = Some(match family {
        V4 | Vpnv4 | LabelV4 => BgpNexthop::Ipv4("10.0.0.3".parse().unwrap()),
        V6 | Vpnv6 | LabelV6 => BgpNexthop::Ipv6(v6),
        Evpn => BgpNexthop::Evpn(v4),
    });
    let label = matches!(family, LabelV4 | LabelV6).then(|| Label::new(100, 0, true));
    let rib = BgpRib::new(
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        BgpRibType::EBGP,
        0,
        0,
        &attr,
        label,
        None,
        false,
    );

    let ctx = crate::context::ProtoContext::default_table_no_rib();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let mut top = BgpTop {
        router_id: &Ipv4Addr::LOCALHOST,
        srv6_ipv6_export: None,
        local_rib: &mut LocalRib::default(),
        shard: &mut crate::bgp::shard::BgpShard::default(),
        tx: &tx,
        rib_client: &ctx.rib,
        attr_store: &mut crate::bgp::BgpAttrStore::default(),
        update_groups: &mut crate::bgp::update_group::empty_map(),
        interface_addrs: &crate::bgp::interface_addrs::InterfaceAddrs::default(),
        vrf_export: None,
        color_policy: None,
        flex_algo_routes: None,
        flex_algo_srv6_routes: None,
        vrf_import: None,
        nexthop_cache: None,
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: no_sets,
    };
    let p4: Ipv4Net = "192.0.2.0/24".parse().unwrap();
    let p6: Ipv6Net = "2001:db8:1::/48".parse().unwrap();
    let fam = family.afi_safi();
    let none = Validity::default();
    let decision = match family {
        V4 => {
            // The snapshot `Peer::sync_ctx` takes of the unicast policy.
            peer.rebuild_out_policy();
            let ctx = peer.sync_ctx(Ipv4Addr::LOCALHOST, no_sets);
            let (nlri, attr) = route_update_ipv4(&ctx, &p4, &rib, false)?;
            route_apply_policy_out(&ctx, &nlri, attr, 0, 0, none)
        }
        Vpnv4 => {
            let ctx = peer.sync_ctx(Ipv4Addr::LOCALHOST, no_sets);
            let (nlri, attr) = route_update_ipv4(&ctx, &p4, &rib, false)?;
            route_apply_policy_out_at(peer, fam, &nlri, attr, 0, 0, none)
        }
        LabelV4 => {
            let (nlri, attr, _, _) = route_update_labelv4(peer, &p4, &rib, &mut top, false)?;
            route_apply_policy_out_at(peer, fam, &nlri, attr, 0, 0, none)
        }
        V6 | Vpnv6 => {
            let (nlri, attr) = route_update_ipv6(peer, &p6, &rib, &mut top, false)?;
            route_apply_policy_out_v6(peer, fam, &nlri, attr, 0, 0, none)
        }
        LabelV6 => {
            let (nlri, attr, _, _) = route_update_labelv6(peer, &p6, &rib, &mut top, false)?;
            route_apply_policy_out_v6(peer, fam, &nlri, attr, 0, 0, none)
        }
        Evpn => {
            let rd = RouteDistinguisher::default();
            let prefix = EvpnPrefix::MacIp {
                eth_tag: 0,
                mac: [2, 0, 0, 0, 0, 0x11],
                ip: None,
            };
            let (route, attr) = route_update_evpn(peer, &rd, &prefix, &rib, &mut top, false)?;
            route_apply_policy_out_evpn(peer, &route, attr, 0)
        }
    };
    Some(decision?.attr.aspath.unwrap().to_string())
}

/// `setup` on a neighbor with the policy `list`: what a route with each
/// path of `want` is sent with, in every family.
fn check(list: Option<PolicyList>, setup: impl Fn(&mut Peer), want: &[(&str, Option<&str>)]) {
    for family in FAMILIES {
        let mut peer = peer(list.clone());
        setup(&mut peer);
        for (path, sent) in want {
            let got = sent_as(family, &mut peer, path, false);
            assert_eq!(got.as_deref(), *sent, "{family:?}, path \"{path}\"");
        }
    }
}

#[tokio::test]
async fn the_own_as_is_put_on_the_path_once_without_a_policy() {
    let want = [("", Some("65001")), ("64512", Some("65001 64512"))];
    check(None, |_| {}, &want);
}

#[tokio::test]
async fn an_empty_path_is_a_route_originated_here() {
    let want = [("", Some("65001")), ("64512", None)];
    check(only("^$"), |_| {}, &want);
}

#[tokio::test]
async fn the_own_as_is_not_there_to_be_matched() {
    check(only("_65001_"), |_| {}, &[("", None), ("64512", None)]);
}

#[tokio::test]
async fn a_policy_prepends_behind_the_own_as() {
    let want = [
        ("", Some("65001 65099 65099")),
        ("64512", Some("65001 65099 65099 64512")),
    ];
    check(prepend(65099, 2), |_| {}, &want);
}

/// A customer's route has no AS left once the private ones are gone. It
/// is not a route originated here for that.
#[tokio::test]
async fn a_policy_sees_the_private_as_that_is_removed_after_it() {
    let remove = |peer: &mut Peer| peer.config.remove_private_as = REMOVE_ALL;
    let want = [("", Some("65001")), ("64512", None)];
    check(only("^$"), remove, &want);
    let want = [("", None), ("64512", Some("65001"))];
    check(only("_64512$"), remove, &want);
    // What the policy prepends is removed as well when it is private.
    let want = [("", Some("65001")), ("100", Some("65001 100"))];
    check(prepend(64600, 1), remove, &want);
}

/// The bare form acts on a path of private ASes alone, and the path is
/// the one the policy leaves: a public AS prepended to it keeps the
/// private one there, as on FRR.
#[tokio::test]
async fn the_bare_form_judges_the_path_the_policy_leaves() {
    let bare = |peer: &mut Peer| {
        peer.config.remove_private_as = Some(RemovePrivateAs::default());
    };
    check(None, bare, &[("64512", Some("65001"))]);
    let want = [("64512", Some("65001 100 100 64512"))];
    check(prepend(100, 2), bare, &want);
    let all = |peer: &mut Peer| peer.config.remove_private_as = REMOVE_ALL;
    check(prepend(100, 2), all, &[("64512", Some("65001 100 100"))]);
}

#[tokio::test]
async fn a_policy_sees_the_as_that_is_overridden_after_it() {
    let over = |peer: &mut Peer| peer.config.as_override = true;
    let want = [("65002", Some("65001 65001")), ("65001", None)];
    check(only("^65002$"), over, &want);
}

#[tokio::test]
async fn a_policy_does_not_see_the_local_as_substitute() {
    let local_as = |peer: &mut Peer| {
        peer.config.local_as = Some(LocalAs {
            as_number: 65100,
            no_prepend: false,
            replace_as: false,
            dual_as: false,
        })
    };
    let want = [("", Some("65100 65001")), ("64512", None)];
    check(only("^$"), local_as, &want);
    let want = [("64512", Some("65100 65001 65099 64512"))];
    check(prepend(65099, 1), local_as, &want);
}

/// RFC 7947: a route server's client gets the path as it is, but for
/// what the policy does to it.
#[tokio::test]
async fn a_route_server_client_gets_what_the_policy_leaves() {
    let client = |peer: &mut Peer| peer.config.route_server_client = true;
    check(None, client, &[("64512", Some("64512"))]);
    let want = [("64512", Some("65099 64512"))];
    check(prepend(65099, 1), client, &want);
}

#[tokio::test]
async fn an_ibgp_neighbor_gets_what_the_policy_leaves() {
    let ibgp = |peer: &mut Peer| peer.peer_type = PeerType::IBGP;
    let want = [("", Some("")), ("64512", None)];
    check(only("^$"), ibgp, &want);
}

/// RFC 9774 §3 is about the path as sent: a set of private ASes that
/// `remove-private-as` takes out is not on it.
#[tokio::test]
async fn an_as_set_that_is_removed_does_not_hold_the_route_back() {
    for family in FAMILIES {
        let mut peer = peer(None);
        let set = "100 {64512 64513}";
        assert_eq!(sent_as(family, &mut peer, set, true), None, "{family:?}");
        peer.config.remove_private_as = REMOVE_ALL;
        let sent = sent_as(family, &mut peer, set, true);
        assert_eq!(sent.as_deref(), Some("65001 100"), "{family:?}");
    }
}

/// With the bare form it is the policy that decides whether the set goes:
/// the route is held back.
#[tokio::test]
async fn an_as_set_that_the_policy_can_keep_holds_the_route_back() {
    for family in FAMILIES {
        let mut peer = peer(prepend(100, 1));
        peer.config.remove_private_as = Some(RemovePrivateAs::default());
        let sent = sent_as(family, &mut peer, "{64512 64513}", true);
        assert_eq!(sent, None, "{family:?}");
    }
}
