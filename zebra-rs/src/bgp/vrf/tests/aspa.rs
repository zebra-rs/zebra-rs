//! The verification of AS_PATHs against the ASPA records inside a VRF.
//!
//! A VRF's BGP task verifies what its own neighbors send against the
//! daemon's one ASPA table, as the default instance does, and hears of
//! a change of the records through its own subscription. The tests of
//! the default instance (`bgp/tests/aspa.rs`) cover the receive path
//! and the walk of the Adj-RIB-In, which a VRF shares; these cover what
//! a VRF adds: a neighbor of the VRF with a role, the export of its
//! best path to the VPN tables when a route goes out or comes in again,
//! the routes that were not received from a neighbor of the VRF, and
//! the show commands of a running task.

use super::*;
use crate::bgp::peer::OtcLocalRole;
use crate::rpki::AspaState;
use bgp_packet::BgpRole;

const VALID: Option<AspaState> = Some(AspaState::Valid);
const UNKNOWN: Option<AspaState> = Some(AspaState::Unknown);
const INVALID: Option<AspaState> = Some(AspaState::Invalid);
const UNVERIFIED: Option<AspaState> = Some(AspaState::Unverified);

/// The path the CE 65002 sends: 65001 behind it is the origin. The PE
/// is the CE's provider, so the one hop has to be attested.
const PATH: &str = "65002 65001";
const ATTESTED: &[(u32, &[u32])] = &[(65001, &[65002])];
const DENIED: &[(u32, &[u32])] = &[(65001, &[65003])];
/// 65001 has no record; the verification stays in use.
const SILENT: &[(u32, &[u32])] = &[(65099, &[65098])];

/// What the PE is to the neighbor: its `otc-local-role`.
fn role(peer: &mut Peer, role: BgpRole) {
    peer.config.otc_local_role = Some(OtcLocalRole {
        role,
        strict: false,
    });
}

/// `match aspa <state>` → deny, anything else permitted.
fn deny_aspa(state: AspaState) -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).match_aspa = Some(state);
    list.entry(10).action = PolicyAction::Deny;
    list.entry(20).action = PolicyAction::Permit;
    list
}

/// Make `records` (customer AS, its provider ASes) the configured ASPA
/// records, and let each of `vrfs` act on what the RPKI task tells it.
fn aspas(rpki: &mut Rpki, records: &[(u32, &[u32])], vrfs: &mut [&mut Vrf]) {
    rpki.set_aspas_for_test(records);
    for vrf in vrfs.iter_mut() {
        vrf.deliver();
    }
}

impl Vrf {
    /// The outcome on the Loc-RIB row of `prefix` from `from`; `None`
    /// when inbound policy kept the route out.
    fn aspa(&self, prefix: &str, from: usize) -> Option<AspaState> {
        self.row(prefix, from).map(|row| row.rpki.aspa)
    }

    /// The outcome on the Adj-RIB-In row of `prefix` from `from`.
    fn received_aspa(&self, prefix: &str, from: usize) -> Option<AspaState> {
        let adj_in = self.vrf.shard.adj_in(from)?;
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => adj_in.v4.0.get(&p),
            IpNet::V6(p) => adj_in.v6.0.get(&p),
        };
        rows.and_then(|rows| rows.first()).map(|row| row.rpki.aspa)
    }
}

/// A route a neighbor of the VRF with a role sends is verified on
/// receipt, in both families, against the daemon's records. Nothing but
/// a policy acts on the outcome: an invalid route is installed in the
/// VRF's table and exported like any other. A neighbor of the VRF
/// without a role is not verified.
#[tokio::test]
async fn a_route_received_in_a_vrf_is_verified() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
    let plain = red.peer("10.0.0.5", 65005, |_| {});
    aspas(
        &mut rpki,
        &[(65001, &[65002]), (65011, &[65003])],
        &mut [&mut red],
    );
    assert!(red.vrf.shard.rpki.aspa_active());

    for (prefix, nh, path, want) in [
        (P4, NH4, "65002 65001", VALID),
        ("198.51.100.0/24", NH4, "65002 65011", INVALID),
        ("203.0.113.0/24", NH4, "65002 65021", UNKNOWN),
        (P6, NH6, "65002 65001", VALID),
        ("2001:db8:2::/48", NH6, "65002 65011", INVALID),
        ("2001:db8:3::/48", NH6, "65002 65021", UNKNOWN),
    ] {
        red.announce(ce, prefix, path, nh);
        assert_eq!(red.aspa(prefix, ce), want, "{prefix}");
        assert_eq!(red.received_aspa(prefix, ce), want, "{prefix}");
        assert_eq!(red.state(prefix, ce), Some(NotFound), "{prefix}");
        assert!(red.installed(prefix), "{prefix} is installed");
        assert!(red.exported(prefix), "{prefix} is exported");
    }

    red.announce(plain, "192.0.2.128/25", "65005 65011", "10.0.0.5");
    assert_eq!(red.aspa("192.0.2.128/25", plain), UNVERIFIED);
    assert_eq!(red.received_aspa("192.0.2.128/25", plain), UNVERIFIED);
}

/// A change of the records runs the inbound policy of a VRF's neighbor
/// again: a route that turns invalid leaves the VRF's table, the VPN
/// tables and the other neighbors of the VRF, and comes back to all
/// three when it is no longer.
#[tokio::test]
async fn a_change_of_the_records_runs_a_vrf_neighbors_policy_again() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |peer| {
        role(peer, BgpRole::Provider);
        bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
        bind(peer, V6U, InOut::Input, deny_aspa(AspaState::Invalid));
    });
    let other = red.peer("10.0.0.4", 65004, |_| {});
    aspas(&mut rpki, DENIED, &mut [&mut red]);
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, PATH, nh);
        assert_eq!(red.aspa(prefix, ce), None, "{prefix}");
        assert_eq!(red.received_aspa(prefix, ce), INVALID, "{prefix}");
        assert!(!red.installed(prefix), "{prefix}");
        assert!(!red.exported(prefix), "{prefix}");
    }

    // 65001's record goes: unknown, permitted.
    aspas(&mut rpki, SILENT, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.aspa(prefix, ce), UNKNOWN, "{prefix}");
        assert!(red.installed(prefix), "{prefix} is installed");
        assert!(red.exported(prefix), "{prefix} is exported");
        assert!(red.advertised(prefix, other), "{prefix} is advertised");
    }

    // A record that names the CE: valid, still permitted.
    aspas(&mut rpki, ATTESTED, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.aspa(prefix, ce), VALID, "{prefix}");
        assert!(red.installed(prefix), "{prefix}");
        assert!(red.exported(prefix), "{prefix}");
    }

    // And the first one again: invalid, out of all three.
    aspas(&mut rpki, DENIED, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.aspa(prefix, ce), None, "{prefix} is out");
        assert_eq!(red.received_aspa(prefix, ce), INVALID, "{prefix}");
        assert!(!red.installed(prefix), "{prefix} is removed");
        assert!(!red.exported(prefix), "{prefix} is withdrawn from VPN");
        assert!(!red.advertised(prefix, other), "{prefix} is withdrawn");
    }

    let peer = red.vrf.peers.get_by_idx(ce).unwrap();
    assert_eq!(
        peer.counter[bgp_packet::BgpType::RouteRefresh as usize].sent,
        0,
        "no Route Refresh was sent"
    );
}

/// Where no policy of the VRF looks at the outcome, a change of it is
/// written on the rows and nothing else happens: nothing is installed
/// again, exported again or advertised again.
#[tokio::test]
async fn an_outcome_no_policy_of_the_vrf_looks_at_is_updated_in_place() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    // `match rpki` in the policies is not `match aspa`.
    let ce = red.peer(NH4, 65002, |peer| {
        role(peer, BgpRole::Provider);
        bind(peer, V4U, InOut::Input, deny(Invalid));
        bind(peer, V6U, InOut::Input, deny(Invalid));
    });
    let other = red.peer("10.0.0.4", 65004, |peer| {
        bind(peer, V4U, InOut::Output, deny(Invalid));
        bind(peer, V6U, InOut::Output, deny(Invalid));
    });
    aspas(&mut rpki, ATTESTED, &mut [&mut red]);
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, PATH, nh);
        assert_eq!(red.aspa(prefix, ce), VALID, "{prefix}");
        assert!(red.installed(prefix));
        assert!(red.exported(prefix));
    }
    let before: Vec<BgpRib> = [P4, P6].map(|p| red.row(p, ce).unwrap()).to_vec();
    let exports_before = red.export_msgs;

    aspas(&mut rpki, DENIED, &mut [&mut red]);
    for (prefix, old) in [P4, P6].iter().zip(&before) {
        let row = red.row(prefix, ce).unwrap();
        assert_eq!(row.rpki.aspa, AspaState::Invalid, "{prefix}");
        assert_eq!(row.rpki.origin, NotFound, "{prefix}");
        assert_eq!(red.received_aspa(prefix, ce), INVALID, "{prefix}");
        assert!(std::sync::Arc::ptr_eq(&row.attr, &old.attr), "{prefix}");
        assert_eq!(row.local_id, old.local_id, "{prefix}");
        assert!(row.best_path, "{prefix}");
        assert!(red.advertised(prefix, other), "{prefix}");
        assert!(red.exported(prefix), "{prefix} stays exported");
    }
    assert!(red.rib.try_recv().is_err(), "nothing was sent to the RIB");
    assert_eq!(
        red.export_msgs, exports_before,
        "nothing was sent to the default instance"
    );
}

/// `match aspa` on the outbound policy of a VRF's neighbor: the route
/// stays in the VRF's table and in the VPN tables, and is advertised to
/// that neighbor or withdrawn from it as the outcome changes.
#[tokio::test]
async fn a_vrf_neighbors_outbound_policy_follows_a_change_of_the_outcome() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
    let strict = red.peer("10.0.0.4", 65004, |peer| {
        bind(peer, V4U, InOut::Output, deny_aspa(AspaState::Invalid));
        bind(peer, V6U, InOut::Output, deny_aspa(AspaState::Invalid));
    });
    let open = red.peer("10.0.0.5", 65005, |_| {});
    aspas(&mut rpki, ATTESTED, &mut [&mut red]);
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, PATH, nh);
        assert!(red.advertised(prefix, strict), "{prefix}");
        assert!(red.advertised(prefix, open), "{prefix}");
    }

    aspas(&mut rpki, DENIED, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.aspa(prefix, ce), INVALID, "{prefix}");
        assert!(red.installed(prefix), "{prefix} stays installed");
        assert!(red.exported(prefix), "{prefix} stays exported");
        assert!(!red.advertised(prefix, strict), "{prefix}");
        assert!(red.advertised(prefix, open), "{prefix}");
    }

    aspas(&mut rpki, SILENT, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.aspa(prefix, ce), UNKNOWN, "{prefix}");
        assert!(red.advertised(prefix, strict), "{prefix} is back");
    }
}

/// Each VRF verifies for its own neighbors, by their roles, and acts by
/// its own policy: the same path from the same AS is a leak in the VRF
/// where that AS is a customer, and a route like any other in the one
/// where it is a provider.
#[tokio::test]
async fn each_vrf_verifies_by_the_roles_of_its_own_neighbors() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let mut blue = Vrf::new("blue", &mut rpki);
    let red_ce = red.peer(NH4, 65002, |peer| {
        role(peer, BgpRole::Provider);
        bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
    });
    let blue_up = blue.peer(NH4, 65002, |peer| {
        role(peer, BgpRole::Customer);
        bind(peer, V4U, InOut::Input, deny_aspa(AspaState::Invalid));
    });
    aspas(
        &mut rpki,
        &[(65001, &[65003]), (65002, &[65003]), (65003, &[0])],
        &mut [&mut red, &mut blue],
    );
    // Up from 65001 to 65003 and down to 65002.
    red.announce(red_ce, P4, "65002 65003 65001", NH4);
    blue.announce(blue_up, P4, "65002 65003 65001", NH4);
    assert_eq!(red.aspa(P4, red_ce), None, "a leak from a customer");
    assert_eq!(red.received_aspa(P4, red_ce), INVALID);
    assert_eq!(blue.aspa(P4, blue_up), VALID, "from a provider");

    // 65003 no longer says it has no provider: nothing forbids the hop
    // from it to 65002 any more.
    aspas(
        &mut rpki,
        &[(65001, &[65003]), (65002, &[65003])],
        &mut [&mut red, &mut blue],
    );
    assert_eq!(red.aspa(P4, red_ce), UNKNOWN);
    assert_eq!(blue.aspa(P4, blue_up), VALID);
}

/// A route imported into the VRF from the VPN tables was not received
/// from a neighbor of the VRF: its AS_PATH is not verified there,
/// whatever the records say and however they change. It is the route
/// of no entry with `match aspa`.
#[tokio::test]
async fn a_route_imported_into_a_vrf_is_not_verified() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    // A neighbor with a role, so that the walk has rows to look at.
    let ce = red.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
    red.announce(ce, "203.0.113.0/24", PATH, NH4);
    aspas(&mut rpki, DENIED, &mut [&mut red]);
    assert_eq!(red.aspa("203.0.113.0/24", ce), INVALID);

    let prefix: ipnet::Ipv4Net = P4.parse().unwrap();
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(PATH).unwrap()),
        nexthop: Some(BgpNexthop::Ipv4("10.255.0.1".parse().unwrap())),
        ..Default::default()
    };
    red.vrf.handle_import_v4(
        RouteDistinguisher::from_str("65000:1").unwrap(),
        ImportSource::Vpn,
        prefix,
        attr,
        /* label */ 100,
        &[],
        false,
    );
    let outcome = |red: &Vrf| {
        let rows = red
            .vrf
            .shard
            .v4
            .0
            .get(&prefix)
            .expect("the import is there");
        assert_eq!(rows.len(), 1);
        rows[0].rpki.aspa
    };
    assert_eq!(outcome(&red), AspaState::Unverified);

    aspas(&mut rpki, ATTESTED, &mut [&mut red]);
    assert_eq!(red.aspa("203.0.113.0/24", ce), VALID);
    assert_eq!(outcome(&red), AspaState::Unverified);
}

const ASPA: (&str, i32) = ("aspa", 2);

/// The task as it runs. Its event loop reads what the RPKI task tells
/// it of the ASPA records, and `show bgp vrf X aspa <state>
/// [ipv4|ipv6]` is answered from the VRF's own routes.
#[tokio::test]
async fn a_running_vrf_task_follows_the_records_and_shows_the_outcomes() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |peer| role(peer, BgpRole::Provider));
    red.announce(ce, P4, PATH, NH4);
    red.announce(ce, P6, PATH, NH6);
    let tx = red.vrf.show.tx.clone();
    let Vrf {
        vrf,
        inbox,
        rib: _rib,
        global: _global,
        ..
    } = red;
    let task = serve_vrf(vrf);

    // Nothing feeds the ASPA table: no route has any of the outcomes,
    // and the detail of a route has no line for one.
    for state in ["valid", "unknown", "invalid"] {
        let out = show(&tx, &[SHOW, BGP, ASPA, (state, 3)]).await;
        assert!(!out.contains(P4), "{state}: {out}");
    }
    let out = show(&tx, &[SHOW, BGP, ("ipv4", 2), (P4, 3)]).await;
    assert!(out.contains("AS path: 65002 65001"), "{out}");
    assert!(!out.contains("ASPA"), "{out}");

    // A record that denies the hop. The task is told in its event
    // loop; a show request sent after the change is answered after it.
    rpki.set_aspas_for_test(DENIED);
    let mut out = String::new();
    for _ in 0..200 {
        out = show(&tx, &[SHOW, BGP, ASPA, ("invalid", 3)]).await;
        if out.contains(P4) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(out.contains(P4), "{out}");
    assert!(
        !out.contains(P6),
        "IPv4 unicast when no family is named: {out}"
    );
    let out = show(&tx, &[SHOW, BGP, ASPA, ("invalid", 3), ("ipv4", 4)]).await;
    assert!(out.contains(P4), "{out}");
    let out = show(&tx, &[SHOW, BGP, ASPA, ("invalid", 3), ("ipv6", 4)]).await;
    assert!(out.contains(P6), "{out}");
    assert!(!out.contains(P4), "{out}");
    for state in ["valid", "unknown"] {
        let out = show(&tx, &[SHOW, BGP, ASPA, (state, 3)]).await;
        assert!(!out.contains(P4), "{state}: {out}");
    }
    let out = show(&tx, &[SHOW, BGP, ("ipv4", 2), (P4, 3)]).await;
    assert!(
        out.contains("    ASPA verification state: invalid\n"),
        "{out}"
    );
    let out = show(&tx, &[SHOW, BGP, ("ipv6", 2), (P6, 3)]).await;
    assert!(
        out.contains("    ASPA verification state: invalid\n"),
        "{out}"
    );

    inbox.send(BgpVrfMsg::Shutdown).unwrap();
    drop(task);
}
