//! A unicast path whose next hop would resolve through the path's own
//! prefix is not selected (RFC 4271 §9.1.2).
//!
//! The RIB installs a BGP route through the attached next hop its BGP
//! next hop resolves to, and does not let a plain BGP route cover its own
//! next hop. A leaf that learns a spine's loopback route over an eBGP
//! underlay and again from a multihop session between the loopbacks, with
//! the loopback itself as next hop, ran into that: the second path
//! resolved the loopback through the route learned on the link and joined
//! the selection, the RIB then saw the loopback route covering its own
//! next hop and reported the loopback unreachable, the path left, the
//! loopback resolved again, and the loop restarted.
//!
//! The same holds for a prefix that holds its next hop under a shorter
//! cover: installed, the prefix would be the next hop's longest match.
//! A route under the prefix that is not a plain BGP one (IGP, static,
//! connected, kernel) or a more specific route keeps the next hop
//! resolved, and the path eligible.

use crate::bgp::nht::NhtDep;
use crate::rib::nht::{NexthopResolution, NhtCovering};
use ipnet::{IpNet, Ipv6Net};
use std::net::IpAddr;
use std::str::FromStr;

/// The spine loopback, learned both ways.
const LOOPBACK: &str = "10.0.0.101/32";
const SPINE_LO: &str = "10.0.0.101";

fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The IGP route at the loopback's prefix goes and a plain BGP route
/// stays: the next hop is still reachable, but the path for that prefix
/// would now resolve through itself. Only that dep is re-evaluated, and
/// gated off.
#[test]
fn the_cache_reevaluates_when_the_route_under_the_prefix_goes() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let lo = addr(SPINE_LO);
    let dep = NhtDep::V4(LOOPBACK.parse().unwrap());
    let via = |underlay| NexthopResolution {
        reachable: true,
        covering: Some(NhtCovering {
            prefix: LOOPBACK.parse().unwrap(),
            underlay,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    c.track(0, lo, dep.clone());
    c.update(0, lo, &via(true));
    assert_eq!(c.track(0, lo, dep.clone()), (false, true));
    assert_eq!(
        c.update(0, lo, &via(false)),
        CacheChange::Gate {
            moved: vec![dep.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, lo, dep.clone()), (false, false));
}

#[test]
fn resolves_through_itself_by_prefix_and_cover() {
    use crate::bgp::nht::resolves_through_itself;
    let v4 = |p: &str| NhtDep::V4(p.parse().unwrap());
    let v6 = |p: &str| NhtDep::V6(p.parse::<Ipv6Net>().unwrap());
    let cover = |p: &str, underlay| {
        Some(NhtCovering {
            prefix: p.parse::<IpNet>().unwrap(),
            underlay,
        })
    };
    let nh = addr("10.5.5.5");
    let through =
        |dep: &NhtDep, nh, c: Option<NhtCovering>| resolves_through_itself(dep, nh, c.as_ref());
    // A shorter cover would be replaced as the longest match, whatever
    // resolves the next hop there.
    for underlay in [true, false] {
        assert!(through(
            &v4("10.5.5.0/24"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
    }
    // A more specific cover keeps resolving it.
    for underlay in [true, false] {
        assert!(!through(
            &v4("10.5.0.0/16"),
            nh,
            cover("10.5.5.0/24", underlay)
        ));
    }
    // A default route never resolves a next hop (`resolve_v4_inner`),
    // so a cover is never /0; a default-route path is less specific
    // than any cover and keeps the next hop resolved.
    for underlay in [true, false] {
        assert!(!through(
            &v4("0.0.0.0/0"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
    }
    // At the prefix itself: a route of another protocol keeps resolving
    // it, a BGP route alone does not.
    assert!(!through(&v4("10.5.5.0/24"), nh, cover("10.5.5.0/24", true)));
    assert!(through(&v4("10.5.5.0/24"), nh, cover("10.5.5.0/24", false)));
    assert!(through(&v4("10.5.5.5/32"), nh, cover("10.5.5.5/32", false)));
    // The prefix does not hold the next hop.
    for underlay in [true, false] {
        assert!(!through(
            &v4("10.6.0.0/24"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
        assert!(!through(
            &v4("10.6.0.0/24"),
            nh,
            cover("10.5.5.5/32", underlay)
        ));
    }
    // Unresolved: the reachability gate already decides.
    assert!(!through(&v4("10.5.5.0/24"), nh, None));
    // IPv6, and a family mismatch.
    let nh6 = addr("2001:db8:5::5");
    assert!(through(
        &v6("2001:db8:5::/64"),
        nh6,
        cover("2001:db8::/32", true)
    ));
    assert!(through(
        &v6("2001:db8:5::5/128"),
        nh6,
        cover("2001:db8:5::5/128", false)
    ));
    assert!(!through(
        &v6("2001:db8:5::5/128"),
        nh6,
        cover("2001:db8:5::5/128", true)
    ));
    assert!(!through(
        &v6("2001:db8:5::/64"),
        nh,
        cover("10.5.0.0/16", false)
    ));
    // Only unicast deps.
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, "10.5.5.0/24".parse().unwrap());
    assert!(!through(&vpn, nh, cover("10.5.0.0/16", false)));
    let lu = NhtDep::V4lu("10.5.5.0/24".parse().unwrap());
    assert!(!through(&lu, nh, cover("10.5.0.0/16", false)));
}

/// The cache gates each dep, and a cover move re-evaluates the deps whose
/// gate it changes, and only those.
#[test]
fn the_cache_gates_each_dep_and_flags_a_cover_move() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4("10.5.5.0/24".parse().unwrap());
    let other = NhtDep::V4("10.40.0.0/24".parse().unwrap());
    let via = |prefix: &str| NexthopResolution {
        reachable: true,
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    assert_eq!(c.track(0, nh, own.clone()), (true, false));
    assert!(matches!(
        c.update(0, nh, &via("10.5.0.0/16")),
        CacheChange::Selection(_)
    ));
    assert_eq!(
        c.track(0, nh, own.clone()),
        (false, false),
        "through itself"
    );
    assert_eq!(
        c.track(0, nh, other.clone()),
        (false, true),
        "another prefix"
    );
    // A more specific cover appears and the self dep's gate opens.
    assert_eq!(
        c.update(0, nh, &via("10.5.5.0/28")),
        CacheChange::Gate {
            moved: vec![own.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, nh, own.clone()), (false, true));
    // A move that changes no dep's gate is not a reachability change.
    let mut c = NexthopCache::default();
    c.track(0, nh, other.clone());
    c.update(0, nh, &via("10.5.0.0/16"));
    assert_eq!(c.update(0, nh, &via("10.0.0.0/8")), CacheChange::Unchanged);
    // Nor is a move over a dep that holds the next hop when its gate
    // stays as it was: /8 and /16 are both shorter than the /24.
    c.track(0, nh, own.clone());
    assert_eq!(c.update(0, nh, &via("10.5.0.0/16")), CacheChange::Unchanged);
    // IPv6: the dep that holds the next hop is found among the others.
    let nh6 = addr("2001:db8:5::5");
    let own6 = NhtDep::V6("2001:db8:5::/64".parse().unwrap());
    let other6 = NhtDep::V6("2001:db8:40::/64".parse().unwrap());
    let mut c = NexthopCache::default();
    c.track(0, nh6, own6.clone());
    c.track(0, nh6, other6.clone());
    c.update(0, nh6, &via("2001:db8:5::5/128"));
    assert_eq!(c.track(0, nh6, own6.clone()), (false, true));
    assert_eq!(
        c.update(0, nh6, &via("2001:db8::/32")),
        CacheChange::Gate {
            moved: vec![own6.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, nh6, own6.clone()), (false, false));
    assert_eq!(c.track(0, nh6, other6.clone()), (false, true));
}

/// A cover move that flips one prefix's gate leaves the next hop's other
/// deps alone: another unicast prefix and a VPNv4 prefix are not
/// re-evaluated. When the egress moves at the same time, they get the
/// transport-only re-install a reroute gives them.
#[test]
fn a_cover_move_reevaluates_only_the_prefix_whose_gate_flips() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    use crate::rib::nht::ResolvedNexthop;
    use std::collections::BTreeSet;
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4("10.5.5.0/24".parse().unwrap());
    let other = NhtDep::V4("10.40.0.0/24".parse().unwrap());
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, "10.5.5.0/24".parse().unwrap());
    let via = |prefix: &str, ifindex: u32| NexthopResolution {
        reachable: true,
        nexthops: vec![ResolvedNexthop {
            addr: addr("10.1.1.1"),
            ifindex,
            labels: vec![],
            segs: vec![],
            seg_encap: None,
        }],
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    for d in [&own, &other, &vpn] {
        c.track(0, nh, d.clone());
    }
    c.update(0, nh, &via("10.5.0.0/16", 2));
    assert_eq!(
        c.update(0, nh, &via("10.5.5.0/28", 2)),
        CacheChange::Gate {
            moved: vec![own.clone()],
            rest: vec![],
        }
    );
    // Back under the /16 over another link.
    match c.update(0, nh, &via("10.5.0.0/16", 3)) {
        CacheChange::Gate { moved, rest } => {
            assert_eq!(moved, vec![own.clone()]);
            assert_eq!(
                rest.into_iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([other.clone(), vpn.clone()])
            );
        }
        change => panic!("expected a gate change, got {change:?}"),
    }
}
