//! The next hops of the routes of a VRF.
//!
//! The RIB attaches a route to the first hop its next hop resolves to
//! only while BGP tracks that next hop. Here a VRF's BGP task and a RIB
//! run against each other through the messages of the daemon.

use super::*;
use crate::rib::api::RibRx;
use crate::rib::inst::nht_install_tests as rib_tests;
use crate::rib::nexthop::{NexthopMulti, NexthopUni, VxlanL3Encap};
use crate::rib::{Label, Nexthop, Rib, RibType, entry::RibEntry};
use tokio::time::{Duration, Instant};

const TABLE: u32 = 100;
const PROTO: &str = "bgp:vrf:cust";

/// The loopbacks of the CE, behind the router on either link.
const CE4: &str = "10.0.0.3";
const CE6: &str = "2001:db8::3";
/// A prefix the CE announces, its loopback, and the router on link 7 and
/// on link 8.
const V4: [&str; 4] = ["10.99.0.0/24", CE4, "10.1.1.1", "10.1.2.1"];
const V6: [&str; 4] = ["2001:db8:99::/48", CE6, "2001:db8:1::1", "2001:db8:2::1"];

type Leg = (IpAddr, Option<u32>, Option<IpAddr>);

struct Lab {
    vrf: Vrf,
    rib: Rib,
    rx: mpsc::UnboundedReceiver<RibRx>,
    ce: usize,
    /// How many routes the task installed.
    sent: usize,
}

impl Lab {
    fn new() -> Self {
        let mut vrf = Vrf::unattached_in("cust", |rib| {
            ProtoContext::for_vrf(rib, TABLE, "cust".to_string())
        });
        let ce = vrf.peer(CE4, 65002, |_| {});
        let (rib, rx) = rib_tests::vrf_client(TABLE, PROTO);
        Lab {
            vrf,
            rib,
            rx,
            ce,
            sent: 0,
        }
    }

    /// Run until neither side has anything for the other. Panics when that
    /// does not come.
    async fn converge(&mut self) {
        for _ in 0..200 {
            self.vrf.vrf.settle_unsettled_paths();
            if let Ok(env) = self.vrf.rib.try_recv() {
                use crate::rib::Message::*;
                if matches!(env.msg, Ipv4Add { .. } | Ipv6Add { .. }) {
                    self.sent += 1;
                }
                rib_tests::inbound(&mut self.rib, env).await;
            } else if let Ok(msg) = self.rx.try_recv() {
                self.vrf.vrf.process_rib_msg(msg);
            } else {
                self.rib.ipv4_route_resolve().await;
                self.rib.ipv6_route_resolve().await;
                return;
            }
        }
        panic!("BGP and the RIB do not settle");
    }

    /// Let the next path that waits for its next hop to stay go on.
    /// Returns how long that took, `None` when no path waits.
    async fn end_wait(&mut self) -> Option<Duration> {
        let nexthops = self.vrf.vrf.local_rib.vrf_nexthops.as_ref().unwrap();
        let wait = nexthops.next_wait()?.duration_since(Instant::now());
        tokio::time::advance(wait).await;
        self.vrf.vrf.end_nexthop_waits();
        self.converge().await;
        Some(wait)
    }

    async fn route(&mut self, prefix: &str, entry: RibEntry) {
        rib_tests::install_in(&mut self.rib, TABLE, prefix, entry).await;
        self.converge().await;
    }

    async fn no_route(&mut self, prefix: &str, entry: RibEntry) {
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.rib.ipv4_route_del_vrf(TABLE, &p, entry).await,
            IpNet::V6(p) => self.rib.ipv6_route_del_vrf(TABLE, &p, entry).await,
        }
        self.converge().await;
    }

    async fn announce(&mut self, prefix: &str, nh: &str) {
        self.vrf.announce(self.ce, prefix, "65002", nh);
        self.converge().await;
    }

    fn legs(&self, prefix: &str) -> Option<Vec<Leg>> {
        rib_tests::vrf_bgp_legs(&self.rib, TABLE, prefix)
    }

    /// The next hops the RIB resolves for the task.
    fn tracked(&self) -> Vec<String> {
        let mut nhs: Vec<_> = self
            .rib
            .nht
            .entries
            .iter()
            .filter(|(_, e)| e.watchers.contains(PROTO))
            .map(|((table, nh), _)| {
                assert_eq!(*table, TABLE);
                nh.to_string()
            })
            .collect();
        nhs.sort();
        nhs
    }
}

/// A static route of the VRF through `gw`.
fn fixed(gw: &str) -> RibEntry {
    rib_tests::via(RibType::Static, 1, &[gw], None)
}

fn host(addr: &str) -> String {
    IpNet::from(addr.parse::<IpAddr>().unwrap()).to_string()
}

fn attached(gw: &str, ifindex: u32, nh: &str) -> Option<Vec<Leg>> {
    let nh = nh.parse().unwrap();
    Some(vec![(gw.parse().unwrap(), Some(ifindex), Some(nh))])
}

/// A CE peering from its loopback, two hops away: what it announces goes
/// to the first hop and follows the route to the loopback. Nothing is
/// exported again as long as there is one.
#[tokio::test]
async fn a_far_next_hop_is_attached_and_follows_the_route_to_it() {
    for [prefix, ce, eth1, eth2] in [V4, V6] {
        // The route to the CE is there before what the CE announces, or
        // comes after it.
        for first in [true, false] {
            let mut l = Lab::new();
            if first {
                l.route(&host(ce), fixed(eth1)).await;
            }
            l.announce(prefix, ce).await;
            if !first {
                assert_eq!(l.legs(prefix), None);
                l.route(&host(ce), fixed(eth1)).await;
            }
            assert_eq!(l.legs(prefix), attached(eth1, 7, ce), "first {first}");
            assert!(l.vrf.exported(prefix));
            let exports = l.vrf.export_msgs;

            for (gw, ifindex) in [(eth2, 8), (eth1, 7)] {
                l.route(&host(ce), fixed(gw)).await;
                assert_eq!(l.legs(prefix), attached(gw, ifindex, ce));
            }
            assert!(l.vrf.exported(prefix));
            assert_eq!(l.vrf.export_msgs, exports, "{prefix}");
        }
    }
}

/// A CE on the link: its routes keep the gateway they came with, and are
/// sent once.
#[tokio::test]
async fn a_next_hop_on_a_link_stays_as_it_is() {
    for [prefix, _, eth1, _] in [V4, V6] {
        let mut l = Lab::new();
        l.announce(prefix, eth1).await;
        let legs = l.legs(prefix).unwrap();
        assert_eq!((legs[0].0.to_string().as_str(), legs[0].2), (eth1, None));
        assert_eq!(l.sent, 1);
        // Of no concern to the route.
        l.route("10.50.0.0/16", fixed("10.1.2.1")).await;
        assert_eq!(l.sent, 1);
    }
}

/// A next hop is registered once, while an installed route uses it.
#[tokio::test]
async fn a_next_hop_is_tracked_while_an_installed_route_uses_it() {
    let mut l = Lab::new();
    l.route("10.0.0.0/24", fixed("10.1.1.1")).await;
    l.announce("10.98.0.0/24", CE4).await;
    l.announce("10.99.0.0/24", CE4).await;
    assert_eq!(l.tracked(), [CE4]);
    l.announce("10.99.0.0/24", "10.0.0.4").await;
    assert_eq!(l.tracked(), [CE4, "10.0.0.4"]);
    l.announce("10.98.0.0/24", "10.0.0.4").await;
    assert_eq!(l.tracked(), ["10.0.0.4"]);
    l.vrf.vrf.remove_peer(CE4.parse().unwrap());
    l.converge().await;
    assert!(l.tracked().is_empty());
    assert_eq!(l.legs("10.98.0.0/24"), None);
}

/// The registrations go with the task, and one of the same name starts
/// anew.
#[tokio::test]
async fn the_registrations_go_with_the_task() {
    let mut l = Lab::new();
    l.announce("10.99.0.0/24", CE4).await;
    l.rib
        .nht
        .register("pim".into(), TABLE, CE4.parse().unwrap());
    assert_eq!(l.tracked(), [CE4]);
    rib_tests::client_gone(&mut l.rib, PROTO).await;
    assert!(l.tracked().is_empty());
    assert_eq!(l.rib.nht.entries.len(), 1, "another client's stays");
}

/// The CE is reached through a route from the VPN: its egress is in the
/// core, and without the encapsulation the packets of the VRF would go out
/// there bare. The route is not attached to it.
#[tokio::test]
async fn a_next_hop_behind_a_tunnel_is_not_attached() {
    let core = |ifindex: u32| {
        let mut uni = NexthopUni::new("172.16.0.2".parse().unwrap(), 0, vec![]);
        uni.ifindex_origin = Some(ifindex);
        uni.valid = true;
        uni
    };
    let labels = |ifindex| {
        let addr = "172.16.0.2".parse().unwrap();
        let mut uni = NexthopUni::new(addr, 0, vec![Label::Explicit(16)]);
        uni.ifindex_origin = Some(ifindex);
        uni.valid = true;
        uni
    };
    let vxlan = |ifindex| {
        let mut uni = core(ifindex);
        uni.vxlan = Some(VxlanL3Encap {
            remote_vtep: "10.255.0.2".parse().unwrap(),
            l3vni: 5000,
            remote_rmac: [2, 0, 0, 0, 0, 1],
        });
        uni
    };
    let srv6 = |ifindex| {
        let mut uni = core(ifindex);
        uni.segs = vec!["fcbb:bbbb:1:40::".parse().unwrap()];
        uni
    };
    let multi = |legs: Vec<NexthopUni>| {
        Nexthop::Multi(NexthopMulti {
            nexthops: legs,
            ..Default::default()
        })
    };
    for (what, nexthop) in [
        ("labels", Nexthop::Uni(labels(8))),
        ("vxlan", Nexthop::Uni(vxlan(8))),
        ("srv6", Nexthop::Uni(srv6(8))),
        ("labels, two paths", multi(vec![labels(7), labels(8)])),
    ] {
        let mut l = Lab::new();
        let mut entry = rib_tests::via(RibType::Bgp, 200, &["172.16.0.2"], None);
        entry.nexthop = nexthop;
        entry.valid = true;
        l.route(&host(CE4), entry).await;
        l.announce("10.99.0.0/24", CE4).await;
        assert_eq!(l.legs("10.99.0.0/24").unwrap()[0].2, None, "{what}");
        // A static route to the CE instead: no tunnel.
        l.route(&host(CE4), fixed("10.1.1.1")).await;
        assert_eq!(
            l.legs("10.99.0.0/24"),
            attached("10.1.1.1", 7, CE4),
            "{what}"
        );
    }
}

/// The CE announces its own loopback too, over the IGP route of the PE to
/// it: both that route and one behind the CE follow the IGP.
#[tokio::test]
async fn a_ce_that_announces_its_own_loopback_over_a_route_to_it() {
    let mut l = Lab::new();
    let lo = host(CE4);
    l.route(&lo, rib_tests::ospf("10.1.1.1", 20)).await;
    l.announce(&lo, CE4).await;
    l.announce("10.99.0.0/24", CE4).await;
    for (gw, ifindex) in [("10.1.1.1", 7), ("10.1.2.1", 8), ("10.1.1.1", 7)] {
        l.route(&lo, rib_tests::ospf(gw, 20)).await;
        assert_eq!(l.legs(&lo), attached(gw, ifindex, CE4));
        assert_eq!(l.legs("10.99.0.0/24"), attached(gw, ifindex, CE4));
    }
    assert!(l.vrf.exported(&lo));
}

/// The PE has a shorter route to the loopback only. The route of the CE to
/// it would take the place of the one its next hop resolves by, so it is
/// left out, and those behind the CE keep forwarding. It is let in while
/// the PE has a route to the loopback itself.
#[tokio::test]
async fn a_ce_that_announces_its_own_loopback_over_a_shorter_route() {
    for ([prefix, ce, eth1, eth2], shorter) in [(V4, "10.0.0.0/24"), (V6, "2001:db8::/64")] {
        let lo = &host(ce);
        for first in [true, false] {
            let mut l = Lab::new();
            let other = l.vrf.peer("10.1.2.1", 65003, |_| {});
            l.route(shorter, fixed(eth1)).await;
            for p in if first { [lo, prefix] } else { [prefix, lo] } {
                l.announce(p, ce).await;
            }
            let left_out = |l: &mut Lab, gw, ifindex| {
                assert_eq!(l.legs(prefix), attached(gw, ifindex, ce), "{first}");
                assert!(l.vrf.exported(prefix) && l.vrf.advertised(prefix, other));
                assert_eq!(l.legs(lo), None);
                assert!(!l.vrf.exported(lo) && !l.vrf.advertised(lo, other));
            };
            left_out(&mut l, eth1, 7);
            // The way to the loopback moves with the shorter route.
            l.route(shorter, fixed(eth2)).await;
            left_out(&mut l, eth2, 8);

            // A route to the loopback itself comes, and goes.
            l.route(lo, fixed(eth1)).await;
            assert_eq!(l.legs(lo), attached(eth1, 7, ce));
            assert_eq!(l.legs(prefix), attached(eth1, 7, ce));
            assert!(l.vrf.exported(lo) && l.vrf.advertised(lo, other));
            l.no_route(lo, fixed(eth1)).await;
            left_out(&mut l, eth2, 8);

            assert_eq!(l.tracked(), [ce]);
            l.vrf.vrf.remove_peer(CE4.parse().unwrap());
            l.converge().await;
            assert!(l.tracked().is_empty());
            assert!(!l.vrf.exported(prefix));
        }
    }
}

/// Nothing goes out of the path that is left out, not even for a moment:
/// it waits for the RIB's answer first.
#[tokio::test]
async fn a_path_waits_for_what_its_next_hop_resolves_by() {
    for ([_, ce, eth1, _], shorter) in [(V4, "10.0.0.0/24"), (V6, "2001:db8::/64")] {
        let mut l = Lab::new();
        l.route(shorter, fixed(eth1)).await;
        l.vrf.announce(l.ce, &host(ce), "65002", ce);
        assert!(!l.vrf.exported(&host(ce)));
        l.converge().await;
        assert!(!l.vrf.exported(&host(ce)));
        // One it can go by: the network of the link, of a CE on it.
        let link = IpNet::new(eth1.parse().unwrap(), if ce == CE4 { 30 } else { 64 });
        let link = link.unwrap().trunc().to_string();
        l.announce(&link, eth1).await;
        assert!(l.vrf.exported(&link));
    }
}

/// A CE on the link that announces its own address on it: the connected
/// route is the shorter one here.
#[tokio::test]
async fn a_ce_on_a_link_that_announces_its_address() {
    for [prefix, _, eth1, _] in [V4, V6] {
        let mut l = Lab::new();
        l.announce(&host(eth1), eth1).await;
        l.announce(prefix, eth1).await;
        assert_eq!(l.legs(&host(eth1)), None);
        assert_eq!(l.legs(prefix).unwrap()[0].2, None);
        assert!(l.vrf.exported(prefix) && !l.vrf.exported(&host(eth1)));
    }
}

/// Another CE has the loopback too, by a next hop that resolves: its path
/// is taken, though the one left out would win, and the routes of the first
/// follow it.
#[tokio::test]
async fn another_path_to_the_loopback_is_taken() {
    for ([prefix, ce, eth1, eth2], shorter) in [(V4, "10.0.0.0/24"), (V6, "2001:db8::/64")] {
        let lo = &host(ce);
        for first in [true, false] {
            let mut l = Lab::new();
            let other = l.vrf.peer("10.1.2.1", 65003, |_| {});
            l.route(shorter, fixed(eth1)).await;
            if first {
                l.announce(lo, ce).await;
            }
            l.vrf.announce(other, lo, "65003 65010 65002", eth2);
            l.converge().await;
            if !first {
                l.announce(lo, ce).await;
            }
            l.announce(prefix, ce).await;
            assert_eq!(l.legs(lo).unwrap()[0].0.to_string(), eth2);
            assert!(l.vrf.exported(lo));
            assert_eq!(l.legs(prefix), attached(eth2, 8, ce));
        }
    }
}

/// A default route holds every next hop but none resolves by it, so the one
/// of a CE is never what its own next hop goes by. It needs a route to that
/// as any other does.
#[tokio::test]
async fn a_default_route_from_a_ce() {
    for ([_, ce, eth1, _], default) in [(V4, "0.0.0.0/0"), (V6, "::/0")] {
        let mut l = Lab::new();
        l.announce(default, ce).await;
        assert!(!l.vrf.exported(default) && l.legs(default).is_none());
        l.route(&host(ce), fixed(eth1)).await;
        assert!(l.vrf.exported(default) && l.legs(default).is_some());
        l.no_route(&host(ce), fixed(eth1)).await;
        assert!(!l.vrf.exported(default) && l.legs(default).is_none());
    }
}

/// The next hop that counts is the one the inbound policy leaves, and a
/// path the policy denies leaves no registration.
#[tokio::test]
async fn the_next_hop_an_inbound_policy_sets_decides() {
    use crate::policy::{PolicyAction, PolicyList, SetNextHop};
    let policy = |nh: Option<&str>| {
        let mut list = PolicyList::default();
        list.entry(10).action = match nh {
            Some(_) => PolicyAction::Permit,
            None => PolicyAction::Deny,
        };
        list.entry(10).set_next_hop = nh.map(|nh| SetNextHop::Address(nh.parse().unwrap()));
        list
    };
    let lo = host(CE4);
    // (announced with, set to, left in)
    for (nh, set, left_in) in [
        (CE4, Some("10.1.1.1"), true),
        ("10.1.1.1", Some(CE4), false),
        (CE4, None, false),
    ] {
        let mut l = Lab::new();
        l.route("10.0.0.0/24", fixed("10.1.2.1")).await;
        let from = l.vrf.peer("10.1.1.1", 65004, |peer| {
            bind(peer, V4U, InOut::Input, policy(set));
        });
        l.vrf.announce(from, &lo, "65004", nh);
        l.converge().await;
        assert_eq!(l.vrf.exported(&lo), left_in, "{nh} {set:?}");
        assert_eq!(l.legs(&lo).is_some(), left_in, "{nh} {set:?}");
        let tracked: Vec<&str> = set.into_iter().collect();
        assert_eq!(l.tracked(), tracked, "{nh} {set:?}");
    }
}

/// A CE names the router ID of the PE as its next hop, which is that of a
/// route from the VPN too. The path of the CE is left out, the one from the
/// VPN is not, and neither is looked at for ever.
#[tokio::test]
async fn an_imported_route_with_the_next_hop_of_a_path_left_out_stays() {
    let mut l = Lab::new();
    let own = l.vrf.vrf.router_id.to_string();
    let prefix = host(&own);
    let IpNet::V4(p) = prefix.parse().unwrap() else {
        unreachable!()
    };
    let rd = "65000:9".parse().unwrap();
    let attr = bgp_packet::BgpAttr::new();
    l.vrf
        .vrf
        .handle_import_v4(rd, ImportSource::Vpn, p, attr, 100, &[], false);
    l.announce(&prefix, &own).await;
    let states = |l: &Lab| {
        let rows = l.vrf.vrf.shard.v4.candidates(p).iter();
        rows.map(|r| (r.vrf_imported, r.nexthop_reachable))
            .collect::<Vec<_>>()
    };
    assert_eq!(states(&l), [(true, true), (false, false)]);
    l.route(&prefix, fixed("10.1.1.1")).await;
    assert_eq!(states(&l), [(true, true), (false, true)]);
    l.no_route(&prefix, fixed("10.1.1.1")).await;
    assert_eq!(states(&l), [(true, true), (false, false)]);
}

/// The next hop resolves by a more specific route than the one the CE
/// announces, but the gateway of that one would be reached by the CE's.
/// It is left out as well, and does not come and go.
#[tokio::test]
async fn a_path_that_a_gateway_on_the_way_would_resolve_through() {
    for ([_, ce, eth1, _], near, gw, far, wide) in [
        (V4, "10.0.0.0/24", "10.0.9.9", "10.0.0.0/8", "10.0.0.0/16"),
        (
            V6,
            "2001:db8::/64",
            "2001:db8:0:9::9",
            "2001:db8::/32",
            "2001:db8::/48",
        ),
    ] {
        for bgp in [true, false] {
            let mut l = Lab::new();
            l.route(far, fixed(eth1)).await;
            if bgp {
                l.announce(near, gw).await;
            } else {
                l.route(near, rib_tests::recursive(1, gw)).await;
            }
            l.announce(wide, ce).await;
            let nh = ce.parse().unwrap();
            let reachable = |l: &Lab| l.rib.nht.entries[&(TABLE, nh)].resolution.reachable;
            assert!(reachable(&l), "bgp {bgp}");
            assert_eq!(l.legs(wide), None, "bgp {bgp}");
            assert!(!l.vrf.exported(wide));
            // The PE has a route to the gateway that the CE's does not
            // cover: nothing goes by the CE's now.
            l.route(&host(gw), fixed(eth1)).await;
            assert!(reachable(&l) && l.legs(wide).is_some(), "bgp {bgp}");
            assert!(l.vrf.exported(wide));
            l.no_route(&host(gw), fixed(eth1)).await;
            assert!(reachable(&l), "bgp {bgp}");
            assert_eq!(l.legs(wide), None, "bgp {bgp}");
        }
    }
}

/// The next hop of a path does not resolve: the path is no candidate. It
/// is installed, exported and advertised while there is a route to its next
/// hop, a default route not being one, and another path is taken instead.
#[tokio::test]
async fn a_path_whose_next_hop_does_not_resolve_is_left_out() {
    for ([prefix, ce, eth1, eth2], default) in [(V4, "0.0.0.0/0"), (V6, "::/0")] {
        let lo = &host(ce);
        let mut l = Lab::new();
        let other = l.vrf.peer("10.1.2.1", 65003, |_| {});
        l.route(default, fixed(eth1)).await;
        l.announce(prefix, ce).await;
        let out = |l: &mut Lab| {
            assert_eq!(l.legs(prefix), None);
            assert!(!l.vrf.exported(prefix) && !l.vrf.advertised(prefix, other));
        };
        out(&mut l);
        l.route(lo, fixed(eth1)).await;
        assert_eq!(l.legs(prefix), attached(eth1, 7, ce));
        assert!(l.vrf.exported(prefix) && l.vrf.advertised(prefix, other));
        l.no_route(lo, fixed(eth1)).await;
        out(&mut l);

        // A longer AS path, by a next hop on a link.
        l.vrf.announce(other, prefix, "65003 65010", eth2);
        l.converge().await;
        assert_eq!(l.legs(prefix).unwrap()[0].0.to_string(), eth2);
        assert!(l.vrf.exported(prefix));
        l.route(lo, fixed(eth1)).await;
        assert_eq!(l.legs(prefix), attached(eth1, 7, ce));
        l.no_route(lo, fixed(eth1)).await;
        assert_eq!(l.legs(prefix).unwrap()[0].0.to_string(), eth2);
    }
}

/// Routes of a CE that would resolve through each other, over a shorter
/// route that resolves them all. Those that come in together are all let in
/// first, and none resolves then. They do not come and go for ever, and
/// those that stay resolve.
#[tokio::test(start_paused = true)]
async fn paths_that_resolve_through_each_other_settle() {
    let v4 = |i: usize| (format!("10.{i}.0.0/16"), format!("10.{i}.99.9"));
    let v6 = |i: usize| (format!("2001:db8:a{i}::/48"), format!("2001:db8:a{i}::9"));
    type Path = fn(usize) -> (String, String);
    for (path, shorter, gw) in [
        (v4 as Path, "10.0.0.0/8", "10.1.1.1"),
        (v6 as Path, "2001:db8::/32", "2001:db8:1::1"),
    ] {
        for n in 2..=3 {
            for together in [true, false] {
                let mut l = Lab::new();
                l.route(shorter, fixed(gw)).await;
                for i in 0..n {
                    let nh = path(11 + (i + 1) % n).1;
                    l.vrf.announce(l.ce, &path(11 + i).0, "65002", &nh);
                    if !together {
                        l.converge().await;
                    }
                }
                l.converge().await;
                let mut waits = 0;
                while l.end_wait().await.is_some() {
                    waits += 1;
                    assert!(waits < 20, "{shorter} {n} {together}");
                }
                let mut left = 0;
                for i in 0..n {
                    let nh = path(11 + (i + 1) % n).1.parse().unwrap();
                    if l.legs(&path(11 + i).0).is_some() {
                        assert!(l.rib.nht.entries[&(TABLE, nh)].resolution.reachable);
                        left += 1;
                    }
                }
                assert_eq!(left, n - 1, "{shorter} {n} {together}");
            }
        }
    }
}

/// A path that keeps losing its next hop waits before it is a candidate
/// again, longer each time, if other next hops go by its prefix. One no next
/// hop goes by does not.
#[tokio::test(start_paused = true)]
async fn a_path_others_depend_on_waits_when_it_keeps_losing_its_next_hop() {
    for ([leaf, ce, eth1, _], own, behind, other) in [
        (V4, "10.16.1.0/24", "10.16.1.9", "10.98.0.0/24"),
        (V6, "2001:db8:a1::/48", "2001:db8:a1::9", "2001:db8:98::/48"),
    ] {
        let lo = &host(ce);
        let mut l = Lab::new();
        l.announce(own, ce).await;
        l.announce(leaf, ce).await;
        l.announce(other, behind).await;
        let mut waits = Vec::new();
        for _ in 0..12 {
            l.route(lo, fixed(eth1)).await;
            assert!(l.legs(leaf).is_some(), "{leaf}");
            if l.legs(own).is_none() {
                assert!(!l.vrf.exported(own));
                waits.push(l.end_wait().await.expect("it waits").as_secs());
            }
            assert!(l.legs(own).is_some() && l.vrf.exported(own));
            l.no_route(lo, fixed(eth1)).await;
            assert!(l.legs(leaf).is_none() && l.legs(own).is_none());
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);

        // Nothing for a while: all is forgotten.
        while l.end_wait().await.is_some() {}
        tokio::time::advance(Duration::from_secs(180)).await;
        for _ in 0..3 {
            l.route(lo, fixed(eth1)).await;
            assert!(l.legs(own).is_some());
            l.no_route(lo, fixed(eth1)).await;
        }
    }
}

/// The event loop ends the wait. With the route of the CE in the table, a
/// static route to its next hop goes through that route in place of another
/// way: it is withdrawn, the static route goes the other way, and so on.
#[tokio::test(start_paused = true)]
async fn the_event_loop_ends_a_wait() {
    let mut l = Lab::new();
    l.route("10.17.0.0/16", rib_tests::ospf("10.1.1.1", 20))
        .await;
    l.announce("10.16.1.0/24", "10.17.2.9").await;
    l.route("10.17.0.0/16", rib_tests::recursive(1, "10.16.1.9"))
        .await;
    let waits = |l: &Lab| {
        let nexthops = l.vrf.vrf.local_rib.vrf_nexthops.as_ref().unwrap();
        nexthops.next_wait().is_some()
    };
    assert!(waits(&l) && !l.vrf.exported("10.16.1.0/24"));
    let _ = tokio::time::timeout(Duration::from_secs(3), l.vrf.vrf.event_loop()).await;
    assert!(!waits(&l) && l.vrf.exported("10.16.1.0/24"));
}

/// Every leg of an ECMP route is tracked, and only gateways to resolve are.
#[test]
fn the_gateways_of_an_entry() {
    use crate::bgp::vrf::nht::VrfNexthops;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let rib = RibClient::new(tx, ProtoId::from_raw(0));
    let mut nexthops = VrfNexthops::new(PROTO.to_string(), TABLE);
    let prefix: IpNet = "10.99.0.0/24".parse().unwrap();
    let mut entry = rib_tests::via(RibType::Bgp, 20, &[CE4, "10.0.0.4", "10.0.0.5"], None);
    if let Nexthop::Multi(m) = &mut entry.nexthop {
        // Came with its interface, as an interface neighbor's does.
        m.nexthops[2].ifindex_origin = Some(7);
    }
    let mut sent = || {
        let mut out = Vec::new();
        while let Ok(env) = rx.try_recv() {
            out.push(match env.msg {
                crate::rib::Message::NexthopRegister { nh, vrf_id, proto } => {
                    assert_eq!((vrf_id, proto.as_str()), (TABLE, PROTO));
                    format!("+{nh}")
                }
                crate::rib::Message::NexthopUnregister { nh, vrf_id, proto } => {
                    assert_eq!((vrf_id, proto.as_str()), (TABLE, PROTO));
                    format!("-{nh}")
                }
                _ => panic!("something else was sent"),
            });
        }
        out
    };
    nexthops.installing(&rib, prefix, Some(&entry));
    assert_eq!(sent(), ["+10.0.0.3", "+10.0.0.4"]);
    nexthops.installing(&rib, prefix, Some(&entry));
    assert!(sent().is_empty());
    let one = rib_tests::via(RibType::Bgp, 20, &["10.0.0.4"], None);
    nexthops.installing(&rib, prefix, Some(&one));
    assert_eq!(sent(), ["-10.0.0.3"]);
    nexthops.installing(&rib, prefix, None);
    assert_eq!(sent(), ["-10.0.0.4"]);
}
