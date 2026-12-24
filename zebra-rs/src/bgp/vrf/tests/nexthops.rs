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
    /// How many routes the task sent to the RIB.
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
            if let Ok(env) = self.vrf.rib.try_recv() {
                use crate::rib::Message::*;
                if matches!(
                    env.msg,
                    Ipv4Add { .. } | Ipv4Del { .. } | Ipv6Add { .. } | Ipv6Del { .. }
                ) {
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
/// to the first hop and follows the route to the loopback. The best path
/// stays, and nothing is exported again.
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
                assert_eq!(l.legs(prefix).unwrap()[0].2, None);
                l.route(&host(ce), fixed(eth1)).await;
            }
            assert_eq!(l.legs(prefix), attached(eth1, 7, ce), "first {first}");
            assert!(l.vrf.exported(prefix));
            let exports = l.vrf.export_msgs;

            for (gw, ifindex) in [(eth2, 8), (eth1, 7)] {
                l.route(&host(ce), fixed(gw)).await;
                assert_eq!(l.legs(prefix), attached(gw, ifindex, ce));
            }
            l.no_route(&host(ce), fixed(eth1)).await;
            assert_eq!(l.legs(prefix).unwrap()[0].2, None, "{prefix}");
            assert_eq!(l.legs(prefix).unwrap()[0].0.to_string(), ce);
            l.route(&host(ce), fixed(eth2)).await;
            assert_eq!(l.legs(prefix), attached(eth2, 8, ce));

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
/// it: both that route and one behind the CE follow the IGP. Over a shorter
/// route it takes the place of the one its next hop resolves by. Nothing in
/// a VRF keeps it out, so nothing is attached, but it settles.
#[tokio::test]
async fn a_ce_that_announces_its_own_loopback() {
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

    let mut l = Lab::new();
    l.route("10.0.0.0/24", fixed("10.1.1.1")).await;
    l.announce(&lo, CE4).await;
    l.announce("10.99.0.0/24", CE4).await;
    for prefix in [&lo, "10.99.0.0/24"] {
        assert_eq!(l.legs(prefix).unwrap()[0].2, None, "{prefix}");
    }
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
