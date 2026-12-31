//! A gateway PE's VRF with D-PATH (RFC 10039 §4 and §8): a route gets the
//! domain it leaves, and one that has crossed a domain of the VRF already is
//! kept and not exported.
use bgp_packet::{BgpAttr, DPath, DPathDomain};
use ipnet::IpNet;

use super::super::domains::{DomainId, DomainIds};
use super::ImportSource::{Evpn, Vpn};
use super::gateway_pe_tests::{PREFIXES, Vrf, gateway};
use super::*;

const RD: &str = "65011:1";

fn id(id: &str) -> Option<DomainId> {
    Some(id.parse().unwrap())
}

fn ids() -> DomainIds {
    DomainIds {
        evpn: id("6500:1"),
        vpn: id("6500:2"),
        local: None,
    }
}

/// A route that crossed `domains`, the last one first.
fn crossed(domains: &[(&str, u8)]) -> BgpAttr {
    let mut d_path: Option<DPath> = None;
    for (domain, safi_type) in domains.iter().rev() {
        let DomainId { global, local } = domain.parse().unwrap();
        let domain = DPathDomain {
            global,
            local,
            safi_type: *safi_type,
        };
        match &mut d_path {
            Some(d_path) => d_path.prepend(domain),
            none => *none = Some(DPath::new(domain)),
        }
    }
    BgpAttr {
        d_path,
        ..Default::default()
    }
}

/// The D-PATH of a route in the VPN and in the EVPN table: `-` without one,
/// `None` without a route.
type Tables = [Option<String>; 2];

struct Lab {
    red: Vrf,
    tables: Tables,
}

impl Lab {
    fn new(ids: DomainIds) -> Self {
        let mut red = Vrf::new(gateway());
        red.vrf.domains = ids.domains();
        Self {
            red,
            tables: Default::default(),
        }
    }

    /// The tables after what the VRF has told the default instance since,
    /// and how many messages that took.
    fn told(&mut self) -> usize {
        let mut count = 0;
        while let Ok(msg) = self.red.global.try_recv() {
            let (to, route) = match msg {
                BgpGlobalMsg::Export { to, attr, .. } | BgpGlobalMsg::ExportV6 { to, attr, .. } => {
                    let d_path = attr.d_path.map_or("-".to_string(), |d| d.to_string());
                    (to, Some(d_path))
                }
                BgpGlobalMsg::WithdrawExport { to, .. }
                | BgpGlobalMsg::WithdrawExportV6 { to, .. } => (to, None),
                _ => continue,
            };
            count += 1;
            for (i, named) in [to.vpn(), to.evpn()].into_iter().enumerate() {
                if named {
                    self.tables[i] = route.clone();
                }
            }
        }
        count
    }

    fn exports(&mut self, vpn: Option<&str>, evpn: Option<&str>, when: &str) {
        self.told();
        let want = [vpn, evpn].map(|d_path| d_path.map(String::from));
        assert_eq!(self.tables, want, "{when}");
    }

    /// The best path of `prefix`, which the VRF installs.
    fn has(&self, prefix: &str) -> bool {
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.red.vrf.shard.v4.1.get(&p).is_some(),
            IpNet::V6(p) => self.red.vrf.shard.v6.1.get(&p).is_some(),
        }
    }
}

/// The examples of §4, point 2, and §8.2.
#[tokio::test]
async fn a_route_gets_the_domain_it_came_from() {
    for prefix in PREFIXES {
        for (from, had, want) in [
            (Evpn, vec![], [Some("6500:1:EVPN"), None]),
            (Vpn, vec![], [None, Some("6500:2:IPVPN")]),
            (
                Vpn,
                vec![("6500:3", 70)],
                [None, Some("6500:2:IPVPN 6500:3:EVPN")],
            ),
        ] {
            let mut lab = Lab::new(ids());
            lab.red.import_attr(RD, from, prefix, crossed(&had));
            lab.exports(want[0], want[1], prefix);
        }
    }
}

/// §4, point 4: whichever of the VRF's domains it is, and with whatever SAFI
/// type. The VRF has the route all the same.
#[tokio::test]
async fn a_looped_route_is_kept_and_not_exported() {
    let ids = DomainIds {
        local: id("6500:100"),
        ..ids()
    };
    for prefix in PREFIXES {
        for (looped, domains) in [
            (true, vec![("6500:1", 70)]),
            (true, vec![("6500:3", 70), ("6500:2", 9)]),
            (true, vec![("6500:100", 0)]),
            (false, vec![("6500:3", 70), ("6501:1", 70)]),
        ] {
            for from in [Evpn, Vpn] {
                let mut lab = Lab::new(ids);
                lab.red.import_attr(RD, from, prefix, crossed(&domains));
                lab.told();
                assert!(lab.has(prefix));
                let exported = lab.tables.iter().flatten().count();
                assert_eq!(exported, usize::from(!looped), "{prefix} {domains:?}");
            }
        }
    }
}

/// The fabric's route is preferred to the copy another gateway took to the
/// core. When it goes the copy is in its place, and nothing is exported.
#[tokio::test]
async fn a_gateway_that_loses_the_fabric_has_the_way_through_the_other() {
    for prefix in PREFIXES {
        let mut lab = Lab::new(ids());
        let copy = crossed(&[("6500:1", 70)]);
        lab.red.import_attr("65002:1", Vpn, prefix, copy);
        lab.exports(None, None, "the copy alone");
        lab.red.import_attr(RD, Evpn, prefix, crossed(&[]));
        lab.exports(Some("6500:1:EVPN"), None, "the fabric's route");
        lab.red.withdraw_import(RD, Evpn, prefix);
        lab.exports(None, None, "the copy again");
        assert!(lab.has(prefix));
    }
}

/// A route of the VRF's own is sent with the `local` domain, when there is
/// one. It is what goes out beside a looped best path too, as beside any
/// import that is not exported.
#[tokio::test]
async fn a_route_of_its_own_gets_the_local_domain() {
    let with_local = DomainIds {
        local: id("6500:100"),
        ..ids()
    };
    for prefix in PREFIXES {
        for (ids, want) in [(ids(), "-"), (with_local, "6500:100:LOCAL")] {
            let mut lab = Lab::new(ids);
            lab.red.network(prefix, true);
            lab.exports(Some(want), Some(want), prefix);

            let preferred = BgpAttr {
                local_pref: Some(bgp_packet::LocalPref::new(200)),
                ..crossed(&[("6500:1", 70)])
            };
            lab.red.import_attr(RD, Vpn, prefix, preferred);
            lab.exports(Some(want), Some(want), "beside a looped one");
        }
    }
}

/// A change of the domains reaches the routes there are, both ways.
#[tokio::test]
async fn a_change_reaches_the_routes_held() {
    for prefix in PREFIXES {
        let mut lab = Lab::new(DomainIds::default());
        let had = crossed(&[("6500:3", 70)]);
        lab.red.import_attr(RD, Vpn, prefix, had);
        lab.exports(None, Some("6500:3:EVPN"), "off: as it came");

        let set = |lab: &mut Lab, ids: DomainIds| {
            let msg = BgpVrfMsg::Domains(ids.domains());
            lab.red.vrf.process_global_msg(msg);
        };
        set(&mut lab, ids());
        lab.exports(None, Some("6500:2:IPVPN 6500:3:EVPN"), "on");
        let own = DomainIds {
            evpn: id("6500:3"),
            ..ids()
        };
        set(&mut lab, own);
        lab.exports(None, None, "looped");
        assert!(lab.has(prefix));
        set(&mut lab, DomainIds::default());
        lab.exports(None, Some("6500:3:EVPN"), "off again");
    }
}

/// Both sides have a domain, and not the same.
#[test]
fn both_domains_turn_it_on() {
    let on = ids();
    assert!(on.domains().is_some());
    for off in [
        DomainIds::default(),
        DomainIds { evpn: None, ..on },
        DomainIds { vpn: None, ..on },
        DomainIds { vpn: on.evpn, ..on },
    ] {
        assert_eq!(off.domains(), None, "{off:?}");
    }
    for bad in ["6500", "6500:", ":1", "6500:65536", "4294967296:1", "1:2:3"] {
        assert!(bad.parse::<DomainId>().is_err(), "{bad}");
    }
    let last: DomainId = "4294967295:65535".parse().unwrap();
    assert_eq!(last.to_string(), "4294967295:65535");
}
