//! What a VRF forwards an imported route by is the label and the next hop
//! of the path that is the best one, when several PEs send the prefix with
//! the same RD: a change of another path's next hop does not count, and
//! the loss of one leaves the VRF the paths it still has.

use super::v6_link_local_pin_tests::{RibRx, add_unnumbered_on, bgp};
use super::vrf_rt_change_review_tests::{Rts, VrfRx, add_vrf};
use super::*;
use crate::bgp::nht::NhtDep;
use crate::bgp::peer::PeerType;
use crate::bgp::route::{BgpRib, BgpRibType, MedPolicy};
use crate::bgp::vrf::msg::{BgpVrfMsg, ImportSource};
use crate::bgp::vrf::{BgpGlobalMsg, ExportTo};
use crate::rib::nht::{NexthopResolution, ResolvedNexthop};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, EvpnIpPrefix, EvpnRoute,
    Ipv4Nlri, Ipv6Nlri, Label, MpReachAttr, MpUnreachAttr, MupPrefix, MupSt1Fields, Origin,
    RouteDistinguisher, Safi, UpdatePacket, Vpnv4Nexthop, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nexthop,
    Vpnv6Nlri, Vpnv6Reach,
};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

const V4: &str = "10.1.0.0/24";
const V6: &str = "2001:db8:1::/64";
/// The label a VRF of this PE exports with.
const OWN: u32 = 100;

/// What a VRF has of the RD 65000:1: the label and the neighbor it
/// forwards to, if any, of each route it imported.
type Held = BTreeMap<(ImportSource, String), (u32, Option<IpAddr>)>;

struct Pe {
    peer: usize,
    next_hop: Ipv6Addr,
    /// The neighbor its next hop resolves to.
    via: IpAddr,
    label: u32,
    path: &'static str,
}

struct Lab {
    bgp: Bgp,
    rib: RibRx,
    /// Has the RD 65000:1 itself, as the PEs.
    red: VrfRx,
    /// Has another one.
    blue: VrfRx,
    red_has: Held,
    blue_has: Held,
    /// `a` is the better one.
    a: Pe,
    b: Pe,
}

impl Lab {
    fn new() -> Self {
        let (mut bgp, rib) = bgp();
        let rts = Rts {
            import_v4: &["65000:1"],
            import_v6: &["65000:1"],
            export_v4: &["65000:1"],
            export_v6: &["65000:1"],
            ..Default::default()
        };
        let red = add_vrf(&mut bgp, "red", "65000:1", rts);
        let blue = add_vrf(&mut bgp, "blue", "65000:20", rts);
        let [a, b] = [(0xau16, "65002"), (0xb, "65003 65004")].map(|(n, path)| {
            let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n);
            let peer = add_unnumbered_on(&mut bgp, link_local, n.into());
            let evpn = CapMultiProtocol::new(&Afi::L2vpn, &Safi::Evpn);
            let neighbor = bgp.peers.get_mut_by_idx(peer).unwrap();
            let entry = neighbor.cap_map.entries.entry(evpn).or_default();
            (entry.send, entry.recv) = (true, true);
            Pe {
                peer,
                next_hop: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n),
                via: link_local.into(),
                label: u32::from(n) + 20,
                path,
            }
        });
        Lab {
            bgp,
            rib,
            red,
            blue,
            red_has: Held::new(),
            blue_has: Held::new(),
            a,
            b,
        }
    }

    /// The PE announces both prefixes as VPN routes and as Type-5 routes,
    /// with this route-target.
    fn announce(&mut self, pe: fn(&Lab) -> &Pe, target: &str) {
        self.announce_med(pe, target, None);
    }

    fn announce_med(&mut self, pe: fn(&Lab) -> &Pe, target: &str, med: Option<u32>) {
        let pe = pe(self);
        let (peer, next_hop) = (pe.peer, pe.next_hop);
        let label = Label::new(pe.label, 0, true);
        let rd = rd();
        let mut attr = attr(pe.path, target);
        attr.med = med.map(bgp_packet::Med::new);
        let v4 = Vpnv4Reach {
            snpa: 0,
            nhop: Vpnv4Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: next_hop.into(),
            },
            updates: vec![Vpnv4Nlri {
                label,
                rd,
                nlri: Ipv4Nlri {
                    id: 0,
                    prefix: V4.parse().unwrap(),
                },
            }],
        };
        let v6 = Vpnv6Reach {
            snpa: 0,
            nhop: Vpnv6Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: next_hop,
            },
            updates: vec![Vpnv6Nlri {
                label,
                rd,
                nlri: Ipv6Nlri {
                    id: 0,
                    prefix: V6.parse().unwrap(),
                },
            }],
        };
        let type5 = MpReachAttr::Evpn {
            snpa: 0,
            nhop: next_hop.into(),
            updates: [V4, V6]
                .map(|prefix| {
                    EvpnRoute::Prefix(EvpnIpPrefix {
                        id: 0,
                        rd,
                        esi: [0; 10],
                        ether_tag: 0,
                        prefix: prefix.parse().unwrap(),
                        gw: match prefix {
                            V4 => Ipv4Addr::UNSPECIFIED.into(),
                            _ => Ipv6Addr::UNSPECIFIED.into(),
                        },
                        label: pe.label,
                    })
                })
                .to_vec(),
        };
        // The next hops are in the attribute as the parser puts them there.
        let vpnv4 = BgpNexthop::Vpnv4(v4.nhop.clone());
        for (nexthop, reach) in [
            (Some(vpnv4), MpReachAttr::Vpnv4(v4)),
            (None, MpReachAttr::Vpnv6(v6)),
            (Some(BgpNexthop::Evpn(next_hop.into())), type5),
        ] {
            let mut packet = UpdatePacket::new();
            packet.bgp_attr = Some(BgpAttr {
                nexthop,
                ..attr.clone()
            });
            packet.mp_update = Some(reach);
            self.bgp
                .process_msg(Message::Event(peer, Event::UpdateMsg(packet)));
        }
    }

    /// The next hop of the PE resolves to this neighbor, or to none.
    fn resolve(&mut self, pe: fn(&Lab) -> &Pe, via: Option<IpAddr>) {
        let nh = pe(self).next_hop.into();
        let resolution = NexthopResolution {
            reachable: via.is_some(),
            nexthops: via
                .into_iter()
                .map(|addr| ResolvedNexthop {
                    addr,
                    ifindex: 9,
                    labels: vec![],
                    segs: vec![],
                    seg_encap: None,
                })
                .collect(),
            ..Default::default()
        };
        self.bgp
            .process_rib_msg(crate::rib::api::RibRx::NexthopUpdate {
                vrf_id: 0,
                nh,
                resolution,
            });
    }

    fn up(&mut self, pe: fn(&Lab) -> &Pe) {
        let via = pe(self).via;
        self.resolve(pe, Some(via));
    }

    fn down(&mut self, pe: fn(&Lab) -> &Pe) {
        self.resolve(pe, None);
    }

    /// The VRF exports both prefixes, or withdraws them.
    fn export(&mut self, vrf: &str, attr: Option<BgpAttr>) {
        let (vrf, to) = (|| vrf.to_string(), ExportTo::Vpn);
        let (v4, v6) = (V4.parse().unwrap(), V6.parse().unwrap());
        let msgs = match attr {
            Some(attr) => [
                BgpGlobalMsg::Export {
                    vrf: vrf(),
                    prefix: v4,
                    attr: attr.clone(),
                    label: OWN,
                    to,
                    via_ibgp: false,
                },
                BgpGlobalMsg::ExportV6 {
                    vrf: vrf(),
                    prefix: v6,
                    attr,
                    label: OWN,
                    to,
                    via_ibgp: false,
                },
            ],
            None => [
                BgpGlobalMsg::WithdrawExport {
                    vrf: vrf(),
                    prefix: v4,
                    to,
                },
                BgpGlobalMsg::WithdrawExportV6 {
                    vrf: vrf(),
                    prefix: v6,
                    to,
                },
            ],
        };
        for msg in msgs {
            self.bgp.process_vrf_global_msg(msg);
        }
    }

    /// What red and blue have, after what they were told since.
    fn held(&mut self) -> [Held; 2] {
        follow(&mut self.red, &mut self.red_has);
        follow(&mut self.blue, &mut self.blue_has);
        [self.red_has.clone(), self.blue_has.clone()]
    }

    #[track_caller]
    fn blue_forwards_to(&mut self, pe: Option<fn(&Lab) -> &Pe>) {
        let expected = pe.map(|pe| pe(self)).map(|pe| (pe.label, Some(pe.via)));
        let [_, blue] = self.held();
        assert_eq!(blue, all(expected));
    }
}

fn a(lab: &Lab) -> &Pe {
    &lab.a
}

fn b(lab: &Lab) -> &Pe {
    &lab.b
}

fn rd() -> RouteDistinguisher {
    "65000:1".parse().unwrap()
}

fn attr(path: &str, target: &str) -> BgpAttr {
    tag_attr_with_export_rts(
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            ..Default::default()
        },
        &[target.parse().unwrap()].into(),
    )
}

/// As the VRF does it: one route for a prefix, by the kind it came by.
fn follow(rx: &mut VrfRx, held: &mut Held) {
    while let Ok(msg) = rx.try_recv() {
        let mut import = |source, prefix: IpNet, label, transport: Vec<ResolvedNexthop>| {
            let via = transport.first().map(|nexthop| nexthop.addr);
            held.insert((source, prefix.to_string()), (label, via));
        };
        match msg {
            BgpVrfMsg::ImportV4 {
                source,
                prefix,
                label,
                transport,
                ..
            } => import(source, prefix.into(), label, transport),
            BgpVrfMsg::ImportV6 {
                source,
                prefix,
                label,
                transport,
                ..
            } => import(source, prefix.into(), label, transport),
            BgpVrfMsg::WithdrawImport { source, prefix, .. } => {
                held.remove(&(source, prefix.to_string()));
            }
            BgpVrfMsg::WithdrawImportV6 { source, prefix, .. } => {
                held.remove(&(source, prefix.to_string()));
            }
            _ => {}
        }
    }
}

fn of(source: ImportSource, entry: Option<(u32, Option<IpAddr>)>) -> Held {
    let entry = entry.into_iter();
    entry
        .flat_map(|entry| [V4, V6].map(|prefix| ((source, prefix.to_string()), entry)))
        .collect()
}

/// The same for the VPN routes and the Type-5 routes.
fn all(entry: Option<(u32, Option<IpAddr>)>) -> Held {
    let mut held = of(ImportSource::Vpn, entry);
    held.extend(of(ImportSource::Evpn, entry));
    held
}

/// Two PEs. Whatever happens to the next hop of either, the VRF forwards
/// to the best path that has one, with the label and the neighbor of it.
#[tokio::test]
async fn a_vrf_forwards_to_the_next_hop_of_the_best_path() {
    for a_first in [true, false] {
        let mut lab = Lab::new();
        lab.announce(a, "65000:1");
        lab.announce(b, "65000:1");
        if a_first {
            lab.up(a);
            lab.blue_forwards_to(Some(a));
            lab.up(b);
        } else {
            lab.up(b);
            lab.blue_forwards_to(Some(b));
            lab.up(a);
        }
        lab.blue_forwards_to(Some(a));

        // The backup's way moves, is lost, and is back.
        lab.resolve(b, Some("fe80::bb".parse().unwrap()));
        lab.blue_forwards_to(Some(a));
        lab.down(b);
        lab.blue_forwards_to(Some(a));
        lab.up(b);
        lab.blue_forwards_to(Some(a));

        // The best one's way moves, and is lost: the backup takes over.
        lab.a.via = "fe80::aa".parse().unwrap();
        lab.up(a);
        lab.blue_forwards_to(Some(a));
        lab.down(a);
        lab.blue_forwards_to(Some(b));
        lab.down(b);
        lab.blue_forwards_to(None);
        lab.up(a);
        lab.blue_forwards_to(Some(a));
    }
}

/// The two paths have different route-targets: the VRF that only the lost
/// one is for loses the route, and has it again with the path.
#[tokio::test]
async fn a_vrf_loses_the_route_with_the_path_it_matches() {
    let mut lab = Lab::new();
    lab.announce(a, "65000:1");
    lab.announce(b, "65000:2");
    lab.up(a);
    lab.up(b);
    lab.blue_forwards_to(Some(a));
    lab.down(a);
    lab.blue_forwards_to(None);
    lab.up(a);
    lab.blue_forwards_to(Some(a));
}

/// A VPN route and a Type-5 route that come with another route-target
/// leave the VRF.
#[tokio::test]
async fn a_route_that_changes_its_route_target_leaves_the_vrf() {
    let mut lab = Lab::new();
    lab.announce(a, "65000:1");
    lab.up(a);
    lab.blue_forwards_to(Some(a));
    lab.announce(a, "65000:2");
    lab.blue_forwards_to(None);
}

/// A VRF of this PE has the prefix too, under the same RD. While its own
/// route is the best one it has the path of the other PE to fall back to,
/// never its own; another VRF has the exported route.
#[tokio::test]
async fn a_vrf_keeps_the_path_of_the_other_pe_beside_its_own() {
    for own_first in [true, false] {
        let mut lab = Lab::new();
        let own = attr("", "65000:1");
        if own_first {
            lab.export("red", Some(own.clone()));
        }
        lab.announce(b, "65000:1");
        lab.up(b);
        if !own_first {
            lab.export("red", Some(own.clone()));
        }
        // Received again, with nothing new about its next hop.
        lab.announce(b, "65000:1");
        let to_b = (lab.b.label, Some(lab.b.via));
        let vpn = |held: Held| -> Held {
            let vpn = held.into_iter();
            vpn.filter(|((source, _), _)| *source == ImportSource::Vpn)
                .collect()
        };
        let [red, blue] = lab.held().map(vpn);
        assert_eq!(red, of(ImportSource::Vpn, Some(to_b)), "{own_first}");
        // A route leaked in the PE has no next hop to push a label for.
        assert_eq!(blue, of(ImportSource::Vpn, Some((0, None))));

        lab.down(b);
        let [red, blue] = lab.held().map(vpn);
        assert_eq!(red, Held::new());
        assert_eq!(blue, of(ImportSource::Vpn, Some((0, None))));

        lab.up(b);
        let [red, blue] = lab.held().map(vpn);
        assert_eq!(red, of(ImportSource::Vpn, Some(to_b)));
        assert_eq!(blue, of(ImportSource::Vpn, Some((0, None))));

        // Its own route goes: both VRFs forward to the other PE.
        lab.export("red", None);
        let held = lab.held().map(vpn);
        assert_eq!(held, [(); 2].map(|_| of(ImportSource::Vpn, Some(to_b))));
    }
}

/// A VRF exports a route again with another route-target, which its policy
/// or its CE gave it: a sibling VRF that imported it by the old one loses
/// it.
#[tokio::test]
async fn an_exported_route_that_changes_its_route_target_leaves_the_sibling() {
    let mut lab = Lab::new();
    add_vrf(&mut lab.bgp, "green", "65000:30", Rts::default());
    let leaked = of(ImportSource::Vpn, Some((0, None)));
    lab.export("green", Some(attr("", "65000:1")));
    let [_, blue] = lab.held();
    assert_eq!(blue, leaked);
    lab.export("green", Some(attr("", "65000:2")));
    let [_, blue] = lab.held();
    assert_eq!(blue, Held::new());
    lab.export("green", Some(attr("", "65000:1")));
    let [_, blue] = lab.held();
    assert_eq!(blue, leaked);
}

/// Two PEs send the same MUP segment route, or session route, and both
/// next hops are tracked. What the next hop of the one that is not the
/// best resolves to is not what the VRF forwards the best one by.
#[tokio::test]
async fn a_mup_route_goes_with_the_next_hop_of_the_best_path() {
    let segment = MupPrefix::Dsd {
        address: "10.9.0.1".parse().unwrap(),
    };
    let session = MupPrefix::T1st {
        prefix: "10.8.0.1/32".parse().unwrap(),
    };
    let mut lab = Lab::new();
    let red = lab.bgp.rib_known_vrfs.get_mut("red").unwrap();
    red.mup_import_rts.insert(rd());
    let deps: [fn(RouteDistinguisher, MupPrefix) -> NhtDep; 2] = [NhtDep::Mup, NhtDep::MupEndpoint];
    for (prefix, dep) in [segment, session].into_iter().zip(deps) {
        for pe in [&lab.a, &lab.b] {
            let attr = BgpAttr {
                nexthop: Some(BgpNexthop::Ipv6(pe.next_hop)),
                ..attr(pe.path, "65000:1")
            };
            let mut rib = BgpRib::new(
                pe.peer,
                Ipv4Addr::new(10, 0, 0, 2),
                BgpRibType::EBGP,
                0,
                0,
                &attr,
                None,
                None,
                false,
            );
            rib.mup_st1 = Some(MupSt1Fields {
                teid: 1,
                qfi: 0,
                endpoint: pe.next_hop.into(),
                source: None,
            });
            lab.bgp.local_rib.update_mup(rd(), prefix.clone(), rib);
            let dep = dep(rd(), prefix.clone());
            lab.bgp.nexthop_cache.track(0, pe.next_hop.into(), dep);
        }
    }
    let via = |lab: &mut Lab| {
        let mut via = Vec::new();
        while let Ok(msg) = lab.red.try_recv() {
            if let BgpVrfMsg::MupUpdate {
                transport,
                endpoint_transport,
                ..
            } = msg
            {
                let both = transport.iter().chain(&endpoint_transport);
                via.push(both.map(|nexthop| nexthop.addr).collect::<Vec<_>>());
            }
        }
        via
    };
    let to_a = vec![vec![lab.a.via]; 2];
    lab.up(a);
    assert_eq!(via(&mut lab), to_a);
    lab.up(b);
    lab.resolve(b, Some("fe80::bb".parse().unwrap()));
    lab.down(b);
    assert_eq!(via(&mut lab), [] as [Vec<IpAddr>; 0]);
    lab.down(a);
    assert_eq!(via(&mut lab), [vec![], vec![]] as [Vec<IpAddr>; 2]);
}

/// A VRF with another import policy for the routes of one table asks for
/// those, and is sent no other ones. A sibling is told nothing.
#[tokio::test]
async fn a_vrf_is_sent_the_routes_of_one_table_once_more() {
    use crate::bgp::vrf::VrfPolicyTable;
    let mut lab = Lab::new();
    lab.announce(a, "65000:1");
    lab.up(a);
    let [red, blue] = lab.held();
    assert_eq!((red.len(), blue.len()), (4, 4));
    for (table, expected) in [
        (VrfPolicyTable::Ipv4, vec![(ImportSource::Vpn, V4)]),
        (VrfPolicyTable::Ipv6, vec![(ImportSource::Vpn, V6)]),
        (
            VrfPolicyTable::Evpn,
            vec![(ImportSource::Evpn, V4), (ImportSource::Evpn, V6)],
        ),
    ] {
        (lab.red_has, lab.blue_has) = (Held::new(), Held::new());
        lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
            vrf: "blue".to_string(),
            table,
        });
        let [red, sent] = lab.held();
        assert!(red.is_empty(), "{table:?}");
        let expected: Held = expected
            .into_iter()
            .map(|(source, prefix)| (source, prefix.to_string()))
            .map(|key| (key.clone(), blue[&key]))
            .collect();
        assert_eq!(sent, expected, "{table:?}");
    }
}

/// While the VRF's own route is the best one under the RD it shares with
/// the other PE, it has that PE's path beside it. That path is sent once
/// more as well when the VRF has another import policy, which may deny it,
/// and it goes when the VRF does not import its route-target any more.
#[tokio::test]
async fn the_path_beside_the_vrfs_own_is_sent_once_more() {
    use crate::bgp::vrf::VrfPolicyTable;
    let mut lab = Lab::new();
    let own = attr("", "65000:1");
    lab.export("red", Some(own.clone()));
    // Its Type-5 routes are the best ones too.
    for prefix in [V4, V6] {
        let prefix = bgp_packet::EvpnPrefix::IpPrefix {
            eth_tag: 0,
            prefix: prefix.parse().unwrap(),
        };
        let mut own = own.clone();
        own.nexthop = Some(BgpNexthop::Evpn("2001:db8::ff".parse().unwrap()));
        let rib = BgpRib::new(
            crate::bgp::route::ORIGINATED_PEER,
            Ipv4Addr::UNSPECIFIED,
            BgpRibType::Originated,
            0,
            32768,
            &own,
            None,
            None,
            false,
        );
        lab.bgp.local_rib.update_evpn(rd(), prefix, rib);
    }
    lab.announce(b, "65000:1");
    lab.up(b);
    let to_b = Some((lab.b.label, Some(lab.b.via)));
    let [red, _] = lab.held();
    assert_eq!(red, all(to_b));

    for (table, source, prefixes) in [
        (VrfPolicyTable::Ipv4, ImportSource::Vpn, vec![V4]),
        (VrfPolicyTable::Ipv6, ImportSource::Vpn, vec![V6]),
        (VrfPolicyTable::Evpn, ImportSource::Evpn, vec![V4, V6]),
    ] {
        lab.red_has = Held::new();
        lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
            vrf: "red".to_string(),
            table,
        });
        let [sent, _] = lab.held();
        let mut expected = of(source, to_b);
        expected.retain(|(_, prefix), _| prefixes.contains(&prefix.as_str()));
        assert_eq!(sent, expected, "{table:?}");
    }

    lab.red_has = all(to_b);
    let export: std::collections::BTreeSet<_> = ["65000:1".parse().unwrap()].into();
    lab.bgp
        .process_rib_msg(crate::rib::api::RibRx::VrfRouteTargets {
            name: "red".to_string(),
            ipv4_import_rts: Default::default(),
            ipv4_export_rts: export.clone(),
            ipv6_import_rts: Default::default(),
            ipv6_export_rts: export,
            mup_import_rts: Default::default(),
            mup_export_rts: Default::default(),
            evpn_import_rts: Default::default(),
            evpn_export_rts: Default::default(),
        });
    let [red, _] = lab.held();
    assert_eq!(red, Held::new());
}

/// A Type-5 route is no route of the VRF while its next hop does not
/// resolve, as a VPN route is not: not when it is received, received again,
/// or sent once more for an import policy, route target or VRF that is new.
#[tokio::test]
async fn a_type5_without_a_next_hop_is_not_imported() {
    use crate::bgp::vrf::VrfPolicyTable;
    let again = |lab: &mut Lab| {
        lab.announce(a, "65000:1");
        lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
            vrf: "blue".to_string(),
            table: VrfPolicyTable::Evpn,
        });
        lab.bgp.reimport_vrf("blue");
    };
    let mut lab = Lab::new();
    lab.announce(a, "65000:1");
    lab.blue_forwards_to(None);
    again(&mut lab);
    lab.blue_forwards_to(None);
    lab.up(a);
    lab.blue_forwards_to(Some(a));
    again(&mut lab);
    lab.blue_forwards_to(Some(a));
    lab.down(a);
    lab.blue_forwards_to(None);
    again(&mut lab);
    lab.blue_forwards_to(None);
    lab.up(a);
    lab.blue_forwards_to(Some(a));
}

/// A sibling's export remains the ordinary VPN import, but the best
/// received path under the same RD is eligible for a local subscriber.
#[tokio::test]
async fn sibling_and_remote_sharing_an_rd_keep_independent_forwarding() {
    use crate::bgp::vrf::{VrfPolicyTable, inst::tests::export_test_vrf, local::Family};
    let mut lab = Lab::new();
    // Exclude the lab’s separate EVPN copy to isolate the VPN RD collision.
    lab.bgp
        .rib_known_vrfs
        .get_mut("blue")
        .unwrap()
        .evpn_import_rts
        .insert("65000:99".parse().unwrap());
    let (mut blue, mut rx) = export_test_vrf("blue", 20);
    for family in [Family::V4, Family::V6] {
        blue.process_global_msg(BgpVrfMsg::LocalWatch {
            family,
            generation: Some(1),
        });
    }
    let mut check = |lab: &mut Lab, expected: Option<IpAddr>, sibling: bool| {
        while let Ok(msg) = lab.blue.try_recv() {
            blue.process_global_msg(msg);
        }
        blue.publish_local_changes();
        let mut count = 0;
        while let Ok(msg) = rx.try_recv() {
            if let BgpGlobalMsg::Local(update) = msg {
                assert_eq!(update.path.map(|path| path.transport[0].addr), expected);
                count += 1;
            }
        }
        assert_eq!(count, 2);
        for paths in [
            blue.shard.v4.candidates(V4.parse().unwrap()),
            blue.shard.v6.candidates(V6.parse().unwrap()),
        ] {
            if !sibling {
                assert!(paths.is_empty());
                continue;
            }
            assert_eq!(
                paths.len(),
                1,
                "only the sibling enters the ordinary VRF table"
            );
            assert!(paths[0].label.is_none());
        }
    };
    let via = lab.b.via;
    lab.announce(b, "65000:1");
    lab.up(b);
    lab.export("red", Some(attr("", "65000:1")));
    check(&mut lab, Some(via), true);
    for table in [VrfPolicyTable::Ipv4, VrfPolicyTable::Ipv6] {
        lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
            vrf: "blue".into(),
            table,
        });
    }
    check(&mut lab, Some(via), true);
    lab.down(b);
    check(&mut lab, None, true);
    lab.up(b);
    check(&mut lab, Some(via), true);
    lab.announce(b, "65000:9");
    check(&mut lab, None, true);

    let targets = |rts| Rts {
        import_v4: rts,
        import_v6: rts,
        export_v4: &["65000:1"],
        export_v6: &["65000:1"],
        import_evpn: &["65000:99"],
    };
    use super::vrf_rt_change_review_tests::set_rts;
    // Only the remote route matches. It is eligible for publication,
    // but must never appear as an ordinary import while red wins.
    set_rts(&mut lab.bgp, "blue", targets(&["65000:9"]));
    check(&mut lab, Some(via), false);
    for table in [VrfPolicyTable::Ipv4, VrfPolicyTable::Ipv6] {
        lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
            vrf: "blue".into(),
            table,
        });
    }
    check(&mut lab, Some(via), false);
    lab.down(b);
    check(&mut lab, None, false);
    lab.up(b);
    check(&mut lab, Some(via), false);
    // Retagging the sibling adds and removes only the ordinary row.
    for (rt, sibling) in [("65000:9", true), ("65000:1", false)] {
        let export = [rt];
        set_rts(
            &mut lab.bgp,
            "red",
            Rts {
                import_v4: &["65000:1"],
                import_v6: &["65000:1"],
                export_v4: &export,
                export_v6: &export,
                ..Default::default()
            },
        );
        check(&mut lab, Some(via), sibling);
    }
    set_rts(&mut lab.bgp, "blue", targets(&[]));
    check(&mut lab, None, false);
}

#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_reselects_only_changed_received_vpn_paths() {
    let _restore = Restore(MedPolicy::current());
    MedPolicy::default().install();
    let mut lab = Lab::new();
    for known in lab.bgp.rib_known_vrfs.values_mut() {
        known.evpn_import_rts.insert("65000:99".parse().unwrap());
    }
    lab.b.path = "65003";
    lab.announce_med(a, "65000:1", Some(100));
    lab.announce_med(b, "65000:1", Some(10));
    lab.up(a);
    lab.up(b);
    lab.export("red", Some(attr("", "65000:1")));
    let vpn = |pe: &Pe| of(ImportSource::Vpn, Some((pe.label, Some(pe.via))));
    assert_eq!(lab.held()[0], vpn(&lab.a));
    MedPolicy {
        always_compare: true,
        missing_as_worst: false,
    }
    .install();
    lab.bgp.bestpath_recompute_all();
    assert_eq!(lab.held()[0], vpn(&lab.b));
    MedPolicy {
        always_compare: true,
        missing_as_worst: true,
    }
    .install();
    lab.bgp.bestpath_recompute_all();
    for rx in [&mut lab.red, &mut lab.blue] {
        assert!(matches!(rx.try_recv(), Ok(BgpVrfMsg::ReselectMed(_))));
        assert!(rx.try_recv().is_err(), "unchanged VPN selection replayed");
    }
}

/// Whether an iBGP peer sent the VPN routes the VRF was told of since.
fn via_ibgp(rx: &mut VrfRx) -> Vec<bool> {
    let mut told = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            BgpVrfMsg::ImportV4 {
                source, via_ibgp, ..
            }
            | BgpVrfMsg::ImportV6 {
                source, via_ibgp, ..
            } if source == ImportSource::Vpn => told.push(via_ibgp),
            _ => {}
        }
    }
    told
}

/// A VRF is told with each VPN route whether an iBGP peer sent it: when the
/// route arrives, when it is sent once more, and when it comes by way of
/// another VRF of this router.
#[tokio::test]
async fn a_vrf_knows_the_routes_an_ibgp_peer_sent() {
    for peer_type in [PeerType::IBGP, PeerType::EBGP] {
        let ibgp = peer_type == PeerType::IBGP;
        let mut lab = Lab::new();
        let peer = lab.a.peer;
        lab.bgp.peers.get_mut_by_idx(peer).unwrap().peer_type = peer_type;
        lab.announce(a, "65000:1");
        lab.up(a);
        assert_eq!(via_ibgp(&mut lab.blue), [ibgp; 2]);

        for table in [
            crate::bgp::vrf::VrfPolicyTable::Ipv4,
            crate::bgp::vrf::VrfPolicyTable::Ipv6,
        ] {
            lab.bgp.process_vrf_global_msg(BgpGlobalMsg::Reimport {
                vrf: "blue".into(),
                table,
            });
        }
        assert_eq!(via_ibgp(&mut lab.blue), [ibgp; 2], "once more");
    }

    for ibgp in [true, false] {
        let mut lab = Lab::new();
        let attr = attr("65002", "65000:1");
        for msg in [
            BgpGlobalMsg::Export {
                vrf: "red".into(),
                prefix: V4.parse().unwrap(),
                attr: attr.clone(),
                label: OWN,
                to: ExportTo::Vpn,
                via_ibgp: ibgp,
            },
            BgpGlobalMsg::ExportV6 {
                vrf: "red".into(),
                prefix: V6.parse().unwrap(),
                attr,
                label: OWN,
                to: ExportTo::Vpn,
                via_ibgp: ibgp,
            },
        ] {
            lab.bgp.process_vrf_global_msg(msg);
        }
        assert_eq!(via_ibgp(&mut lab.blue), [ibgp; 2], "by way of red");
    }
}

/// The MED of the VPN routes of `rd` that `peer` has been sent, IPv4 and IPv6.
fn sent(lab: &Lab, peer: usize, rd: &str) -> [Option<u32>; 2] {
    sent_in(lab, ExportTo::Vpn, peer, rd)
}

/// [`sent`], in the VPN tables or the EVPN table.
fn sent_in(lab: &Lab, table: ExportTo, peer: usize, rd: &str) -> [Option<u32>; 2] {
    let rd = rd.parse().unwrap();
    let out = &lab.bgp.peers.get_by_idx(peer).unwrap().adj_out;
    let med = |rows: Option<&Vec<BgpRib>>| {
        let row = rows?.first()?;
        Some(row.attr.med.as_ref().map_or(0, |med| med.med))
    };
    if table.evpn() {
        let rows = out.evpn.get(&rd);
        return [V4, V6].map(|prefix| {
            let prefix = prefix.parse().unwrap();
            let type5 = bgp_packet::EvpnPrefix::IpPrefix { eth_tag: 0, prefix };
            med(rows.and_then(|t| t.0.get(&type5)))
        });
    }
    [
        med(out
            .v4vpn
            .get(&rd)
            .and_then(|t| t.0.get(&V4.parse().unwrap()))),
        med(out
            .v6vpn
            .get(&rd)
            .and_then(|t| t.0.get(&V6.parse().unwrap()))),
    ]
}

/// A lab whose peer `a` is of the type `from`, a route-reflector client or
/// not, and whose peer `b` is of the type `to`.
fn lab_between(from: PeerType, client: bool, to: PeerType) -> Lab {
    let mut lab = Lab::new();
    let bgp = &mut lab.bgp;
    for (ident, peer_type, client) in [(lab.a.peer, from, client), (lab.b.peer, to, false)] {
        crate::bgp::update_group::detach(&mut bgp.update_groups, &mut bgp.peers, ident);
        let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
        peer.peer_type = peer_type;
        peer.reflector_client = client;
        // The PE's VPNv4 next hop is an IPv6 address.
        let value = bgp_packet::ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6);
        let enhe = bgp_packet::CapExtendedNextHop::new(vec![value]);
        peer.cap_send.extended_nexthop = Some(enhe.clone());
        peer.cap_recv.extended_nexthop = Some(enhe);
        bgp.peers.membership_enroll(ident);
        let router_id = bgp.router_id;
        crate::bgp::update_group::attach(
            &mut bgp.update_groups,
            &mut bgp.peers,
            ident,
            router_id,
            false,
        );
    }
    lab
}

/// A route that an `inter-as-hybrid` VRF imports goes by itself from one
/// iBGP peer to another, by the rules for route reflection, and in all other
/// cases not: there the VRF's own route goes.
#[tokio::test]
async fn a_route_a_hybrid_vrf_imports_is_reflected() {
    use PeerType::{EBGP, IBGP};
    for hybrid in [false, true] {
        for (from, client, to, expected) in [
            (IBGP, true, IBGP, true),
            (IBGP, false, IBGP, false),
            (IBGP, true, EBGP, !hybrid),
            (EBGP, false, IBGP, !hybrid),
            (EBGP, false, EBGP, !hybrid),
        ] {
            let mut lab = lab_between(from, client, to);
            lab.bgp.vrf_registry.remove("red");
            lab.bgp.rib_known_vrfs.remove("red");
            let blue = lab.bgp.rib_known_vrfs.get_mut("blue").unwrap();
            blue.inter_as_hybrid = hybrid;
            lab.announce_med(a, "65000:1", Some(70));
            lab.up(a);
            assert_eq!(
                sent(&lab, lab.b.peer, "65000:1"),
                [expected.then_some(70); 2],
                "hybrid {hybrid}: {from:?} (client: {client}) to {to:?}"
            );
        }
    }
}

/// The VRF has the RD of the PE, and its route is the best one there. An
/// iBGP peer is sent the PE's all the same: when it comes, when the peer
/// does, and when the outbound policy changes. It follows the PE's changes.
#[tokio::test]
async fn a_route_is_reflected_from_under_the_hybrid_vrfs_own() {
    use PeerType::{EBGP, IBGP};
    let tables = [ExportTo::Vpn, ExportTo::Evpn];
    for (table, to) in tables.into_iter().flat_map(|t| [(t, IBGP), (t, EBGP)]) {
        let sent = |lab: &Lab, peer, rd| sent_in(lab, table, peer, rd);
        let what = format!("{table:?} {to:?}");
        let ibgp = to == IBGP;
        let mut lab = lab_between(IBGP, true, to);
        let b_peer = lab.b.peer;
        // The VRF's VPNv6 route leaves with our IPv6 address as next hop.
        let peer = lab.bgp.peers.get_mut_by_idx(b_peer).unwrap();
        peer.param.local_addr = Some("[2001:db8::9]:179".parse().unwrap());
        let red = lab.bgp.rib_known_vrfs.get_mut("red").unwrap();
        red.inter_as_hybrid = true;
        let red = lab.bgp.vrfs.entry("red".to_string()).or_default();
        red.rd = Some(rd());
        (red.evpn_advertise_v4, red.evpn_advertise_v6) = (true, true);
        lab.announce_med(a, "65000:1", Some(70));
        lab.up(a);
        for prefix in [V4, V6] {
            let mut attr = attr("65002", "65000:1");
            attr.med = Some(bgp_packet::Med::new(5));
            let (vrf, label, to, via_ibgp) = ("red".to_string(), OWN, table, true);
            lab.bgp
                .process_vrf_global_msg(match prefix.parse().unwrap() {
                    IpNet::V4(prefix) => BgpGlobalMsg::Export {
                        vrf,
                        prefix,
                        attr,
                        label,
                        to,
                        via_ibgp,
                    },
                    IpNet::V6(prefix) => BgpGlobalMsg::ExportV6 {
                        vrf,
                        prefix,
                        attr,
                        label,
                        to,
                        via_ibgp,
                    },
                });
        }
        let row = |med| [Some(if ibgp { med } else { 5 }); 2];
        assert_eq!(sent(&lab, b_peer, "65000:1"), row(70), "{what}: export");

        crate::bgp::peer::apply_soft_out_peer(&mut lab.bgp, b_peer);
        assert_eq!(sent(&lab, b_peer, "65000:1"), row(70), "{what}: soft out");

        lab.bgp.peers.get_mut_by_idx(b_peer).unwrap().adj_out = crate::bgp::adj_rib::AdjRib::new();
        assert_eq!(sent(&lab, b_peer, "65000:1"), [None; 2]);
        super::v6_link_local_pin_tests::with_top(&mut lab.bgp, |top, peers, _| {
            let peer = peers.get_mut_by_idx(b_peer).unwrap();
            crate::bgp::route::route_sync_vpnv4(peer, top);
            crate::bgp::route::route_sync_vpnv6(peer, top);
            crate::bgp::route::route_sync_evpn(peer, top);
        });
        assert_eq!(sent(&lab, b_peer, "65000:1"), row(70), "{what}: session");

        lab.announce_med(a, "65000:1", Some(80));
        assert_eq!(sent(&lab, b_peer, "65000:1"), row(80), "{what}: change");
    }
}

/// A lab whose router hands out transit labels, from 1000, and has the RD of
/// the PE in VRF red.
fn transit_lab() -> Lab {
    let mut lab = Lab::new();
    lab.bgp.shard.labels = crate::bgp::shard::ShardLabelPool::with_test_space(1000);
    let peer = lab.bgp.peers.get_mut_by_idx(lab.b.peer).unwrap();
    for afi in [Afi::Ip, Afi::Ip6] {
        peer.config.mp.set(AfiSafi::new(afi, Safi::MplsVpn), true);
    }
    lab
}

/// The PE takes both VPN routes back.
fn withdraw(lab: &mut Lab, pe: fn(&Lab) -> &Pe) {
    let (peer, label, rd) = (pe(lab).peer, Label::default(), rd());
    let v4 = MpUnreachAttr::Vpnv4(vec![Vpnv4Nlri {
        label,
        rd,
        nlri: Ipv4Nlri {
            id: 0,
            prefix: V4.parse().unwrap(),
        },
    }]);
    let v6 = MpUnreachAttr::Vpnv6(vec![Vpnv6Nlri {
        label,
        rd,
        nlri: Ipv6Nlri {
            id: 0,
            prefix: V6.parse().unwrap(),
        },
    }]);
    for unreach in [v4, v6] {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(unreach);
        lab.bgp
            .process_msg(Message::Event(peer, Event::UpdateMsg(packet)));
    }
}

/// The swap entries there are after what the RIB was told: by our label, the
/// label they swap to and the neighbor.
#[derive(Default)]
struct Swaps(BTreeMap<u32, (Vec<u32>, IpAddr)>);

impl Swaps {
    /// Both prefixes' entries lead to what `pe` announced, or none is there.
    #[track_caller]
    fn lead_to(&mut self, lab: &mut Lab, pe: Option<fn(&Lab) -> &Pe>, what: &str) {
        while let Ok(inbound) = lab.rib.try_recv() {
            match inbound.msg {
                crate::rib::Message::IlmAdd { label, ilm } => {
                    let crate::rib::Nexthop::Uni(uni) = ilm.nexthop else {
                        panic!("{what}: one next hop expected");
                    };
                    self.0.insert(label, (uni.mpls_label, uni.addr));
                }
                crate::rib::Message::IlmDel { label, .. } => {
                    self.0.remove(&label);
                }
                _ => {}
            }
        }
        let entry = pe.map(|pe| pe(lab)).map(|pe| (vec![pe.label], pe.via));
        let have: Vec<_> = self.0.values().cloned().collect();
        let expected: Vec<_> = entry.into_iter().flat_map(|e| [e.clone(), e]).collect();
        assert_eq!(have, expected, "{what}");
    }
}

/// The route of a VRF with the RD of the PE is selected over the PE's. The
/// swap entry of our transit label follows the PE's all the same, as a
/// neighbor can have that one from us.
#[tokio::test]
async fn a_swap_entry_follows_a_received_path_under_our_own() {
    for own_first in [false, true] {
        let mut lab = transit_lab();
        lab.bgp.reconcile_transit_labels(false);
        let mut swaps = Swaps::default();
        let own = || Some(attr("65009", "65000:1"));
        if own_first {
            lab.export("red", own());
        }
        lab.announce(a, "65000:1");
        lab.up(a);
        lab.export("red", own());
        swaps.lead_to(&mut lab, Some(a), "announced");

        lab.a.label = 77;
        lab.announce(a, "65000:1");
        swaps.lead_to(&mut lab, Some(a), "the PE's label changes");

        lab.a.via = "fe80::77".parse().unwrap();
        lab.up(a);
        swaps.lead_to(&mut lab, Some(a), "the path to the PE changes");

        lab.down(a);
        swaps.lead_to(&mut lab, None, "the PE is unreachable");
        lab.up(a);
        swaps.lead_to(&mut lab, Some(a), "the PE is reachable again");

        // The other PE's path takes over, and is the last to go.
        lab.announce(b, "65000:1");
        lab.up(b);
        swaps.lead_to(&mut lab, Some(a), "a second PE");
        withdraw(&mut lab, a);
        swaps.lead_to(&mut lab, Some(b), "the first PE withdraws");
        withdraw(&mut lab, b);
        swaps.lead_to(&mut lab, None, "the second PE withdraws");
        let labels = &mut lab.bgp.shard.labels;
        assert_eq!(labels.free_vpn_v4(rd(), V4.parse().unwrap()), None);
        assert_eq!(labels.free_vpn_v6(rd(), V6.parse().unwrap()), None);
    }
}

/// The router becomes a transit once the routes are there: the received path
/// under our own gets its label together with the swap entry.
#[tokio::test]
async fn a_received_path_under_our_own_gets_label_and_swap_entry() {
    let mut lab = transit_lab();
    let mut swaps = Swaps::default();
    lab.announce(a, "65000:1");
    lab.up(a);
    lab.export("red", Some(attr("65009", "65000:1")));
    swaps.lead_to(&mut lab, None, "no transit");
    lab.bgp.reconcile_transit_labels(false);
    swaps.lead_to(&mut lab, Some(a), "transit");
}

/// Red exports both prefixes to `to` with MED 5, or withdraws them (`None`).
fn red_exports(lab: &mut Lab, to: ExportTo, via_ibgp: Option<bool>) {
    let (v4, v6) = (V4.parse().unwrap(), V6.parse().unwrap());
    let (vrf, label) = (|| "red".to_string(), OWN);
    let mut attr = attr("65002", "65000:1");
    attr.med = Some(bgp_packet::Med::new(5));
    let msgs = match via_ibgp {
        Some(via_ibgp) => [
            BgpGlobalMsg::Export {
                vrf: vrf(),
                prefix: v4,
                attr: attr.clone(),
                label,
                to,
                via_ibgp,
            },
            BgpGlobalMsg::ExportV6 {
                vrf: vrf(),
                prefix: v6,
                attr,
                label,
                to,
                via_ibgp,
            },
        ],
        None => [
            BgpGlobalMsg::WithdrawExport {
                vrf: vrf(),
                prefix: v4,
                to,
            },
            BgpGlobalMsg::WithdrawExportV6 {
                vrf: vrf(),
                prefix: v6,
                to,
            },
        ],
    };
    for msg in msgs {
        lab.bgp.process_vrf_global_msg(msg);
    }
}

/// Two PEs, `a` and `b`, and the `inter-as-hybrid` VRF red have one RD. The
/// route of red is the best one. Returns an iBGP and an eBGP peer as well.
fn two_pes_under_the_hybrid_vrfs_own(
    table: ExportTo,
    path_b: &'static str,
    meds: [Option<u32>; 2],
) -> (Lab, [usize; 2]) {
    let mut lab = lab_between(PeerType::IBGP, true, PeerType::IBGP);
    lab.b.path = path_b;
    lab.bgp
        .rib_known_vrfs
        .get_mut("red")
        .unwrap()
        .inter_as_hybrid = true;
    let red = lab.bgp.vrfs.entry("red".to_string()).or_default();
    red.rd = Some(rd());
    (red.evpn_advertise_v4, red.evpn_advertise_v6) = (true, true);
    let like = lab.b.peer;
    lab.bgp.peers.get_mut_by_idx(like).unwrap().reflector_client = true;
    let others = [(0xc, PeerType::IBGP), (0xd, PeerType::EBGP)].map(|(n, peer_type)| {
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n);
        let ident = add_unnumbered_on(&mut lab.bgp, link_local, n.into());
        let like = lab.bgp.peers.get_by_idx(like).unwrap();
        let (caps, enhe) = (like.cap_map.clone(), like.cap_send.extended_nexthop.clone());
        let peer = lab.bgp.peers.get_mut_by_idx(ident).unwrap();
        peer.peer_type = peer_type;
        peer.cap_map = caps;
        peer.cap_send.extended_nexthop = enhe.clone();
        peer.cap_recv.extended_nexthop = enhe;
        // The VRF's VPNv6 route leaves with our IPv6 address as next hop.
        peer.param.local_addr = Some("[2001:db8::9]:179".parse().unwrap());
        lab.bgp.peers.membership_enroll(ident);
        let router_id = lab.bgp.router_id;
        let bgp = &mut lab.bgp;
        crate::bgp::update_group::attach(
            &mut bgp.update_groups,
            &mut bgp.peers,
            ident,
            router_id,
            false,
        );
        ident
    });
    lab.announce_med(a, "65000:1", meds[0]);
    lab.announce_med(b, "65000:1", meds[1]);
    lab.up(a);
    lab.up(b);
    red_exports(&mut lab, table, Some(true));
    (lab, others)
}

/// Sets the process-wide MED policy back in the end.
struct Restore(MedPolicy);

impl Drop for Restore {
    fn drop(&mut self) {
        self.0.install();
    }
}

const ALWAYS_COMPARE: MedPolicy = MedPolicy {
    always_compare: true,
    missing_as_worst: false,
};
const MISSING_AS_WORST: MedPolicy = MedPolicy {
    always_compare: false,
    missing_as_worst: true,
};

/// A MED policy can move the path behind a route that stays the best one:
/// that is for the iBGP peers, which are not sent the best one.
#[tokio::test]
async fn a_med_policy_moves_the_path_beside_the_hybrid_vrfs_own() {
    let default = MedPolicy::default();
    for (path_b, meds, moved_by, not_by) in [
        (
            "65003",
            [Some(80), Some(70)],
            ALWAYS_COMPARE,
            MISSING_AS_WORST,
        ),
        ("65002", [None, Some(70)], MISSING_AS_WORST, ALWAYS_COMPARE),
    ] {
        let (lab, _) = two_pes_under_the_hybrid_vrfs_own(ExportTo::Both, path_b, meds);
        let changes = |med| {
            let shard = &lab.bgp.shard;
            let v4 = shard.v4vpn[&rd()].beside_changes(V4.parse().unwrap(), default, med);
            let v6 = shard.v6vpn[&rd()].beside_changes(V6.parse().unwrap(), default, med);
            assert_eq!(v4, v6);
            for prefix in [V4, V6] {
                let prefix = prefix.parse().unwrap();
                let type5 = bgp_packet::EvpnPrefix::IpPrefix { eth_tag: 0, prefix };
                let table = &lab.bgp.local_rib.evpn[&rd()];
                assert_eq!(v4, table.beside_changes(&type5, default, med));
            }
            v4
        };
        assert_eq!(changes(moved_by), [PeerType::IBGP]);
        assert_eq!(changes(not_by), []);
        assert_eq!(changes(default), []);
    }
}

/// The iBGP peers are sent the path that a new MED policy puts behind the
/// VRF's route. The eBGP peers have that route already and are sent nothing.
#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_sends_ibgp_peers_the_path_beside_the_hybrid_vrfs_own() {
    let _restore = Restore(MedPolicy::current());
    let cases = [
        (ALWAYS_COMPARE, "65003", [Some(80), Some(70)]),
        (MISSING_AS_WORST, "65002", [None, Some(70)]),
    ];
    let tables = [ExportTo::Vpn, ExportTo::Evpn];
    for (table, (policy, path_b, meds)) in tables
        .into_iter()
        .flat_map(|table| cases.map(|case| (table, case)))
    {
        MedPolicy::default().install();
        let (mut lab, [ibgp, ebgp]) = two_pes_under_the_hybrid_vrfs_own(table, path_b, meds);
        let have = |lab: &Lab, med| {
            assert_eq!(
                sent_in(lab, table, ibgp, "65000:1"),
                [Some(med); 2],
                "{table:?} {policy:?}"
            );
            assert_eq!(
                sent_in(lab, table, ebgp, "65000:1"),
                [Some(5); 2],
                "{table:?} {policy:?}"
            );
        };
        let first = meds[0].unwrap_or(0);
        have(&lab, first);
        // What is to be sent still: nothing from before.
        for (policy, med) in [(policy, 70), (policy, 70), (MedPolicy::default(), first)] {
            for ident in [ibgp, ebgp] {
                let peer = lab.bgp.peers.get_mut_by_idx(ident).unwrap();
                peer.cache_vpnv4.clear();
                peer.cache_vpnv4_rev.clear();
                peer.cache_vpnv6.clear();
                peer.cache_vpnv6_rev.clear();
                peer.cache_evpn.clear();
                peer.cache_evpn_rev.clear();
            }
            let moved = MedPolicy::current() != policy;
            policy.install();
            lab.bgp.bestpath_recompute_all();
            have(&lab, med);
            for (ident, sent) in [(ibgp, moved), (ebgp, false)] {
                let peer = lab.bgp.peers.get_by_idx(ident).unwrap();
                let queued = match table {
                    ExportTo::Evpn => [!peer.cache_evpn.is_empty(); 2],
                    _ => [!peer.cache_vpnv4.is_empty(), !peer.cache_vpnv6.is_empty()],
                };
                assert_eq!(queued, [sent; 2], "{table:?} {policy:?}");
            }
        }
    }
}

/// The swap entry follows the PE whose path a new MED policy prefers, where
/// that is the selected path, and where the route of the VRF is.
#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_moves_the_swap_entry_of_a_received_path() {
    let _restore = Restore(MedPolicy::current());
    for (policy, path_b, meds) in [
        (ALWAYS_COMPARE, "65003", [Some(80), Some(70)]),
        (MISSING_AS_WORST, "65002", [None, Some(70)]),
    ] {
        for own in [false, true] {
            MedPolicy::default().install();
            let mut lab = transit_lab();
            lab.b.path = path_b;
            lab.bgp.reconcile_transit_labels(false);
            lab.announce_med(a, "65000:1", meds[0]);
            lab.announce_med(b, "65000:1", meds[1]);
            lab.up(a);
            lab.up(b);
            if own {
                lab.export("red", Some(attr("65009", "65000:1")));
            }
            let mut swaps = Swaps::default();
            let what = format!("{policy:?}, own: {own}");
            swaps.lead_to(&mut lab, Some(a), &format!("before {what}"));
            policy.install();
            lab.bgp.bestpath_recompute_all();
            swaps.lead_to(&mut lab, Some(b), &format!("with {what}"));
            MedPolicy::default().install();
            lab.bgp.bestpath_recompute_all();
            swaps.lead_to(&mut lab, Some(a), &format!("after {what}"));
        }
    }
}

/// The MED policy is there before the routes: the path beside the VRF's own
/// is chosen with it, in both tables.
#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn the_path_beside_the_hybrid_vrfs_own_is_chosen_with_the_med_policy() {
    let _restore = Restore(MedPolicy::current());
    for (policy, path_b, meds) in [
        (ALWAYS_COMPARE, "65003", [Some(80), Some(70)]),
        (MISSING_AS_WORST, "65002", [None, Some(70)]),
    ] {
        policy.install();
        for table in [ExportTo::Vpn, ExportTo::Evpn] {
            let (mut lab, [ibgp, _]) = two_pes_under_the_hybrid_vrfs_own(table, path_b, meds);
            let what = format!("{table:?} {policy:?}");
            assert_eq!(
                sent_in(&lab, table, ibgp, "65000:1"),
                [Some(70); 2],
                "{what}"
            );
            crate::bgp::peer::apply_soft_out_peer(&mut lab.bgp, ibgp);
            assert_eq!(
                sent_in(&lab, table, ibgp, "65000:1"),
                [Some(70); 2],
                "{what}"
            );
        }
    }
}

/// The PEs still have their routes when the VRF's own under the same RD goes.
/// An iBGP peer has the best of them before (`via_ibgp`), or gets it then.
#[tokio::test]
async fn the_route_of_a_pe_stays_when_the_hybrid_vrfs_own_goes() {
    // To eBGP peers a received Type-5 route goes, and a VPN route does not.
    for (table, other, alone) in [
        (ExportTo::Vpn, ExportTo::Evpn, None),
        (ExportTo::Evpn, ExportTo::Vpn, Some(70)),
    ] {
        for via_ibgp in [true, false] {
            let what = format!("{table:?}, via iBGP: {via_ibgp}");
            let meds = [Some(70), Some(80)];
            let (mut lab, [ibgp, ebgp]) = two_pes_under_the_hybrid_vrfs_own(table, "65002", meds);
            let have = |lab: &Lab, peer, med| {
                assert_eq!(sent_in(lab, table, peer, "65000:1"), [med; 2], "{what}");
            };
            red_exports(&mut lab, table, Some(via_ibgp));
            have(&lab, ibgp, Some(if via_ibgp { 70 } else { 5 }));
            have(&lab, ebgp, Some(5));
            red_exports(&mut lab, table, None);
            have(&lab, ibgp, Some(70));
            have(&lab, ebgp, alone);
            // As without the VRF's route from the start.
            let (mut lab, [ibgp, ebgp]) = two_pes_under_the_hybrid_vrfs_own(other, "65002", meds);
            lab.announce_med(a, "65000:1", Some(70));
            have(&lab, ibgp, Some(70));
            have(&lab, ebgp, alone);
        }
    }
}

/// A VRF with another RD imports the Type-5 route of the PE whose path a new
/// MED policy prefers, also while the route of the VRF with that RD is best.
#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_moves_the_type5_a_vrf_imports_beside_anothers_own() {
    let _restore = Restore(MedPolicy::current());
    for (policy, path_b, meds) in [
        (ALWAYS_COMPARE, "65003", [Some(80), Some(70)]),
        (MISSING_AS_WORST, "65002", [None, Some(70)]),
    ] {
        MedPolicy::default().install();
        let (mut lab, _) = two_pes_under_the_hybrid_vrfs_own(ExportTo::Evpn, path_b, meds);
        let blue = |lab: &mut Lab| {
            let [_, blue] = lab.held();
            blue.into_iter()
                .filter(|((source, _), _)| *source == ImportSource::Evpn)
                .map(|(_, entry)| entry)
                .collect::<Vec<_>>()
        };
        let of = |pe: &Pe| vec![(pe.label, Some(pe.via)); 2];
        assert_eq!(blue(&mut lab), of(&lab.a), "{policy:?}: before");
        policy.install();
        lab.bgp.bestpath_recompute_all();
        assert_eq!(blue(&mut lab), of(&lab.b), "{policy:?}");
    }
}
