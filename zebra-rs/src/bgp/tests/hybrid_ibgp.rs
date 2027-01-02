//! A VPN or Type-5 route that an `inter-as-hybrid` VRF made from one an iBGP
//! peer sent goes to eBGP peers, and not to iBGP peers, nor to route-reflector
//! clients.
//! Those get the route itself, by reflection (`vpn_import_next_hop.rs`).
use super::addpath_nht_review_tests::{Rx, add_peer, fresh_bgp};
use super::*;
use crate::bgp::route::BgpRib;
use crate::bgp::vrf::{BgpGlobalMsg, ExportTo};
use bgp_packet::{Afi, AfiSafi, BgpAttr, EvpnPrefix, Med, Safi};
use ipnet::IpNet;

const RD: &str = "65001:1";
const PREFIXES: [&str; 2] = ["10.71.1.0/24", "2001:db8:71:1::/64"];
const TABLES: [ExportTo; 2] = [ExportTo::Vpn, ExportTo::Evpn];

struct Lab {
    bgp: Bgp,
    /// The table the VRF exports to.
    to: ExportTo,
    /// iBGP, a route-reflector client, and iBGP with ADD-PATH.
    ibgp: [usize; 3],
    /// eBGP, without ADD-PATH and with it.
    ebgp: [usize; 2],
    _rx: Vec<Rx>,
}

impl Lab {
    fn new(to: ExportTo) -> Self {
        let fams = [
            (Afi::Ip, Safi::MplsVpn),
            (Afi::Ip6, Safi::MplsVpn),
            (Afi::L2vpn, Safi::Evpn),
        ]
        .map(|(afi, safi)| AfiSafi { afi, safi });
        let mut bgp = fresh_bgp();
        let mut rx = Vec::new();
        let mut add = |addr: &str, remote_as, addpath: &[AfiSafi]| {
            let (ident, prx) = add_peer(&mut bgp, addr, remote_as, &fams, addpath);
            rx.push(prx);
            // A VPNv6 route leaves with our IPv6 address as next hop.
            let peer = bgp.peers.get_mut_by_idx(ident).unwrap();
            peer.param.local_addr = Some("[2001:db8::9]:179".parse().unwrap());
            ident
        };
        let ibgp = [
            add("10.0.0.2", 65001, &[]),
            add("10.0.0.3", 65001, &[]),
            add("10.0.0.4", 65001, &fams),
        ];
        let ebgp = [add("10.0.0.5", 65005, &[]), add("10.0.0.6", 65006, &fams)];
        let (client, router_id) = (ibgp[1], bgp.router_id);
        crate::bgp::update_group::detach(&mut bgp.update_groups, &mut bgp.peers, client);
        bgp.peers.get_mut_by_idx(client).unwrap().reflector_client = true;
        crate::bgp::update_group::attach(
            &mut bgp.update_groups,
            &mut bgp.peers,
            client,
            router_id,
            false,
        );
        bgp.rib_known_vrfs.insert("red".into(), Default::default());
        let cfg = crate::bgp::vrf_config::BgpVrfConfig {
            rd: Some(RD.parse().unwrap()),
            inter_as_hybrid: true,
            evpn_advertise_v4: true,
            evpn_advertise_v6: true,
            ..Default::default()
        };
        bgp.vrfs.insert("red".into(), cfg);
        Lab {
            bgp,
            to,
            ibgp,
            ebgp,
            _rx: rx,
        }
    }

    fn export(&mut self, prefix: &str, med: u32, via_ibgp: bool) {
        let mut attr = BgpAttr::new();
        attr.med = Some(Med::new(med));
        let (vrf, label, to) = ("red".to_string(), 100, self.to);
        if to == ExportTo::LocalEvpn {
            self.bgp.process_vrf_global_msg(BgpGlobalMsg::LocalType5 {
                vrf,
                prefix: prefix.parse().unwrap(),
                import: crate::bgp::vrf::Type5Path { attr, via_ibgp },
                other: None,
                label,
            });
            return;
        }
        self.bgp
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

    /// The MED of what each of `peers` has been sent.
    fn sent<const N: usize>(&self, peers: [usize; N], prefix: &str) -> [Vec<u32>; N] {
        let rd = RD.parse().unwrap();
        peers.map(|ident| {
            let out = &self.bgp.peers.get_by_idx(ident).unwrap().adj_out;
            let prefix: IpNet = prefix.parse().unwrap();
            let type5 = EvpnPrefix::IpPrefix { eth_tag: 0, prefix };
            let rows = match prefix {
                _ if self.to.evpn() => out.evpn.get(&rd).and_then(|t| t.0.get(&type5)),
                IpNet::V4(p) => out.v4vpn.get(&rd).and_then(|t| t.0.get(&p)),
                IpNet::V6(p) => out.v6vpn.get(&rd).and_then(|t| t.0.get(&p)),
            };
            let rows: Vec<&BgpRib> = rows.into_iter().flatten().collect();
            rows.iter()
                .map(|r| r.attr.med.as_ref().map_or(0, |m| m.med))
                .collect()
        })
    }

    /// iBGP and eBGP peers have the route with this MED, or do not have it.
    #[track_caller]
    fn have(&self, prefix: &str, ibgp: Option<u32>, ebgp: Option<u32>) {
        let row = |med: Option<u32>| Vec::from_iter(med);
        assert_eq!(self.sent(self.ibgp, prefix), [(); 3].map(|_| row(ibgp)));
        assert_eq!(self.sent(self.ebgp, prefix), [(); 2].map(|_| row(ebgp)));
    }
}

/// Both tables with both prefixes.
fn cases() -> impl Iterator<Item = (ExportTo, &'static str)> {
    TABLES
        .into_iter()
        .flat_map(|to| PREFIXES.map(|prefix| (to, prefix)))
}

#[tokio::test]
async fn a_route_made_from_an_ibgp_one_goes_to_ebgp_peers_alone() {
    for (to, prefix) in cases() {
        let mut lab = Lab::new(to);
        lab.export(prefix, 70, true);
        lab.have(prefix, None, Some(70));
    }
}

/// The path from the other AS goes, and the VRF is left with the other
/// ASBR's copy: iBGP peers are told that the route is gone. It comes back
/// with the path.
#[tokio::test]
async fn ibgp_peers_lose_the_route_when_only_an_ibgp_one_is_left() {
    for (to, prefix) in cases() {
        let mut lab = Lab::new(to);
        lab.export(prefix, 70, false);
        lab.have(prefix, Some(70), Some(70));
        // With other attributes, and with the same.
        for med in [60, 70] {
            lab.export(prefix, med, true);
            lab.have(prefix, None, Some(med));
            lab.export(prefix, 70, false);
            lab.have(prefix, Some(70), Some(70));
        }
    }
}

/// The Type-5 is made again when what it is made with changes: what an iBGP
/// peer sent is still not for iBGP peers.
#[tokio::test]
async fn a_type5_made_again_still_goes_to_ebgp_peers_alone() {
    for prefix in PREFIXES {
        let mut lab = Lab::new(ExportTo::Evpn);
        lab.export(prefix, 70, true);
        lab.bgp.reoriginate_vrf_type5("red");
        lab.have(prefix, None, Some(70));
    }
}

#[tokio::test]
async fn local_type5_preserves_ibgp_restriction_across_device_replay() {
    for prefix in PREFIXES {
        let mut lab = Lab::new(ExportTo::LocalEvpn);
        let cfg = lab.bgp.vrfs.get_mut("red").unwrap();
        cfg.encapsulation = crate::bgp::vrf_config::BgpVrfEncapsulation::Vxlan;
        cfg.l3vni = Some(4000);
        cfg.router_mac = Some([2, 0, 0, 0, 0, 1]);
        lab.export(prefix, 70, true);
        lab.have(prefix, None, None);
        for _ in 0..2 {
            lab.bgp.process_rib_msg(RibRx::VxlanAdd {
                vni: 4000,
                vtep_local: "192.0.2.1".parse().unwrap(),
            });
            lab.have(prefix, None, Some(70));
            lab.export(prefix, 70, false);
            lab.have(prefix, Some(70), Some(70));
            lab.export(prefix, 70, true);
            lab.have(prefix, None, Some(70));
            lab.bgp.process_rib_msg(RibRx::VxlanDel { vni: 4000 });
            lab.have(prefix, None, None);
        }
    }
}
