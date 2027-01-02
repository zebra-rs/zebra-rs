//! A VRF that holds the same prefix from one of its own neighbors (a CE)
//! and as an import from another PE installs the import once the CE's
//! route goes, whatever order the two arrived in.
//!
//! The CE's route wins while it is there: its AS_PATH is shorter. The
//! import's transport is what the FIB install needs to program the
//! tunnel when the import wins. When the import arrived while the CE's
//! route was winning and the CE's route then went — withdrawn, or its
//! session down — nothing on the import side ran in between: the
//! import that now wins must still find its transport. The same holds
//! when the CE's route goes by its inbound policy.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, ExtCommunity, ExtCommunityValue,
    Ipv4Nlri, Ipv6Nlri, MpReachAttr, MpUnreachAttr, Origin, RouteDistinguisher, Safi, UpdatePacket,
};
use ipnet::IpNet;
use tokio::sync::mpsc;

use super::*;
use crate::bgp::InOut;
use crate::bgp::peer::{BgpTop, Peer, PeerType, State};
use crate::bgp::route::{route_clean, route_from_peer};
use crate::policy::{PolicyAction, PolicyList};
use crate::rib::client::{ProtoId, RibClient, RibInbound};

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const CE: &str = "10.0.0.2";
const CE6: &str = "2001:db8:ffff::2";
const P4: &str = "192.0.2.0/24";
const P6: &str = "2001:db8:1::/48";
/// The service label every import here carries.
const SERVICE: u32 = 100;
/// The L3VNI and router's MAC of the EVPN imports.
const L3VNI: u32 = 4000;
const RMAC: [u8; 6] = [0x02, 0, 0, 0x40, 0, 0x02];

/// How a prefix stands in the VRF's table, as far as the RIB was told.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Fib {
    /// Not installed (never added, or deleted).
    Absent,
    /// Installed through this gateway with this MPLS label stack.
    Via(IpAddr, Vec<u32>),
    /// Installed through this gateway, VXLAN-encapsulated toward this
    /// VTEP with this VNI.
    Vxlan(IpAddr, IpAddr, u32),
    /// Installed SRv6-encapsulated toward these segments.
    Srv6(Vec<std::net::Ipv6Addr>),
}

/// The task of VRF `red` in AS 65000 with one CE neighbor, and what it
/// asked the RIB to install.
pub(super) struct Vrf {
    pub(super) vrf: BgpVrf,
    _inbox: BgpVrfInbox,
    rib: mpsc::UnboundedReceiver<RibInbound>,
    _global: mpsc::UnboundedReceiver<BgpGlobalMsg>,
    fib: BTreeMap<IpNet, Fib>,
    pub(super) ce: usize,
}

impl Vrf {
    pub(super) fn new() -> Self {
        let (inbound_tx, rib) = mpsc::unbounded_channel();
        let client = RibClient::new(inbound_tx, ProtoId::from_raw(0));
        let ctx = ProtoContext::default_table(client);
        let (global_tx, global) = mpsc::unbounded_channel();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (vrf, inbox) = BgpVrf::new(
            "red".to_string(),
            ctx,
            ROUTER_ID,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        let mut red = Self {
            vrf,
            _inbox: inbox,
            rib,
            _global: global,
            fib: BTreeMap::new(),
            ce: 0,
        };
        red.vrf.assume_nexthops_resolve();
        red.ce = red.peer(CE, 65002);
        red
    }

    /// An Established eBGP neighbor of the VRF at `addr`, with IPv4 and
    /// IPv6 unicast, in its update groups.
    fn peer(&mut self, addr: &str, remote_as: u32) -> usize {
        let (tx, rx) = mpsc::channel(64);
        Box::leak(Box::new(rx));
        let ip: IpAddr = addr.parse().unwrap();
        let mut peer = Peer::new(
            0,
            65000,
            ROUTER_ID,
            remote_as,
            ip,
            None,
            tx,
            ProtoContext::default_table_no_rib(),
        );
        peer.state = State::Established;
        peer.peer_type = PeerType::EBGP;
        peer.remote_id = match ip {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => unreachable!("IPv4 session addresses only"),
        };
        for (afi, safi) in [(Afi::Ip, Safi::Unicast), (Afi::Ip6, Safi::Unicast)] {
            let fam = AfiSafi { afi, safi };
            let entry = peer
                .cap_map
                .entries
                .entry(CapMultiProtocol::new(&fam.afi, &fam.safi))
                .or_default();
            entry.send = true;
            entry.recv = true;
        }
        peer.param.local_addr = Some("10.0.0.99:179".parse().unwrap());
        let (ptx, prx) = mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        peer.packet_tx = Some(ptx);
        peer.rebuild_out_policy();
        self.vrf.peers.insert(ip, peer);
        let id = self.vrf.peers.get(&ip).unwrap().ident;
        self.vrf.peers.membership_enroll(id);
        crate::bgp::update_group::attach(
            &mut self.vrf.update_groups,
            &mut self.vrf.peers,
            id,
            ROUTER_ID,
            false,
        );
        self.vrf.refresh_shard_in_policy(id);
        id
    }

    /// Run `packet` from the CE through `route_from_peer()`, as the CE's
    /// FSM runs it in the VRF's task.
    pub(super) fn receive_from_ce(&mut self, packet: UpdatePacket) {
        let ce = self.ce;
        with_top(&mut self.vrf, |top, peers| {
            route_from_peer(ce, packet, top, peers, None)
        });
    }

    /// The CE announces `prefix` with AS_PATH `65002`.
    fn ce_announce(&mut self, prefix: &str) {
        let mut packet = UpdatePacket::new();
        let mut attr = attr("65002");
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => {
                attr.nexthop = Some(BgpNexthop::Ipv4(CE.parse().unwrap()));
                packet.ipv4_update.push(Ipv4Nlri { id: 0, prefix });
            }
            IpNet::V6(prefix) => {
                packet.mp_update = Some(MpReachAttr::Ipv6 {
                    snpa: 0,
                    nhop: CE6.parse().unwrap(),
                    updates: vec![Ipv6Nlri { id: 0, prefix }],
                });
            }
        }
        packet.bgp_attr = Some(attr);
        self.receive_from_ce(packet);
    }

    /// The CE withdraws `prefix`.
    fn ce_withdraw(&mut self, prefix: &str) {
        let mut packet = UpdatePacket::new();
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => packet.ipv4_withdraw.push(Ipv4Nlri { id: 0, prefix }),
            IpNet::V6(prefix) => {
                packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Nlri(vec![Ipv6Nlri { id: 0, prefix }]))
            }
        }
        self.receive_from_ce(packet);
    }

    /// The CE's session goes down: its routes are cleaned out, as the
    /// FSM does on leaving Established.
    fn ce_down(&mut self) {
        let ce = self.ce;
        with_top(&mut self.vrf, |top, peers| {
            route_clean(ce, top, peers, None)
        });
    }

    /// `prefix` is imported from `rd` as VPN, its AS_PATH `65001 65003`
    /// one longer than the CE's, its transport through gateway `gw`
    /// with transport label `label`.
    fn import(&mut self, prefix: &str, rd: &str, gw: &str, label: u32) {
        let rd = RouteDistinguisher::from_str(rd).unwrap();
        let t = transport(gw, label);
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.vrf.handle_import_v4(
                rd,
                ImportSource::Vpn,
                p,
                attr("65001 65003"),
                SERVICE,
                &t,
                false,
            ),
            IpNet::V6(p) => self.vrf.handle_import_v6(
                rd,
                ImportSource::Vpn,
                p,
                attr("65001 65003"),
                SERVICE,
                &t,
                false,
            ),
        }
    }

    /// `prefix` is imported from `rd` as an EVPN Type-5 of PE `vtep`,
    /// VXLAN with the L3VNI, its AS_PATH as in [`Self::import`], its
    /// underlay through gateway `gw`.
    fn import_evpn(&mut self, prefix: &str, rd: &str, vtep: &str, gw: &str) {
        let rd = RouteDistinguisher::from_str(rd).unwrap();
        let mut attr = attr("65001 65003");
        attr.nexthop = Some(BgpNexthop::Evpn(vtep.parse().unwrap()));
        attr.ecom = Some(ExtCommunity::from([ExtCommunityValue::router_mac(RMAC)]));
        let t = vec![crate::rib::nht::ResolvedNexthop {
            addr: gw.parse().unwrap(),
            ifindex: 2,
            labels: Vec::new(),
            segs: Vec::new(),
            seg_encap: None,
        }];
        let IpNet::V4(p) = prefix.parse::<IpNet>().unwrap() else {
            unreachable!("IPv4 prefixes only");
        };
        self.vrf
            .handle_import_v4(rd, ImportSource::Evpn, p, attr, L3VNI, &t, false);
    }

    /// The CE's inbound IPv4 unicast policy is changed to deny every
    /// route, and applied to the routes it already sent.
    fn ce_denied_by_policy(&mut self) {
        let ce = self.ce;
        let mut list = PolicyList::default();
        list.entry(10).action = PolicyAction::Deny;
        let peer = self.vrf.peers.get_mut_by_idx(ce).unwrap();
        let slot = peer.policy_list_slot(AfiSafi::new(Afi::Ip, Safi::Unicast), InOut::Input);
        slot.name = Some("DENY".to_string());
        slot.policy_list = Some(list);
        self.vrf.soft_reapply_peer(ce, InOut::Input);
    }

    /// The import of `prefix` from `rd` is withdrawn.
    fn withdraw_import(&mut self, prefix: &str, rd: &str) {
        let rd = RouteDistinguisher::from_str(rd).unwrap();
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.vrf.handle_withdraw_import(rd, ImportSource::Vpn, p),
            IpNet::V6(p) => self.vrf.handle_withdraw_import_v6(rd, ImportSource::Vpn, p),
        }
    }

    /// How `prefix` stands in the VRF's table, after everything sent to
    /// the RIB.
    pub(super) fn fib(&mut self, prefix: &str) -> Fib {
        while let Ok(m) = self.rib.try_recv() {
            let (prefix, entry) = match m.msg {
                crate::rib::Message::Ipv4Add { prefix, rib } => (IpNet::V4(prefix), Some(rib)),
                crate::rib::Message::Ipv4Del { prefix, .. } => (IpNet::V4(prefix), None),
                crate::rib::Message::Ipv6Add { prefix, rib } => (IpNet::V6(prefix), Some(rib)),
                crate::rib::Message::Ipv6Del { prefix, .. } => (IpNet::V6(prefix), None),
                _ => continue,
            };
            let fib = match entry.map(|e| e.nexthop) {
                Some(crate::rib::Nexthop::Uni(uni)) => match uni.vxlan {
                    Some(v) => Fib::Vxlan(uni.addr, v.remote_vtep, v.l3vni),
                    None if !uni.segs.is_empty() => Fib::Srv6(uni.segs),
                    None => Fib::Via(uni.addr, uni.mpls_label),
                },
                Some(other) => panic!("{prefix}: expected one next hop, got {other:?}"),
                None => Fib::Absent,
            };
            self.fib.insert(prefix, fib);
        }
        self.fib
            .get(&prefix.parse::<IpNet>().unwrap())
            .cloned()
            .unwrap_or(Fib::Absent)
    }
}

/// Run `f` with the VRF's `BgpTop` and its neighbors, as the task
/// builds them for a neighbor's events.
fn with_top(vrf: &mut BgpVrf, f: impl FnOnce(&mut BgpTop, &mut crate::bgp::peer_map::PeerMap)) {
    let exporter = vrf.exporter();
    let mut top = BgpTop {
        router_id: &vrf.router_id,
        srv6_ipv6_export: None,
        local_rib: &mut vrf.local_rib,
        shard: &mut vrf.shard,
        tx: &vrf.tx,
        rib_client: &vrf.ctx.rib,
        attr_store: &mut vrf.attr_store,
        update_groups: &mut vrf.update_groups,
        interface_addrs: &vrf.interface_addrs,
        vrf_export: Some(&exporter),
        color_policy: Some(&vrf.color_policy),
        flex_algo_routes: None,
        flex_algo_srv6_routes: Some(&vrf.flex_algo_srv6_routes),
        vrf_import: None,
        nexthop_cache: None,
        vrf_transport_v4: Some(&vrf.import_transport_v4),
        vrf_transport_v6: Some(&vrf.import_transport_v6),
        as_sets_withdraw: true,
    };
    f(&mut top, &mut vrf.peers);
}

pub(super) fn attr(path: &str) -> BgpAttr {
    BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        ..Default::default()
    }
}

fn transport(gw: &str, label: u32) -> Vec<crate::rib::nht::ResolvedNexthop> {
    vec![crate::rib::nht::ResolvedNexthop {
        addr: gw.parse().unwrap(),
        ifindex: 2,
        labels: vec![label],
        segs: Vec::new(),
        seg_encap: None,
    }]
}

fn via_ce() -> Fib {
    Fib::Via(CE.parse().unwrap(), Vec::new())
}

fn via_ce6() -> Fib {
    Fib::Via(CE6.parse().unwrap(), Vec::new())
}

/// The tunnel entry of an import through `gw` with transport label
/// `label`.
fn tunnel(gw: &str, label: u32) -> Fib {
    Fib::Via(gw.parse().unwrap(), vec![label, SERVICE])
}

/// The import arrives while the CE's route wins; the CE then withdraws:
/// the import is installed, through its tunnel. When the CE announces
/// again, its route is installed again.
#[tokio::test]
async fn an_import_under_a_ce_route_is_installed_when_the_ce_withdraws() {
    let mut red = Vrf::new();
    red.ce_announce(P4);
    assert_eq!(red.fib(P4), via_ce());
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    assert_eq!(red.fib(P4), via_ce(), "the CE's route still wins");

    red.ce_withdraw(P4);
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));

    red.ce_announce(P4);
    assert_eq!(red.fib(P4), via_ce());
}

/// The same when the CE's session goes down instead.
#[tokio::test]
async fn an_import_under_a_ce_route_is_installed_when_the_ce_goes_down() {
    let mut red = Vrf::new();
    red.ce_announce(P4);
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    assert_eq!(red.fib(P4), via_ce());

    red.ce_down();
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));
}

/// The order the report of the issue found to work all along: the
/// import first, the CE's route over it, then the CE withdraws.
#[tokio::test]
async fn an_import_before_a_ce_route_is_installed_when_the_ce_withdraws() {
    let mut red = Vrf::new();
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));
    red.ce_announce(P4);
    assert_eq!(red.fib(P4), via_ce());

    red.ce_withdraw(P4);
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));
}

/// Imports from two PEs (two RDs) under the CE's route: when the CE
/// withdraws, the import best-path picks is installed with its own
/// transport, and when that one is withdrawn the other is installed
/// with its own.
#[tokio::test]
async fn the_winning_import_under_a_ce_route_brings_its_own_transport() {
    let mut red = Vrf::new();
    red.ce_announce(P4);
    // The first RD seen gets the lower candidate id, which wins the
    // tie between the two imports.
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    red.import(P4, "65001:2", "172.16.0.2", 16002);
    assert_eq!(red.fib(P4), via_ce());

    red.ce_withdraw(P4);
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));

    red.withdraw_import(P4, "65001:1");
    assert_eq!(red.fib(P4), tunnel("172.16.0.2", 16002));

    red.withdraw_import(P4, "65001:2");
    assert_eq!(red.fib(P4), Fib::Absent);
    assert!(red.vrf.import_transport_v4.is_empty());
}

/// IPv6 twin of
/// [`an_import_under_a_ce_route_is_installed_when_the_ce_withdraws`].
#[tokio::test]
async fn an_import_under_a_ce_route_is_installed_when_the_ce_withdraws_v6() {
    let mut red = Vrf::new();
    red.ce_announce(P6);
    assert_eq!(red.fib(P6), via_ce6());
    red.import(P6, "65001:1", "172.16.0.1", 16001);
    assert_eq!(red.fib(P6), via_ce6(), "the CE's route still wins");

    red.ce_withdraw(P6);
    assert_eq!(red.fib(P6), tunnel("172.16.0.1", 16001));

    red.ce_announce(P6);
    assert_eq!(red.fib(P6), via_ce6());
}

/// The import under the CE's route is an EVPN Type-5 (VXLAN): when the
/// CE withdraws, it is installed with its VXLAN encap.
#[tokio::test]
async fn an_evpn_import_under_a_ce_route_is_installed_when_the_ce_withdraws() {
    let mut red = Vrf::new();
    red.ce_announce(P4);
    red.import_evpn(P4, "65001:1", "192.168.12.2", "192.168.12.2");
    assert_eq!(red.fib(P4), via_ce(), "the CE's route still wins");

    red.ce_withdraw(P4);
    let vtep: IpAddr = "192.168.12.2".parse().unwrap();
    assert_eq!(red.fib(P4), Fib::Vxlan(vtep, vtep, L3VNI));
}

/// The CE's route goes by its inbound policy, not by the CE: the import
/// under it is installed.
#[tokio::test]
async fn an_import_under_a_ce_route_is_installed_when_a_policy_denies_the_ce() {
    let mut red = Vrf::new();
    red.ce_announce(P4);
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    assert_eq!(red.fib(P4), via_ce());

    red.ce_denied_by_policy();
    assert_eq!(red.fib(P4), tunnel("172.16.0.1", 16001));
}

#[tokio::test]
async fn local_subscribers_follow_ce_to_fabric_failover() {
    use crate::bgp::vrf::local::Family;
    let mut red = Vrf::new();
    let publication = |red: &mut Vrf| {
        red.vrf.publish_local_changes();
        loop {
            if let BgpGlobalMsg::Local(update) = red._global.try_recv().unwrap() {
                break update.path;
            }
        }
    };
    red.ce_announce(P4);
    red.import(P4, "65001:1", "172.16.0.1", 16001);
    red.vrf.local_watch(Family::V4, Some(1));
    let first = publication(&mut red).unwrap();
    assert_eq!(first.winner.ident, red.ce);
    assert!(first.transport.is_empty());
    red.ce_withdraw(P4);
    let next = publication(&mut red).unwrap();
    assert!(next.winner.vrf_imported);
    assert_eq!(next.transport, transport("172.16.0.1", 16001));
    assert!(next.revision > first.revision);
    red.withdraw_import(P4, "65001:1");
    assert!(publication(&mut red).is_none());
}

#[tokio::test]
async fn reinstall_before_med_reselection_still_refreshes_ce_and_vpn() {
    let mut red = Vrf::new();
    let vrf = &mut red.vrf;
    let prefix = P6.parse().unwrap();
    for (id, path, med) in [(1, "65001", 100), (2, "65002", 50)] {
        let mut attrs = attr(path);
        attrs.med = Some(bgp_packet::Med::new(med));
        let rib = BgpRib::new(
            id,
            format!("192.0.2.{id}").parse().unwrap(),
            crate::bgp::route::BgpRibType::EBGP,
            0,
            0,
            &attrs,
            None,
            None,
            false,
        );
        vrf.shard.v6.update(prefix, rib);
    }
    // A reinstall before the edit must still use the old policy.
    let previous = MedPolicy {
        always_compare: true,
        ..Default::default()
    };
    let exporter = vrf.exporter();
    for max_paths in [1, 2] {
        vrf.shard.v6.2.max_paths = max_paths;
        vrf.shard.v6.set_vrf_med(previous);
        vrf.reinstall(&[IpNet::V6(prefix)]);
        assert_eq!(vrf.shard.v6.1.get(&prefix).unwrap().ident, 2);
        vrf.shard.v6.set_vrf_med(MedPolicy::default());
        let change = med_change(&mut vrf.shard.v6, prefix, previous, &exporter).unwrap();
        assert_eq!(change.selected[0].ident, 1);
        assert!(change.ce);
        assert!(matches!(change.export, Some(ExportTo::Both)));
        assert!(change.fib);
        assert!(med_change(&mut vrf.shard.v6, prefix, MedPolicy::current(), &exporter).is_none());
    }
}

#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_reselects_own_path_across_two_queued_edits() {
    use crate::bgp::route::BgpRibType;
    struct Restore(MedPolicy);
    impl Drop for Restore {
        fn drop(&mut self) {
            self.0.install();
        }
    }
    let _restore = Restore(MedPolicy::current());
    MedPolicy::default().install();
    let (mut vrf, mut rx) = super::tests::export_test_vrf("red", 10);
    let prefix = P4.parse().unwrap();
    let first = MedPolicy {
        always_compare: true,
        missing_as_worst: false,
    };
    let last = MedPolicy {
        missing_as_worst: true,
        ..first
    };
    let mut imported = BgpRib::new(
        ORIGINATED_PEER,
        ROUTER_ID,
        BgpRibType::Originated,
        IMPORT_ID_BASE,
        100,
        &attr("65003"),
        None,
        None,
        false,
    );
    imported.vrf_imported = true;
    vrf.shard.v4.update(prefix, imported);
    let mut announce = |id, path: &str, med: Option<u32>| {
        let mut attrs = attr(path);
        attrs.med = med.map(bgp_packet::Med::new);
        let rib = BgpRib::new(
            id,
            format!("192.0.2.{id}").parse().unwrap(),
            BgpRibType::EBGP,
            0,
            0,
            &attrs,
            None,
            None,
            false,
        );
        let (_, selected, _) = vrf.shard.v4.update(prefix, rib);
        assert!(selected[0].vrf_imported);
        vrf_export_best_v4(
            &vrf.exporter(),
            prefix,
            &selected,
            vrf.shard.v4.candidates(prefix),
        );
    };
    announce(1, "65001", Some(100));
    announce(2, "65002", None);
    while rx.try_recv().is_ok() {}
    first.install();
    // A CE update runs before the VRF has handled either edit.
    announce(2, "65002", None);
    last.install();
    vrf.process_global_msg(BgpVrfMsg::ReselectMed(first));
    vrf.process_global_msg(BgpVrfMsg::ReselectMed(last));
    let mut exports = vec![];
    while let Ok(msg) = rx.try_recv() {
        if let BgpGlobalMsg::Export { attr, .. } = msg {
            exports.push(attr.med.map(|m| m.med));
        }
    }
    assert_eq!(exports, [Some(100), None, Some(100)]);
}

/// Losing the installed leak must restore the backup in both the RIB and
/// the CE's Adj-RIB-Out, even when nothing changes on the backup path.
#[tokio::test]
async fn local_withdrawal_restores_the_vpn_route_and_ce_advertisement() {
    use super::super::local::LocalCandidate;
    for prefix in [P4, P6] {
        let mut red = Vrf::new();
        // The IPv4 session needs an IPv6 next hop on its interface
        // before the backup VPNv6 path can be sent to the CE.
        for addr in ["10.0.0.99/24", "2001:db8:ffff::99/64"] {
            red.vrf.interface_addrs.record(&crate::rib::link::LinkAddr {
                addr: addr.parse().unwrap(),
                ifindex: 1,
                fib: true,
                ..Default::default()
            });
        }
        let net = prefix.parse().unwrap();
        let path = super::local_type5_tests::published(ImportSource::Evpn, prefix, attr("65009"));
        red.vrf.local_import("core".into(), net, Some(path.clone()));
        let mut row = match net {
            IpNet::V4(p) => red.vrf.shard.v4.candidates(p),
            IpNet::V6(p) => red.vrf.shard.v6.candidates(p),
        }[0]
        .clone();
        row.local_import = Some(Arc::new(LocalCandidate {
            path,
            installed: true,
        }));
        row.nexthop_reachable = true;
        row.weight = 65000;
        match net {
            IpNet::V4(p) => drop(red.vrf.shard.v4.update(p, row)),
            IpNet::V6(p) => drop(red.vrf.shard.v6.update(p, row)),
        }
        let sent = |red: &Vrf| {
            let out = &red.vrf.peers.get_by_idx(red.ce).unwrap().adj_out;
            match net {
                IpNet::V4(p) => out.v4.0.contains_key(&p),
                IpNet::V6(p) => out.v6.0.contains_key(&p),
            }
        };
        red.import(prefix, "65001:1", "172.16.0.1", 16001);
        assert!(!sent(&red));
        assert_eq!(red.fib(prefix), Fib::Absent);
        red.vrf.local_import("core".into(), net, None);
        assert_eq!(red.fib(prefix), tunnel("172.16.0.1", 16001));
        assert!(sent(&red), "{prefix}");
    }
}

/// The PE withdraws, and an installed leak is the best path: the tunnel to
/// that PE goes.
#[tokio::test]
async fn g4_the_old_entry_goes_when_a_leak_takes_over() {
    use super::super::local::LocalCandidate;
    for prefix in [P4, P6] {
        let mut red = Vrf::new();
        red.import(prefix, "65001:1", "172.16.0.1", 16001);
        let net = prefix.parse().unwrap();
        let worse = attr("65001 65003 65004 65005");
        let path = super::local_type5_tests::published(ImportSource::Evpn, prefix, worse);
        red.vrf.local_import("core".into(), net, Some(path.clone()));
        let rows = match net {
            IpNet::V4(p) => red.vrf.shard.v4.candidates(p),
            IpNet::V6(p) => red.vrf.shard.v6.candidates(p),
        };
        let mut row = rows
            .iter()
            .find(|r| r.local_import.is_some())
            .unwrap()
            .clone();
        row.local_import = Some(Arc::new(LocalCandidate {
            path,
            installed: true,
        }));
        row.nexthop_reachable = true;
        match net {
            IpNet::V4(p) => drop(red.vrf.shard.v4.update(p, row)),
            IpNet::V6(p) => drop(red.vrf.shard.v6.update(p, row)),
        }
        assert_eq!(red.fib(prefix), tunnel("172.16.0.1", 16001), "control");
        red.withdraw_import(prefix, "65001:1");
        let best_is_leak = match net {
            IpNet::V4(p) => red.vrf.shard.v4.1.get(&p).map(|r| r.local_import.is_some()),
            IpNet::V6(p) => red.vrf.shard.v6.1.get(&p).map(|r| r.local_import.is_some()),
        };
        assert_eq!(best_is_leak, Some(true), "control");
        assert_ne!(red.fib(prefix), tunnel("172.16.0.1", 16001), "{prefix}");
    }
}
