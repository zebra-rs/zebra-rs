//! RPKI origin validation inside a VRF.
//!
//! A VRF's BGP task validates what its own neighbors send against the
//! daemon's one validation database, as the default instance does, and
//! hears of a change of the VRPs through its own subscription. The
//! tests of the default instance (`bgp/tests/rpki.rs`) cover the
//! receive path and the walk of the Adj-RIB-In, which a VRF shares;
//! these cover what a VRF adds: the attach when its task is started,
//! the subscription under its own name, the export of its best path to
//! the VPN tables when a route comes in or goes out again, and the
//! routes that were not received from a neighbor of the VRF.
//!
//! The RPKI task is the real one, driven by hand.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Ipv6Nlri, MpReachAttr,
    Origin, RouteDistinguisher, Safi, UpdatePacket,
};
use ipnet::IpNet;
use tokio::sync::mpsc;

use super::*;
use crate::bgp::InOut;
use crate::bgp::peer::{BgpTop, Peer, PeerType, State};
use crate::bgp::route::{BgpRib, route_from_peer};
use crate::config::{CommandPath, DisplayRequest};
use crate::policy::{PolicyAction, PolicyList};
use crate::rib::client::{ProtoId, RibClient, RibInbound};
use crate::rpki::{Rpki, RpkiRx, RpkiState};

use RpkiState::{Invalid, NotFound, Valid};

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};
const V6U: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::Unicast,
};

const P4: &str = "192.0.2.0/24";
const P6: &str = "2001:db8:1::/48";
const NH4: &str = "10.0.0.2";
const NH6: &str = "2001:db8:ffff::2";

/// The task of one VRF in AS 65000, attached as `spawn_bgp_vrf`
/// attaches it, with what it asked the RIB to install and what it
/// exported to the default instance for the VPN tables.
pub(super) struct Vrf {
    pub(super) vrf: BgpVrf,
    /// The default instance's end of the VRF's inbox. The task runs
    /// while it is held.
    inbox: BgpVrfInbox,
    pub(super) rib: mpsc::UnboundedReceiver<RibInbound>,
    global: mpsc::UnboundedReceiver<BgpGlobalMsg>,
    /// Whether each prefix is installed, as far as the RIB was told.
    fib: BTreeMap<IpNet, bool>,
    /// Whether each prefix is exported, as far as the default instance
    /// was told.
    exported: BTreeMap<IpNet, bool>,
    /// How many export and withdraw messages were read so far.
    export_msgs: usize,
}

impl Vrf {
    /// The task of VRF `name`, attached to `rpki`.
    fn new(name: &str, rpki: &mut Rpki) -> Self {
        let mut vrf = Self::unattached(name);
        vrf.vrf.rpki_attach(rpki.handle());
        // The task answers a subscription with `ChangedAll` and
        // `AspaChangedAll`: take them in here, so that a scenario sees
        // only what its own changes send.
        rpki.pump_for_test();
        assert_eq!(vrf.deliver(), [RpkiRx::ChangedAll, RpkiRx::AspaChangedAll]);
        vrf
    }

    /// A VRF's task that was given no handle.
    pub(super) fn unattached(name: &str) -> Self {
        let mut vrf = Self::unattached_in(name, ProtoContext::default_table);
        vrf.vrf.assume_nexthops_resolve();
        vrf
    }

    /// [`Self::unattached`], in the context `ctx` makes.
    fn unattached_in(name: &str, ctx: impl FnOnce(RibClient) -> ProtoContext) -> Self {
        let (inbound_tx, rib) = mpsc::unbounded_channel();
        let client = RibClient::new(inbound_tx, ProtoId::from_raw(0));
        let ctx = ctx(client);
        let (global_tx, global) = mpsc::unbounded_channel();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (vrf, inbox) = BgpVrf::new(
            name.to_string(),
            ctx,
            ROUTER_ID,
            65000,
            /* label */ 16,
            global_tx,
            rib_rx,
        );
        Self {
            vrf,
            inbox,
            rib,
            global,
            fib: BTreeMap::new(),
            exported: BTreeMap::new(),
            export_msgs: 0,
        }
    }

    /// An Established neighbor of the VRF at `addr` in AS `remote_as`,
    /// with IPv4 and IPv6 unicast, in its update groups. `policy` may
    /// bind its policies first.
    pub(super) fn peer(
        &mut self,
        addr: &str,
        remote_as: u32,
        policy: impl FnOnce(&mut Peer),
    ) -> usize {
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
        peer.peer_type = if remote_as == 65000 {
            PeerType::IBGP
        } else {
            PeerType::EBGP
        };
        peer.remote_id = match ip {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => unreachable!("IPv4 session addresses only"),
        };
        for fam in [V4U, V6U] {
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
        policy(&mut peer);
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
        // The IPv4 unicast ingress runs inbound policy in the shard.
        self.vrf.refresh_shard_in_policy(id);
        id
    }

    /// `from` sends `prefix` with AS_PATH `path` and next hop `nh`: one
    /// UPDATE through `route_from_peer()`, as the neighbor's FSM runs it
    /// in a VRF's task.
    pub(super) fn announce(&mut self, from: usize, prefix: &str, path: &str, nh: &str) {
        self.announce_with(from, prefix, path, nh, |_| {});
    }

    /// [`Self::announce`], with `edit` applied to the attributes first.
    fn announce_with(
        &mut self,
        from: usize,
        prefix: &str,
        path: &str,
        nh: &str,
        edit: impl FnOnce(&mut BgpAttr),
    ) {
        let mut packet = UpdatePacket::new();
        let mut attr = BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            ..Default::default()
        };
        edit(&mut attr);
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(prefix) => {
                attr.nexthop = Some(BgpNexthop::Ipv4(nh.parse().unwrap()));
                packet.ipv4_update.push(Ipv4Nlri { id: 0, prefix });
            }
            IpNet::V6(prefix) => {
                packet.mp_update = Some(MpReachAttr::Ipv6 {
                    snpa: 0,
                    nhop: nh.parse().unwrap(),
                    updates: vec![Ipv6Nlri { id: 0, prefix }],
                });
            }
        }
        packet.bgp_attr = Some(attr);
        let exporter = self.vrf.exporter();
        let vrf = &mut self.vrf;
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
        route_from_peer(from, packet, &mut top, &mut vrf.peers, None);
    }

    /// Hand the VRF's task every message the RPKI task sent it.
    fn deliver(&mut self) -> Vec<RpkiRx> {
        let mut told = Vec::new();
        while let Ok(msg) = self.vrf.rpki_rx.try_recv() {
            told.push(msg.clone());
            self.vrf.process_rpki_msg(msg);
        }
        told
    }

    /// The Loc-RIB row of `prefix` from `from`.
    fn row(&self, prefix: &str, from: usize) -> Option<BgpRib> {
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.vrf.shard.v4.0.get(&p),
            IpNet::V6(p) => self.vrf.shard.v6.0.get(&p),
        };
        rows.and_then(|rows| rows.iter().find(|row| row.ident == from).cloned())
    }

    /// The state on the Loc-RIB row of `prefix` from `from`; `None`
    /// when inbound policy kept the route out.
    fn state(&self, prefix: &str, from: usize) -> Option<RpkiState> {
        self.row(prefix, from).map(|row| row.rpki.origin)
    }

    /// The state on the Adj-RIB-In row of `prefix` from `from`.
    fn received(&self, prefix: &str, from: usize) -> Option<RpkiState> {
        let adj_in = self.vrf.shard.adj_in(from)?;
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => adj_in.v4.0.get(&p),
            IpNet::V6(p) => adj_in.v6.0.get(&p),
        };
        rows.and_then(|rows| rows.first())
            .map(|row| row.rpki.origin)
    }

    /// Whether `prefix` is installed in the VRF's table, after
    /// everything sent to the RIB.
    fn installed(&mut self, prefix: &str) -> bool {
        while let Ok(m) = self.rib.try_recv() {
            match m.msg {
                crate::rib::Message::Ipv4Add { prefix, .. } => {
                    self.fib.insert(IpNet::V4(prefix), true);
                }
                crate::rib::Message::Ipv4Del { prefix, .. } => {
                    self.fib.insert(IpNet::V4(prefix), false);
                }
                crate::rib::Message::Ipv6Add { prefix, .. } => {
                    self.fib.insert(IpNet::V6(prefix), true);
                }
                crate::rib::Message::Ipv6Del { prefix, .. } => {
                    self.fib.insert(IpNet::V6(prefix), false);
                }
                _ => {}
            }
        }
        self.fib
            .get(&prefix.parse::<IpNet>().unwrap())
            .copied()
            .unwrap_or(false)
    }

    /// Whether `prefix` is exported to the VPN tables, after everything
    /// sent to the default instance.
    fn exported(&mut self, prefix: &str) -> bool {
        while let Ok(msg) = self.global.try_recv() {
            let (prefix, on) = match msg {
                BgpGlobalMsg::Export { prefix, .. } => (IpNet::V4(prefix), true),
                BgpGlobalMsg::WithdrawExport { prefix, .. } => (IpNet::V4(prefix), false),
                BgpGlobalMsg::ExportV6 { prefix, .. } => (IpNet::V6(prefix), true),
                BgpGlobalMsg::WithdrawExportV6 { prefix, .. } => (IpNet::V6(prefix), false),
                _ => continue,
            };
            self.export_msgs += 1;
            self.exported.insert(prefix, on);
        }
        self.exported
            .get(&prefix.parse::<IpNet>().unwrap())
            .copied()
            .unwrap_or(false)
    }

    /// Whether `to` holds `prefix` in its Adj-RIB-Out.
    fn advertised(&self, prefix: &str, to: usize) -> bool {
        let peer = self.vrf.peers.get_by_idx(to).unwrap();
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => peer.adj_out.v4.0.contains_key(&p),
            IpNet::V6(p) => peer.adj_out.v6.0.contains_key(&p),
        }
    }
}

/// Make `vrps` (prefix, max-length, origin AS) the static VRPs, and let
/// each of `vrfs` act on what the RPKI task tells it.
fn vrps(rpki: &mut Rpki, vrps: &[(&str, u8, u32)], vrfs: &mut [&mut Vrf]) {
    rpki.set_statics_for_test(vrps);
    for vrf in vrfs.iter_mut() {
        vrf.deliver();
    }
}

/// `match rpki <state>` → deny, anything else permitted.
fn deny(state: RpkiState) -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).match_rpki = Some(state);
    list.entry(10).action = PolicyAction::Deny;
    list.entry(20).action = PolicyAction::Permit;
    list
}

/// Bind `list` as `peer`'s policy for `fam` in direction `dir`.
fn bind(peer: &mut Peer, fam: AfiSafi, dir: InOut, list: PolicyList) {
    let slot = peer.policy_list_slot(fam, dir);
    slot.name = Some("P".to_string());
    slot.policy_list = Some(list);
}

/// A route a neighbor of the VRF sends is given its state on receipt,
/// on the Adj-RIB-In row and on the Loc-RIB row, in both families,
/// against the daemon's VRPs. Nothing but a policy acts on it: an
/// invalid route is installed in the VRF's table and exported like any
/// other.
#[tokio::test]
async fn a_route_received_in_a_vrf_is_given_its_state() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |_| {});
    vrps(
        &mut rpki,
        &[
            ("192.0.2.0/24", 24, 65001),
            ("198.51.100.0/24", 24, 65009),
            ("2001:db8:1::/48", 48, 65001),
            ("2001:db8:2::/48", 48, 65009),
        ],
        &mut [&mut red],
    );
    assert!(red.vrf.shard.rpki.active());

    for (prefix, nh, want) in [
        (P4, NH4, Valid),
        ("198.51.100.0/24", NH4, Invalid),
        ("203.0.113.0/24", NH4, NotFound),
        (P6, NH6, Valid),
        ("2001:db8:2::/48", NH6, Invalid),
        ("2001:db8:3::/48", NH6, NotFound),
    ] {
        red.announce(ce, prefix, "65002 65001", nh);
        assert_eq!(red.state(prefix, ce), Some(want), "{prefix}");
        assert_eq!(red.received(prefix, ce), Some(want), "{prefix}");
        assert!(red.installed(prefix), "{prefix} is installed");
        assert!(red.exported(prefix), "{prefix} is exported");
    }
}

/// A VRF's task that was given no handle validates nothing: every route
/// is not-found although the daemon has VRPs.
#[tokio::test]
async fn a_vrf_that_is_not_attached_finds_nothing() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::unattached("red");
    let ce = red.peer(NH4, 65002, |_| {});
    vrps(&mut rpki, &[("192.0.2.0/24", 24, 65009)], &mut [&mut red]);
    assert!(!red.vrf.shard.rpki.active());
    red.announce(ce, P4, "65002 65001", NH4);
    assert_eq!(red.state(P4, ce), Some(NotFound));
    assert_eq!(red.received(P4, ce), Some(NotFound));
}

/// The origin of a route with an empty AS_PATH — one a neighbor in the
/// VRF's own AS originated — is the AS the VRF's task was started with.
#[tokio::test]
async fn an_empty_path_in_a_vrf_is_validated_against_the_vrfs_as() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ibgp = red.peer("10.0.0.3", 65000, |_| {});
    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65001)],
        &mut [&mut red],
    );
    red.announce(ibgp, P4, "", "10.0.0.3");
    red.announce(ibgp, P6, "", NH6);
    assert_eq!(red.state(P4, ibgp), Some(Valid));
    assert_eq!(red.state(P6, ibgp), Some(Invalid));
}

/// The reason for the subscription: with `match rpki invalid` → deny on
/// a neighbor of the VRF, a VRP goes and the route it made invalid
/// comes in, is installed in the VRF's table and exported to the VPN
/// tables; the VRP comes back and all three are undone. From the
/// Adj-RIB-In, with no Route Refresh to the neighbor.
#[tokio::test]
async fn a_change_of_vrps_runs_a_vrf_neighbors_policy_again() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |peer| {
        bind(peer, V4U, InOut::Input, deny(Invalid));
        bind(peer, V6U, InOut::Input, deny(Invalid));
    });
    let other = red.peer("10.0.0.4", 65004, |_| {});
    let invalid = [("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)];
    vrps(&mut rpki, &invalid, &mut [&mut red]);
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, "65002 65001", nh);
        assert_eq!(red.state(prefix, ce), None, "{prefix} is kept out");
        assert_eq!(red.received(prefix, ce), Some(Invalid), "{prefix}");
        assert!(!red.installed(prefix), "{prefix}");
        assert!(!red.exported(prefix), "{prefix}");
    }

    // The VRPs go: not-found, permitted.
    vrps(&mut rpki, &[], &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.state(prefix, ce), Some(NotFound), "{prefix}");
        assert!(red.installed(prefix), "{prefix} is installed");
        assert!(red.exported(prefix), "{prefix} is exported");
        assert!(red.advertised(prefix, other), "{prefix} is advertised");
    }

    // VRPs that name the origin: valid, still permitted.
    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)],
        &mut [&mut red],
    );
    for prefix in [P4, P6] {
        assert_eq!(red.state(prefix, ce), Some(Valid), "{prefix}");
        assert!(red.installed(prefix), "{prefix}");
        assert!(red.exported(prefix), "{prefix}");
    }

    // And the first ones again: invalid, out of all three.
    vrps(&mut rpki, &invalid, &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.state(prefix, ce), None, "{prefix} is out");
        assert_eq!(red.received(prefix, ce), Some(Invalid), "{prefix}");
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

/// Where no policy of the VRF looks at the state, a change of it is
/// written on the rows and nothing else happens: nothing is installed
/// again, exported again or advertised again.
#[tokio::test]
async fn a_state_no_policy_of_the_vrf_looks_at_is_updated_in_place() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |_| {});
    let other = red.peer("10.0.0.4", 65004, |_| {});
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, "65002 65001", nh);
        assert!(red.installed(prefix));
        assert!(red.exported(prefix));
    }
    let before: Vec<BgpRib> = [P4, P6].map(|p| red.row(p, ce).unwrap()).to_vec();
    let exports_before = red.export_msgs;

    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)],
        &mut [&mut red],
    );
    for (prefix, old) in [P4, P6].iter().zip(&before) {
        let row = red.row(prefix, ce).unwrap();
        assert_eq!(row.rpki.origin, Invalid, "{prefix}");
        assert_eq!(red.received(prefix, ce), Some(Invalid), "{prefix}");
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

/// Each VRF has a subscription of its own, under its own name, beside
/// the default instance's: all are told of a change, and a VRF without
/// the policy keeps the route another VRF's policy drops.
#[tokio::test]
async fn each_vrf_is_told_and_acts_by_its_own_policy() {
    let mut rpki = Rpki::for_test();
    // The default instance's subscription, as `Bgp::rpki_attach` makes it.
    let (tx, mut default_rx) = mpsc::unbounded_channel();
    rpki.tx
        .send(crate::rpki::Message::Subscribe {
            who: "bgp".to_string(),
            tx,
        })
        .unwrap();
    let mut red = Vrf::new("red", &mut rpki);
    let mut blue = Vrf::new("blue", &mut rpki);
    assert_eq!(red.vrf.rpki_subscriber(), "bgp-vrf:red");
    assert_eq!(blue.vrf.rpki_subscriber(), "bgp-vrf:blue");
    assert_eq!(default_rx.try_recv(), Ok(RpkiRx::ChangedAll));
    assert_eq!(default_rx.try_recv(), Ok(RpkiRx::AspaChangedAll));

    let red_ce = red.peer(NH4, 65002, |peer| {
        bind(peer, V4U, InOut::Input, deny(Invalid));
    });
    let blue_ce = blue.peer(NH4, 65002, |_| {});
    red.announce(red_ce, P4, "65002 65001", NH4);
    blue.announce(blue_ce, P4, "65002 65001", NH4);
    assert_eq!(red.state(P4, red_ce), Some(NotFound));
    assert_eq!(blue.state(P4, blue_ce), Some(NotFound));

    rpki.set_statics_for_test(&[("192.0.2.0/24", 24, 65009)]);
    let change = RpkiRx::Changed {
        v4: ["192.0.2.0/24".parse().unwrap()].into(),
        v6: [].into(),
    };
    assert_eq!(default_rx.try_recv().as_ref(), Ok(&change));
    assert_eq!(red.deliver(), std::slice::from_ref(&change));
    assert_eq!(blue.deliver(), std::slice::from_ref(&change));
    assert!(default_rx.try_recv().is_err(), "each is told once");

    assert_eq!(red.state(P4, red_ce), None, "red's policy drops it");
    assert!(!red.installed(P4));
    assert!(!red.exported(P4));
    assert_eq!(blue.state(P4, blue_ce), Some(Invalid), "blue keeps it");
    assert!(blue.installed(P4));
    assert!(blue.exported(P4));
}

/// A VRF's task that is started again under the same name takes the
/// place of the one that ended: it is told, once.
#[tokio::test]
async fn a_vrf_started_again_takes_the_place_of_the_old_task() {
    let mut rpki = Rpki::for_test();
    let old = Vrf::new("red", &mut rpki);
    drop(old);
    let mut red = Vrf::new("red", &mut rpki);
    rpki.set_statics_for_test(&[("192.0.2.0/24", 24, 65009)]);
    assert_eq!(red.deliver().len(), 1);
    assert!(red.vrf.shard.rpki.active());
}

/// `match rpki` on an outbound policy of a VRF neighbor: the route
/// stays in the VRF's table whatever its state, and is advertised to
/// that neighbor or withdrawn from it as the state changes.
#[tokio::test]
async fn a_vrf_neighbors_outbound_policy_follows_a_change_of_state() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |_| {});
    let strict = red.peer("10.0.0.4", 65004, |peer| {
        bind(peer, V4U, InOut::Output, deny(Invalid));
        bind(peer, V6U, InOut::Output, deny(Invalid));
    });
    let open = red.peer("10.0.0.5", 65005, |_| {});
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce(ce, prefix, "65002 65001", nh);
        assert!(red.advertised(prefix, strict), "{prefix}");
        assert!(red.advertised(prefix, open), "{prefix}");
    }

    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)],
        &mut [&mut red],
    );
    for prefix in [P4, P6] {
        assert_eq!(red.state(prefix, ce), Some(Invalid), "{prefix} stays in");
        assert!(red.installed(prefix), "{prefix}");
        assert!(!red.advertised(prefix, strict), "{prefix} is withdrawn");
        assert!(red.advertised(prefix, open), "{prefix}");
    }

    vrps(&mut rpki, &[], &mut [&mut red]);
    for prefix in [P4, P6] {
        assert_eq!(red.state(prefix, ce), Some(NotFound), "{prefix}");
        assert!(red.advertised(prefix, strict), "{prefix} is advertised");
        assert!(red.advertised(prefix, open), "{prefix}");
    }
}

/// A route imported into the VRF from the VPN tables was not received
/// from a neighbor of the VRF: it is not validated there, whatever the
/// VRPs say and however they change. Validation happens where a route
/// is learned from a neighbor.
#[tokio::test]
async fn a_route_imported_into_a_vrf_is_not_validated() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    vrps(&mut rpki, &[("192.0.2.0/24", 24, 65009)], &mut [&mut red]);

    let prefix: ipnet::Ipv4Net = P4.parse().unwrap();
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("65001").unwrap()),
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
    let state = |red: &Vrf| {
        let rows = red
            .vrf
            .shard
            .v4
            .0
            .get(&prefix)
            .expect("the import is there");
        assert_eq!(rows.len(), 1);
        rows[0].rpki.origin
    };
    assert_eq!(state(&red), NotFound, "65001 is not the VRP's AS");

    vrps(&mut rpki, &[("192.0.2.0/24", 24, 65001)], &mut [&mut red]);
    assert_eq!(state(&red), NotFound);
}

/// A route the VRF originates itself — a `network`, a redistributed
/// route — is validated with the VRF's own AS as its origin, and a
/// change of the VRPs reaches it where it lies: nothing goes to the
/// RIB, nothing is exported again.
#[tokio::test]
async fn a_vrfs_own_route_is_validated_against_the_vrfs_as() {
    use crate::bgp::route::ORIGINATED_PEER;
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    vrps(
        &mut rpki,
        &[
            ("192.0.2.0/24", 24, 65000),
            ("2001:db8:1::/48", 48, 65009),
            ("10.20.0.0/16", 24, 65000),
            ("2001:db8:20::/48", 48, 65000),
        ],
        &mut [&mut red],
    );
    red.vrf.originate_self_network_v4(P4.parse().unwrap());
    red.vrf.originate_self_network_v6(P6.parse().unwrap());
    red.vrf.redist_inject_v4(
        crate::rib::RibType::Static,
        "10.20.1.0/24".parse().unwrap(),
        10,
    );
    red.vrf.redist_inject_v6(
        crate::rib::RibType::Static,
        "2001:db8:20:1::/64".parse().unwrap(),
        10,
    );
    red.vrf
        .originate_self_network_v4("203.0.113.0/24".parse().unwrap());
    let own = ORIGINATED_PEER;
    assert_eq!(red.state(P4, own), Some(Valid));
    assert_eq!(red.state(P6, own), Some(Invalid));
    assert_eq!(red.state("10.20.1.0/24", own), Some(Valid));
    // Longer than the VRP lets its AS announce.
    assert_eq!(red.state("2001:db8:20:1::/64", own), Some(Invalid));
    assert_eq!(red.state("203.0.113.0/24", own), Some(NotFound));
    assert!(red.exported(P4) && red.exported(P6));
    let (exports, row) = (red.export_msgs, red.row(P4, own).unwrap());
    while red.rib.try_recv().is_ok() {}

    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65000)],
        &mut [&mut red],
    );
    assert_eq!(red.state(P4, own), Some(Invalid));
    assert_eq!(red.state(P6, own), Some(Valid));
    assert_eq!(red.state("10.20.1.0/24", own), Some(NotFound));
    assert_eq!(red.state("2001:db8:20:1::/64", own), Some(NotFound));
    let now = red.row(P4, own).unwrap();
    assert!(std::sync::Arc::ptr_eq(&now.attr, &row.attr));
    assert_eq!(now.local_id, row.local_id);
    assert!(now.best_path);
    assert!(red.rib.try_recv().is_err(), "nothing was sent to the RIB");
    assert!(red.exported(P4) && red.exported(P6));
    assert_eq!(red.export_msgs, exports, "nothing was exported again");
}

/// An outbound policy of a VRF neighbor reads the state of a route the
/// VRF originates, and follows it: withdrawn when the VRPs make the
/// route invalid, advertised again when they no longer do.
#[tokio::test]
async fn a_vrf_neighbors_outbound_policy_follows_the_state_of_the_vrfs_own_route() {
    use crate::bgp::route::ORIGINATED_PEER;
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let strict = red.peer("10.0.0.4", 65004, |peer| {
        bind(peer, V4U, InOut::Output, deny(Invalid));
    });
    let open = red.peer("10.0.0.5", 65005, |_| {});
    // Two networks. (A route redistributed into a VRF is not sent to a
    // neighbor that is up already, with or without `rpki`.)
    red.vrf.originate_self_network_v4(P4.parse().unwrap());
    red.vrf
        .originate_self_network_v4("198.51.100.0/24".parse().unwrap());
    for prefix in [P4, "198.51.100.0/24"] {
        assert!(red.advertised(prefix, strict), "{prefix}");
        assert!(red.advertised(prefix, open), "{prefix}");
    }

    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65009), ("198.51.100.0/24", 24, 65009)],
        &mut [&mut red],
    );
    for prefix in [P4, "198.51.100.0/24"] {
        assert_eq!(
            red.state(prefix, ORIGINATED_PEER),
            Some(Invalid),
            "{prefix}"
        );
        assert!(!red.advertised(prefix, strict), "{prefix} is withdrawn");
        assert!(red.advertised(prefix, open), "{prefix}");
        assert!(red.exported(prefix), "{prefix} stays exported");
    }

    vrps(&mut rpki, &[], &mut [&mut red]);
    for prefix in [P4, "198.51.100.0/24"] {
        assert_eq!(
            red.state(prefix, ORIGINATED_PEER),
            Some(NotFound),
            "{prefix}"
        );
        assert!(red.advertised(prefix, strict), "{prefix} is advertised");
        assert!(red.exported(prefix), "{prefix}");
    }
}

/// RFC 8893 in a VRF: a CE neighbor with `local-as … replace-as` is sent
/// the VRF's own route with the substitute AS as its origin, and its
/// outbound policy reads the state of that origin — also after a change
/// of the VRPs that leaves the stored state as it was.
#[tokio::test]
async fn a_vrf_neighbor_with_replace_as_reads_the_state_of_the_substitute() {
    use crate::bgp::route::ORIGINATED_PEER;
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    vrps(&mut rpki, &[("192.0.2.0/24", 24, 65000)], &mut [&mut red]);
    let s = red.peer("10.0.0.4", 65004, |peer| {
        peer.config.local_as = Some(crate::bgp::peer::LocalAs {
            as_number: 65100,
            no_prepend: false,
            replace_as: true,
            dual_as: false,
        });
        bind(peer, V4U, InOut::Output, deny(Invalid));
    });
    let t = red.peer("10.0.0.5", 65005, |peer| {
        bind(peer, V4U, InOut::Output, deny(Invalid));
    });
    red.vrf.originate_self_network_v4(P4.parse().unwrap());
    assert_eq!(red.state(P4, ORIGINATED_PEER), Some(Valid));
    assert!(red.advertised(P4, t));
    assert!(!red.advertised(P4, s));

    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65000), ("192.0.2.0/24", 24, 65100)],
        &mut [&mut red],
    );
    assert_eq!(red.state(P4, ORIGINATED_PEER), Some(Valid));
    assert!(red.advertised(P4, s), "sent");
    assert!(red.advertised(P4, t));

    vrps(&mut rpki, &[("192.0.2.0/24", 24, 65000)], &mut [&mut red]);
    assert!(!red.advertised(P4, s), "withdrawn");
    assert!(red.advertised(P4, t));
}

/// The answer of a VRF's running task to a show command, given as the
/// manager hands it on: `vrf <name>` taken out, each word with its kind
/// (0 a node, 2 a list, 3 a list's key, 4 a leaf).
async fn show(tx: &mpsc::UnboundedSender<DisplayRequest>, words: &[(&str, i32)]) -> String {
    let paths = words
        .iter()
        .map(|(name, ymatch)| CommandPath {
            name: name.to_string(),
            ymatch: *ymatch,
            ..Default::default()
        })
        .collect();
    let (resp, mut rx) = mpsc::channel(1);
    tx.send(DisplayRequest {
        paths,
        json: false,
        resp,
    })
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("the task answers")
        .expect("with an output")
}

/// The title line of a route table while `rpki` is in use: moved over
/// by the column of validation codes. The legend above it is always
/// printed.
const WITH_COLUMN: &str = "\n     Network";

const SHOW: (&str, i32) = ("show", 0);
const BGP: (&str, i32) = ("bgp", 0);
const RPKI: (&str, i32) = ("rpki", 2);

/// The task as it runs. Its event loop reads what the RPKI task tells
/// it, and `show bgp vrf X rpki <state> [ipv4|ipv6]` is answered from
/// the VRF's own routes, with the column of validation codes that
/// `show bgp vrf X ipv4` has while `rpki` is in use.
#[tokio::test]
async fn a_running_vrf_task_follows_the_vrps_and_shows_the_states() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |_| {});
    red.announce(ce, P4, "65002 65001", NH4);
    red.announce(ce, P6, "65002 65001", NH6);
    let tx = red.vrf.show.tx.clone();
    let Vrf {
        vrf,
        inbox,
        rib: _rib,
        global: _global,
        ..
    } = red;
    let task = serve_vrf(vrf);

    // Nothing feeds the database: every route is not-found, and no
    // output has the column.
    let out = show(&tx, &[SHOW, BGP, RPKI, ("not-found", 3)]).await;
    assert!(out.contains(P4), "{out}");
    assert!(!out.contains(WITH_COLUMN), "{out}");
    let out = show(&tx, &[SHOW, BGP, ("ipv4", 2)]).await;
    assert!(out.contains(P4), "{out}");
    assert!(!out.contains(WITH_COLUMN), "{out}");

    // VRPs for another AS. The task is told in its event loop; a show
    // request sent after the change is answered after it.
    rpki.set_statics_for_test(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)]);
    let mut out = String::new();
    for _ in 0..200 {
        out = show(&tx, &[SHOW, BGP, RPKI, ("invalid", 3)]).await;
        if out.contains(P4) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(out.contains(WITH_COLUMN), "{out}");
    assert!(out.contains(&format!("I *>  {P4}")), "{out}");
    assert!(
        !out.contains(P6),
        "IPv4 unicast when no family is named: {out}"
    );

    let out = show(&tx, &[SHOW, BGP, RPKI, ("invalid", 3), ("ipv4", 4)]).await;
    assert!(out.contains(&format!("I *>  {P4}")), "{out}");
    let out = show(&tx, &[SHOW, BGP, RPKI, ("invalid", 3), ("ipv6", 4)]).await;
    assert!(out.contains(&format!("I *>  {P6}")), "{out}");
    assert!(!out.contains(P4), "{out}");
    for state in ["valid", "not-found"] {
        let out = show(&tx, &[SHOW, BGP, RPKI, (state, 3)]).await;
        assert!(!out.contains(P4), "{state}: {out}");
        assert!(out.contains(WITH_COLUMN), "{state}: {out}");
    }
    // The table of the VRF has the column too.
    let out = show(&tx, &[SHOW, BGP, ("ipv4", 2)]).await;
    assert!(out.contains(&format!("I *>  {P4}")), "{out}");
    let out = show(&tx, &[SHOW, BGP, ("ipv6", 2)]).await;
    assert!(out.contains(&format!("I *>  {P6}")), "{out}");

    inbox.send(BgpVrfMsg::Shutdown).unwrap();
    drop(task);
}

// The verification of AS_PATHs against the ASPA records, in the same
// lab.
#[path = "aspa.rs"]
mod aspa;

#[path = "nexthops.rs"]
mod nexthops;

/// A VRF neighbor with `rpki accept-state-community`: in a VRF without
/// VRPs its routes have the state their community says; in a VRF with
/// VRPs the VRF validates them itself.
#[tokio::test]
async fn a_vrf_neighbor_accepting_the_state_community() {
    let invalid = |attr: &mut BgpAttr| {
        attr.ecom = Some(
            [bgp_packet::ExtCommunityValue::origin_validation_state(2)]
                .into_iter()
                .collect(),
        );
    };
    let accept = |peer: &mut Peer| peer.config.rpki_accept_state_community = true;

    let mut blue = Vrf::unattached("blue");
    let ce = blue.peer(NH4, 65002, accept);
    let other = blue.peer("10.0.0.3", 65003, |_| {});
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        blue.announce_with(ce, prefix, "65002 65001", nh, invalid);
        assert_eq!(blue.state(prefix, ce), Some(Invalid), "{prefix}");
        assert_eq!(blue.received(prefix, ce), Some(Invalid), "{prefix}");
    }
    blue.announce_with(other, "198.51.100.0/24", "65003 65001", "10.0.0.3", invalid);
    assert_eq!(blue.state("198.51.100.0/24", other), Some(NotFound));

    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, accept);
    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)],
        &mut [&mut red],
    );
    for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
        red.announce_with(ce, prefix, "65002 65001", nh, invalid);
        assert_eq!(red.state(prefix, ce), Some(Valid), "{prefix}");
    }
}

/// A VRF neighbor with `rpki send-state-community` is sent each route of
/// the VRF with its state in the community; another is sent it without.
#[tokio::test]
async fn a_vrf_neighbor_sent_the_state_community() {
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let ce = red.peer(NH4, 65002, |_| {});
    let s = red.peer("10.0.0.4", 65004, |peer| {
        peer.config.rpki_send_state_community = true;
    });
    let t = red.peer("10.0.0.5", 65005, |_| {});
    vrps(
        &mut rpki,
        &[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65009)],
        &mut [&mut red],
    );
    let states = |red: &Vrf, prefix: &str, to: usize| -> Vec<String> {
        let peer = red.vrf.peers.get_by_idx(to).unwrap();
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => peer.adj_out.v4.0.get(&p),
            IpNet::V6(p) => peer.adj_out.v6.0.get(&p),
        };
        rows.expect("sent")[0]
            .attr
            .ecom
            .as_ref()
            .map(|ecom| {
                ecom.0
                    .iter()
                    .filter(|v| v.is_origin_validation_state())
                    .map(|v| v.to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    for (prefix, nh, want) in [
        (P4, NH4, "rpki-state:valid"),
        (P6, NH6, "rpki-state:invalid"),
    ] {
        red.announce(ce, prefix, "65002 65001", nh);
        assert_eq!(states(&red, prefix, s), [want], "{prefix}");
        assert!(states(&red, prefix, t).is_empty(), "{prefix}");
    }
}

/// `match rpki` in an export policy of the VRF: a route of a neighbor and
/// one of the VRF's own are exported, or withdrawn, as their state changes,
/// and stay in the VRF's table. A route whose state no VRP changed is not
/// exported again.
#[tokio::test]
async fn an_export_policy_follows_a_change_of_state() {
    use crate::bgp::vrf::{VrfPolicyDir, VrfPolicyTable, VrfPolicyUse};
    let mut rpki = Rpki::for_test();
    let mut red = Vrf::new("red", &mut rpki);
    let places = [VrfPolicyTable::Ipv4, VrfPolicyTable::Ipv6]
        .map(|table| VrfPolicyUse::new(table, VrfPolicyDir::Export));
    let names = places.map(|at| (at, "P".to_string())).into();
    red.vrf.process_global_msg(BgpVrfMsg::Policies(names));
    for (ident, policy_type) in places.map(VrfPolicyUse::watch) {
        red.vrf
            .process_policy_msg(crate::policy::PolicyRx::PolicyList {
                name: "P".to_string(),
                ident,
                policy_type,
                policy_list: Some(deny(Invalid)),
            });
    }
    // The export is to the VPN tables: the EVPN one has no policy here.
    let vpn = |red: &mut Vrf| {
        let mut told = BTreeMap::new();
        while let Ok(msg) = red.global.try_recv() {
            let (to, prefix, on) = match msg {
                BgpGlobalMsg::Export { to, prefix, .. } => (to, prefix.to_string(), true),
                BgpGlobalMsg::WithdrawExport { to, prefix, .. } => (to, prefix.to_string(), false),
                BgpGlobalMsg::ExportV6 { to, prefix, .. } => (to, prefix.to_string(), true),
                BgpGlobalMsg::WithdrawExportV6 { to, prefix, .. } => {
                    (to, prefix.to_string(), false)
                }
                _ => continue,
            };
            if to.vpn() {
                told.insert(prefix, on);
            }
        }
        told
    };
    let all = |on: bool, prefixes: &[&str]| -> BTreeMap<String, bool> {
        prefixes.iter().map(|p| (p.to_string(), on)).collect()
    };
    let (own4, own6, other) = ("198.51.100.0/24", "2001:db8:2::/48", "203.0.113.0/24");
    let ce = red.peer(NH4, 65002, |_| {});
    red.announce(ce, P4, "65002 65001", NH4);
    red.announce(ce, P6, "65002 65001", NH6);
    red.vrf.originate_self_network_v4(own4.parse().unwrap());
    red.vrf.originate_self_network_v6(own6.parse().unwrap());
    red.vrf.originate_self_network_v4(other.parse().unwrap());
    assert_eq!(vpn(&mut red), all(true, &[P4, P6, own4, own6, other]));

    let covered = [P4, P6, own4, own6];
    vrps(
        &mut rpki,
        &[
            (P4, 24, 65009),
            (P6, 48, 65009),
            (own4, 24, 65009),
            (own6, 48, 65009),
        ],
        &mut [&mut red],
    );
    assert_eq!(vpn(&mut red), all(false, &covered));
    assert_eq!(red.state(P4, ce), Some(Invalid), "it stays in the VRF");
    vrps(&mut rpki, &[], &mut [&mut red]);
    assert_eq!(vpn(&mut red), all(true, &covered));
}
