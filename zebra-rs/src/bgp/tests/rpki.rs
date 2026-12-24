//! RPKI origin validation, end to end inside one BGP instance: a
//! received route is given its state, `match rpki` acts on it, and a
//! change of the VRPs is followed from the Adj-RIB-In — at one shard and
//! with a pool.
//!
//! The RPKI task is the real one, driven by hand: the VRPs are installed
//! the way a commit of `rpki static` installs them, and what it tells
//! its subscribers goes down the channel `Bgp::rpki_attach` opened.

use super::*;
use crate::bgp::nht::NhtDep;
use crate::bgp::peer::{Peer, PeerType, State};
use crate::bgp::route::{
    BgpRib, Ipv4SyncCursor, route_from_peer, route_sync_ipv4, route_sync_ipv6, route_sync_v4_chunk,
};
use crate::policy::{PolicyAction, PolicyList};
use crate::rib::client::RibInbound;
use crate::rib::nht::NexthopResolution;
use crate::rpki::{Rpki, RpkiState};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Ipv6Nlri, MpReachAttr,
    Origin, Safi, UpdatePacket,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc;

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};
const V6U: AfiSafi = AfiSafi {
    afi: Afi::Ip6,
    safi: Safi::Unicast,
};

use RpkiState::{Invalid, NotFound, Valid};

/// One BGP instance in AS 65000, the RPKI task it is attached to, and
/// what it has asked the RIB to install.
struct Lab {
    bgp: Bgp,
    rpki: Rpki,
    rib: mpsc::UnboundedReceiver<RibInbound>,
    /// Whether each prefix is installed, as far as the RIB was told.
    fib: BTreeMap<IpNet, bool>,
}

impl Lab {
    /// A lab with `n` shards: the inline one for 1, a pool above.
    fn new(n: usize) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        let ctx = crate::context::ProtoContext::default_table(client);
        let (rib_tx, rib_out_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, sub_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(rib_out_rx));
        Box::leak(Box::new(sub_inbound_rx));
        let subscriber = crate::config::RibSubscriber::for_test(
            rib_tx,
            rib_inbound_tx,
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1)),
        );
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        let mut bgp = Bgp::new(
            ctx,
            rib_rx,
            subscriber,
            policy_tx,
            None,
            None,
            mpsc::channel(1).0,
        );
        bgp.router_id = ROUTER_ID;
        if n > 1 {
            let (tx, rx) = mpsc::unbounded_channel();
            bgp.shards = Some(crate::bgp::shard::pool::ShardPool::spawn(
                (0..n).map(|_| Default::default()).collect(),
                tx,
            ));
            bgp.shard_results_rx = rx;
        }
        // As `spawn_bgp` does, and then the configuration: the AS number
        // reaches the instance after it is attached.
        let rpki = Rpki::for_test();
        bgp.rpki_attach(rpki.handle());
        bgp.asn = 65000;
        bgp.shard.rpki.set_local_as(65000);
        let mut lab = Self {
            bgp,
            rpki,
            rib: inbound_rx,
            fib: BTreeMap::new(),
        };
        // The task answers a subscription with `ChangedAll` and
        // `AspaChangedAll`: take them in here, so that a scenario sees
        // only what its own changes send.
        lab.rpki.pump_for_test();
        let mut first = Vec::new();
        while let Ok(msg) = lab.bgp.rpki_rx.try_recv() {
            first.push(msg.clone());
            lab.bgp.process_rpki_msg(msg);
        }
        assert_eq!(
            first,
            [
                crate::rpki::RpkiRx::ChangedAll,
                crate::rpki::RpkiRx::AspaChangedAll
            ]
        );
        lab
    }

    /// An Established neighbor at `addr` in AS `remote_as`, with IPv4
    /// and IPv6 unicast, in its update groups. `policy` may bind its
    /// policies first: the outbound one is part of what groups it.
    fn peer(&mut self, addr: &str, remote_as: u32, policy: impl FnOnce(&mut Peer)) -> usize {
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
            crate::context::ProtoContext::default_table_no_rib(),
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
        self.bgp.peers.insert(ip, peer);
        let id = self.bgp.peers.get(&ip).unwrap().ident;
        self.bgp.peers.membership_enroll(id);
        crate::bgp::update_group::attach(
            &mut self.bgp.update_groups,
            &mut self.bgp.peers,
            id,
            ROUTER_ID,
            false,
        );
        // The IPv4 unicast ingress runs inbound policy in the shard,
        // from the snapshot a policy resolve replicates.
        self.bgp.shard_replace_in_policy(id);
        id
    }

    /// Run one UPDATE through `route_from_peer()` with next hop
    /// tracking, as the neighbor's FSM does.
    fn receive(&mut self, id: usize, packet: UpdatePacket) {
        let (mut top, peers, shards) = split(&mut self.bgp);
        route_from_peer(id, packet, &mut top, peers, shards);
    }

    /// The session-up dump toward `to`: what a neighbor is sent of the
    /// routes that were there before it. With a pool each shard sends
    /// its own slice of the IPv4 unicast table, and main records what
    /// went when the shards answer (`settle`).
    fn sync(&mut self, to: usize) {
        if self.bgp.shards.is_some() {
            self.bgp.broadcast_dump_v4(to).expect("the pool dumps");
        }
        let (mut top, peers, shards) = split(&mut self.bgp);
        let peer = peers.get_mut_by_idx(to).unwrap();
        if shards.is_none() {
            route_sync_ipv4(peer, &mut top);
        }
        route_sync_ipv6(peer, &mut top);
    }

    /// The IPv4 unicast session-up dump through the resumable cursor,
    /// one prefix a step: what a neighbor gets at one shard when the
    /// table is too large to send in one go.
    fn sync_in_chunks(&mut self, to: usize) {
        let keys: Vec<Ipv4Net> = self.bgp.shard.v4.1.iter().map(|(p, _)| p).collect();
        self.bgp.peers.get_mut_by_idx(to).unwrap().sync_v4 = Some(Ipv4SyncCursor::new(keys, false));
        loop {
            let (mut top, peers, _) = split(&mut self.bgp);
            if route_sync_v4_chunk(peers.get_mut_by_idx(to).unwrap(), &mut top, 1) {
                break;
            }
        }
    }

    /// Make `list` the inbound IPv4 unicast policy of `of`, as a commit
    /// that resolves a policy does: the shards get the new snapshot and
    /// the routes the neighbor sent are run through it again.
    async fn rebind_in(&mut self, of: usize, list: PolicyList) {
        let peer = self.bgp.peers.get_mut_by_idx(of).unwrap();
        bind(peer, V4U, InOut::Input, list);
        self.bgp.shard_replace_in_policy(of);
        crate::bgp::peer::apply_soft_in_peer(&mut self.bgp, of);
        self.settle().await;
    }

    /// Make `list` the outbound policy of `of` in both families, and
    /// run what it is advertised through it again.
    async fn rebind_out(&mut self, of: usize, list: PolicyList) {
        let peer = self.bgp.peers.get_mut_by_idx(of).unwrap();
        bind(peer, V4U, InOut::Output, list.clone());
        bind(peer, V6U, InOut::Output, list);
        peer.rebuild_out_policy();
        crate::bgp::peer::apply_soft_out_peer(&mut self.bgp, of);
        self.settle().await;
    }

    /// Let the pool, if there is one, finish with everything sent to it
    /// and main with every answer. A re-validation takes two rounds —
    /// the rows to receive again go back to their shards — and a third
    /// costs nothing.
    async fn settle(&mut self) {
        if self.bgp.shards.is_none() {
            return;
        }
        for _ in 0..3 {
            let mut barriers = Vec::new();
            self.bgp.shards.as_ref().unwrap().broadcast(|| {
                let (reply, rx) = tokio::sync::oneshot::channel();
                barriers.push(rx);
                crate::bgp::shard::ShardMsg::CountAdjInV4All { reply }
            });
            for rx in barriers {
                tokio::time::timeout(Duration::from_secs(5), rx)
                    .await
                    .expect("the pool answers")
                    .unwrap();
            }
            while let Ok(result) = self.bgp.shard_results_rx.try_recv() {
                self.bgp.process_shard_result(result);
            }
        }
    }

    /// `from` sends `prefix` with AS_PATH `path` and next hop `nh`.
    async fn announce(&mut self, from: usize, prefix: &str, path: &str, nh: &str) {
        self.announce_only(from, prefix, path, nh);
        self.settle().await;
    }

    /// [`Self::announce_only`] with the attribute changed by `edit` first.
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
        self.receive(from, packet);
    }

    /// [`Self::announce`] without waiting for the pool.
    fn announce_only(&mut self, from: usize, prefix: &str, path: &str, nh: &str) {
        self.announce_with(from, prefix, path, nh, |_| {});
    }

    /// A RIB next hop reply: `nh` resolves, or stops resolving.
    async fn resolve(&mut self, nh: &str, reachable: bool) {
        let resolution = NexthopResolution {
            reachable,
            metric: 0,
            nexthops: Vec::new(),
            covering: None,
            shortest: None,
            vxlan: false,
            via: Default::default(),
        };
        self.bgp
            .nht_handle_update(0, nh.parse().unwrap(), &resolution);
        self.settle().await;
    }

    /// Make `vrps` (prefix, max-length, origin AS) the static VRPs, and
    /// let BGP act on what the RPKI task tells it. Returns what it told.
    async fn vrps(&mut self, vrps: &[(&str, u8, u32)]) -> Vec<crate::rpki::RpkiRx> {
        self.rpki.set_statics_for_test(vrps);
        self.deliver().await
    }

    /// Hand BGP every message of the RPKI task, and settle.
    async fn deliver(&mut self) -> Vec<crate::rpki::RpkiRx> {
        let mut told = Vec::new();
        while let Ok(msg) = self.bgp.rpki_rx.try_recv() {
            told.push(msg.clone());
            self.bgp.process_rpki_msg(msg);
        }
        self.settle().await;
        told
    }

    /// The Loc-RIB row of `prefix` from `from`, in the table main reads
    /// (its replica of the pool's for IPv4 at N>1).
    fn row(&self, prefix: &str, from: usize) -> Option<BgpRib> {
        let rows = match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4.0.get(&p),
            IpNet::V6(p) => self.bgp.shard.v6.0.get(&p),
        };
        rows.and_then(|rows| rows.iter().find(|row| row.ident == from).cloned())
    }

    /// The state on the Loc-RIB row of `prefix` from `from`; `None`
    /// when inbound policy kept the route out.
    fn state(&self, prefix: &str, from: usize) -> Option<RpkiState> {
        self.row(prefix, from).map(|row| row.rpki.origin)
    }

    /// The state on the selected row of `prefix`.
    fn best_state(&self, prefix: &str) -> Option<RpkiState> {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => self.bgp.shard.v4.1.get(&p).map(|row| row.rpki.origin),
            IpNet::V6(p) => self.bgp.shard.v6.1.get(&p).map(|row| row.rpki.origin),
        }
    }

    /// The Adj-RIB-In row of `prefix` from `from`, wherever it lives.
    async fn received(&self, prefix: &str, from: usize) -> Option<BgpRib> {
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) if self.bgp.shards.is_some() => self
                .bgp
                .gather_adj_in_v4(from)
                .await
                .get(&p)
                .and_then(|rows| rows.first().cloned()),
            IpNet::V4(p) => self
                .bgp
                .shard
                .adj_in(from)
                .and_then(|a| a.v4.0.get(&p))
                .and_then(|rows| rows.first().cloned()),
            IpNet::V6(p) => self
                .bgp
                .shard
                .adj_in(from)
                .and_then(|a| a.v6.0.get(&p))
                .and_then(|rows| rows.first().cloned()),
        }
    }

    /// Whether `prefix` is installed, after everything sent to the RIB.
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

    /// Whether `to` holds `prefix` in its Adj-RIB-Out.
    fn advertised(&self, prefix: &str, to: usize) -> bool {
        let peer = self.bgp.peers.get_by_idx(to).unwrap();
        match prefix.parse::<IpNet>().unwrap() {
            IpNet::V4(p) => peer.adj_out.v4.0.contains_key(&p),
            IpNet::V6(p) => peer.adj_out.v6.0.contains_key(&p),
        }
    }
}

/// The route-level view of `bgp` with next hop tracking, its neighbors
/// and its pool.
fn split(
    bgp: &mut Bgp,
) -> (
    BgpTop<'_>,
    &mut PeerMap,
    Option<&crate::bgp::shard::pool::ShardPool>,
) {
    (
        BgpTop {
            router_id: &bgp.router_id,
            srv6_ipv6_export: None,
            local_rib: &mut bgp.local_rib,
            shard: &mut bgp.shard,
            tx: &bgp.tx,
            rib_client: &bgp.ctx.rib,
            attr_store: &mut bgp.attr_store,
            update_groups: &mut bgp.update_groups,
            interface_addrs: &bgp.interface_addrs,
            vrf_export: None,
            color_policy: None,
            flex_algo_routes: None,
            flex_algo_srv6_routes: None,
            vrf_import: None,
            nexthop_cache: Some(&mut bgp.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: bgp.as_sets_withdraw,
        },
        &mut bgp.peers,
        bgp.shards.as_ref(),
    )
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

const P4: &str = "192.0.2.0/24";
const P6: &str = "2001:db8:1::/48";
const NH4: &str = "10.0.0.2";
const NH6: &str = "2001:db8:ffff::2";

/// The shard counts every scenario runs at.
const SHARDS: [usize; 2] = [1, 2];

/// A received route is given its state on receipt, on the Adj-RIB-In
/// row and on the Loc-RIB row, in both families — and nothing but a
/// policy acts on it: an invalid route is selected, installed and
/// advertised like any other (RFC 8481 section 5).
#[tokio::test]
async fn a_received_route_is_given_its_state_and_nothing_else_changes() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        lab.vrps(&[
            ("192.0.2.0/24", 24, 65001),
            ("198.51.100.0/24", 24, 65009),
            ("2001:db8:1::/48", 48, 65001),
            ("2001:db8:2::/48", 48, 65009),
        ])
        .await;

        for (prefix, nh, want) in [
            (P4, NH4, Valid),
            ("198.51.100.0/24", NH4, Invalid),
            ("203.0.113.0/24", NH4, NotFound),
            (P6, NH6, Valid),
            ("2001:db8:2::/48", NH6, Invalid),
            ("2001:db8:3::/48", NH6, NotFound),
        ] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.state(prefix, a), Some(want), "{prefix} at N={n}");
            assert_eq!(lab.best_state(prefix), Some(want), "{prefix} at N={n}");
            assert_eq!(
                lab.received(prefix, a).await.map(|row| row.rpki.origin),
                Some(want),
                "Adj-RIB-In row of {prefix} at N={n}"
            );
            assert!(lab.installed(prefix), "{prefix} is installed at N={n}");
            assert!(lab.advertised(prefix, c), "{prefix} is advertised at N={n}");
        }
    }
}

/// While nothing is configured to feed the database every route is
/// not-found, whatever arrives.
#[tokio::test]
async fn without_rpki_every_route_is_not_found() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        assert!(!lab.bgp.shard.rpki.active());
        lab.announce(a, P4, "65002 65001", NH4).await;
        lab.announce(a, P6, "65002 65001", NH6).await;
        assert_eq!(lab.state(P4, a), Some(NotFound), "N={n}");
        assert_eq!(lab.state(P6, a), Some(NotFound), "N={n}");
    }
}

/// An instance that was never attached finds every route not-found
/// although the daemon has VRPs.
#[tokio::test]
async fn an_instance_that_is_not_attached_finds_nothing() {
    let mut lab = Lab::new(1);
    lab.bgp.shard.rpki = Default::default();
    let a = lab.peer(NH4, 65002, |_| {});
    lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
    lab.announce(a, P4, "65002 65001", NH4).await;
    assert_eq!(lab.state(P4, a), Some(NotFound));
}

/// A VRF's task is given the RPKI task's handle when the default
/// instance starts it, and subscribes for itself: its route table has
/// the column of validation codes as soon as `rpki` is in use. Nothing
/// is configured for it under the VRF.
#[tokio::test]
async fn a_vrf_task_is_attached_when_it_is_started() {
    let mut lab = Lab::new(1);
    assert!(lab.bgp.rpki_handle.is_some());
    let cfg = crate::bgp::vrf_config::BgpVrfConfig::default();
    let handle = lab.bgp.spawn_vrf_task("red", &cfg, 16, None, None);
    // The VRF's subscription reaches the RPKI task; the VRPs after it.
    lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;

    let show = |tx: tokio::sync::mpsc::UnboundedSender<crate::config::DisplayRequest>| async move {
        let paths = ["show", "bgp"]
            .iter()
            .map(|name| crate::config::CommandPath {
                name: name.to_string(),
                ..Default::default()
            })
            .collect();
        let (resp, mut rx) = mpsc::channel(1);
        tx.send(crate::config::DisplayRequest {
            paths,
            json: false,
            resp,
        })
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the VRF's task answers")
            .unwrap()
    };
    // The title line is moved over by the column of validation codes.
    let out = show(handle.show_tx.clone()).await;
    assert!(out.contains("\n     Network"), "{out}");

    // Without the handle a VRF's task has nothing to read.
    lab.bgp.rpki_handle = None;
    let bare = lab.bgp.spawn_vrf_task("blue", &cfg, 17, None, None);
    let out = show(bare.show_tx.clone()).await;
    assert!(out.contains("\n    Network"), "{out}");
}

/// The origin of a route with an empty AS_PATH — one originated inside
/// this AS, received over iBGP — is this instance's AS.
#[tokio::test]
async fn an_empty_path_is_validated_against_the_local_as() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let i = lab.peer("10.0.0.3", 65000, |_| {});
        lab.vrps(&[("192.0.2.0/24", 24, 65000), ("2001:db8:1::/48", 48, 65001)])
            .await;
        lab.announce(i, P4, "", "10.0.0.3").await;
        lab.announce(i, P6, "", NH6).await;
        assert_eq!(lab.state(P4, i), Some(Valid), "N={n}");
        assert_eq!(lab.state(P6, i), Some(Invalid), "N={n}");
    }
}

/// `match rpki invalid` with `action deny` on the inbound policy keeps
/// an invalid route out of the Loc-RIB and lets the others in. The
/// Adj-RIB-In keeps it either way.
#[tokio::test]
async fn inbound_policy_drops_what_it_matches() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for (prefix, nh) in [
            (P4, NH4),
            (P6, NH6),
            ("203.0.113.0/24", NH4),
            ("2001:db8:3::/48", NH6),
        ] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
        }
        assert_eq!(lab.state("203.0.113.0/24", a), Some(NotFound), "N={n}");
        assert_eq!(lab.state("2001:db8:3::/48", a), Some(NotFound), "N={n}");
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), None, "{prefix} is kept out at N={n}");
            assert!(!lab.installed(prefix), "{prefix} at N={n}");
            assert_eq!(
                lab.received(prefix, a).await.map(|row| row.rpki.origin),
                Some(Invalid),
                "the Adj-RIB-In keeps {prefix} at N={n}"
            );
        }
    }
}

/// The reason this is built: a VRP goes and the route it made invalid
/// comes back; a VRP comes and the route goes again — from the
/// Adj-RIB-In, with no UPDATE from the neighbor and no Route Refresh
/// to it (RFC 9324).
#[tokio::test]
async fn a_change_of_vrps_runs_inbound_policy_again() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
            bind(peer, V6U, InOut::Input, deny(Invalid));
        });
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        let invalid = [("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)];
        lab.vrps(&invalid).await;
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.state(prefix, a), None, "{prefix} at N={n}");
        }

        // The VRPs go: not-found, permitted. The IPv6 receive path asks
        // for a next hop only once policy has let the route in, so the
        // RIB's answer for it comes now.
        lab.vrps(&[]).await;
        lab.resolve(NH6, true).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} is installed at N={n}");
            assert!(lab.advertised(prefix, c), "{prefix} is advertised at N={n}");
        }

        // VRPs that name the origin: valid, still permitted.
        lab.vrps(&[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Valid), "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} at N={n}");
        }

        // And the first ones again: invalid, withdrawn.
        lab.vrps(&invalid).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), None, "{prefix} is out at N={n}");
            assert!(!lab.installed(prefix), "{prefix} is removed at N={n}");
            assert!(!lab.advertised(prefix, c), "{prefix} is withdrawn at N={n}");
        }

        let peer = lab.bgp.peers.get_by_idx(a).unwrap();
        assert_eq!(
            peer.counter[bgp_packet::BgpType::RouteRefresh as usize].sent,
            0,
            "no Route Refresh was sent at N={n}"
        );
    }
}

/// Where no policy looks at the state, a change of it is written on the
/// rows and nothing else happens: the route is not selected again, not
/// installed again and not advertised again.
#[tokio::test]
async fn a_state_no_policy_looks_at_is_updated_in_place() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert!(lab.installed(prefix));
        }
        let before: Vec<BgpRib> = [P4, P6].map(|p| lab.row(p, a).unwrap()).to_vec();
        // Drain what the RIB was sent so far.
        assert!(lab.installed(P4));
        let sent_before = lab.bgp.peers.get_by_idx(c).unwrap().adj_out.v4.0.len();

        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for (prefix, old) in [P4, P6].iter().zip(&before) {
            let row = lab.row(prefix, a).unwrap();
            assert_eq!(row.rpki.origin, Invalid, "{prefix} at N={n}");
            assert_eq!(lab.best_state(prefix), Some(Invalid), "{prefix} at N={n}");
            assert_eq!(
                lab.received(prefix, a).await.map(|row| row.rpki.origin),
                Some(Invalid),
                "{prefix} at N={n}"
            );
            // The row is the one that was there: same attribute, same
            // local id, still best.
            assert!(std::sync::Arc::ptr_eq(&row.attr, &old.attr), "{prefix}");
            assert_eq!(row.local_id, old.local_id, "{prefix}");
            assert!(row.best_path, "{prefix}");
            assert!(lab.advertised(prefix, c), "{prefix} at N={n}");
        }
        assert!(
            lab.rib.try_recv().is_err(),
            "nothing was sent to the RIB at N={n}"
        );
        assert_eq!(
            lab.bgp.peers.get_by_idx(c).unwrap().adj_out.v4.0.len(),
            sent_before
        );
    }
}

/// `match rpki` on an outbound policy: the route stays in the Loc-RIB
/// whatever its state, and is advertised or withdrawn as the state
/// changes — to the neighbor whose policy looks, not to the other.
#[tokio::test]
async fn outbound_policy_follows_a_change_of_state() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        let strict = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        let open = lab.peer("10.0.0.5", 65005, |_| {});
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert!(lab.advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(Invalid), "{prefix} at N={n}");
            assert!(lab.installed(prefix), "{prefix} stays installed at N={n}");
            assert!(!lab.advertised(prefix, strict), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, open), "{prefix} at N={n}");
        }

        lab.vrps(&[]).await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
            assert!(lab.advertised(prefix, strict), "{prefix} is back at N={n}");
        }
    }
}

/// Only the routes inside the changed VRP's prefix are looked at: one
/// outside it keeps the state it has, right or wrong.
#[tokio::test]
async fn only_the_routes_inside_a_changed_prefix_are_looked_at() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        for prefix in ["192.0.2.0/24", "192.0.2.128/25", "198.51.100.0/24"] {
            lab.announce(a, prefix, "65002 65001", NH4).await;
        }
        for prefix in [P6, "2001:db8:2::/48"] {
            lab.announce(a, prefix, "65002 65001", NH6).await;
        }
        lab.resolve(NH4, true).await;
        lab.resolve(NH6, true).await;

        let told = lab
            .vrps(&[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65009)])
            .await;
        assert_eq!(
            told,
            [crate::rpki::RpkiRx::Changed {
                v4: vec!["192.0.2.0/24".parse::<Ipv4Net>().unwrap()].into(),
                v6: vec![P6.parse::<Ipv6Net>().unwrap()].into(),
            }]
        );
        assert_eq!(lab.state("192.0.2.0/24", a), Some(Valid), "N={n}");
        // Longer than the VRP's max-length.
        assert_eq!(lab.state("192.0.2.128/25", a), Some(Invalid), "N={n}");
        assert_eq!(lab.state("198.51.100.0/24", a), Some(NotFound), "N={n}");
        assert_eq!(lab.state(P6, a), Some(Invalid), "N={n}");
        assert_eq!(lab.state("2001:db8:2::/48", a), Some(NotFound), "N={n}");
    }
}

/// A subscriber is first told that anything may have changed, and a
/// walk of every row puts right whatever a missed change left behind.
#[tokio::test]
async fn the_first_message_looks_at_every_route() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        // Validated against VRPs the instance was not told of: as if
        // the change had happened before the task saw the subscription.
        lab.rpki
            .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
        while lab.bgp.rpki_rx.try_recv().is_ok() {}
        lab.announce(a, P4, "65002 65001", NH4).await;
        lab.announce(a, "198.51.100.0/24", "65002 65001", NH4).await;
        lab.resolve(NH4, true).await;
        assert_eq!(lab.state(P4, a), Some(Valid), "N={n}");
        lab.rpki
            .set_statics_for_test(&[("198.51.100.0/24", 24, 65009)]);
        while lab.bgp.rpki_rx.try_recv().is_ok() {}
        assert_eq!(lab.state(P4, a), Some(Valid), "stale, at N={n}");
        assert_eq!(lab.state("198.51.100.0/24", a), Some(NotFound), "stale");

        lab.bgp.process_rpki_msg(crate::rpki::RpkiRx::ChangedAll);
        lab.settle().await;
        assert_eq!(lab.state(P4, a), Some(NotFound), "N={n}");
        assert_eq!(lab.state("198.51.100.0/24", a), Some(Invalid), "N={n}");
    }
}

/// A new subscription is answered with `ChangedAll` and
/// `AspaChangedAll`, which the lab's constructor has already taken off
/// the channel.
#[tokio::test]
async fn attaching_subscribes_to_the_rpki_task() {
    let rpki = Rpki::for_test();
    let mut lab = Lab::new(1);
    let mut second = Rpki::for_test();
    lab.bgp.rpki_attach(second.handle());
    assert!(lab.bgp.rpki_rx.try_recv().is_err(), "not yet seen");
    second.pump_for_test();
    assert_eq!(
        lab.bgp.rpki_rx.try_recv().ok(),
        Some(crate::rpki::RpkiRx::ChangedAll)
    );
    assert_eq!(
        lab.bgp.rpki_rx.try_recv().ok(),
        Some(crate::rpki::RpkiRx::AspaChangedAll)
    );
    // The task it was attached to before no longer reaches it.
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    assert!(lab.bgp.rpki_rx.try_recv().is_err());
    drop(rpki);
}

/// A route that inbound policy lets in again goes through next hop
/// tracking like a route just received: it waits for its next hop to
/// resolve, and it follows the next hop afterwards. The soft-in replay,
/// which this is not, would add the row as reachable and untracked.
#[tokio::test]
async fn a_route_let_in_again_has_its_next_hop_tracked() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
        });
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        let p: Ipv4Net = P4.parse().unwrap();
        let nh: IpAddr = NH4.parse().unwrap();
        let tracked = |lab: &Lab| {
            lab.bgp
                .nexthop_cache
                .entries
                .get(&(0, nh))
                .is_some_and(|e| e.deps.contains(&NhtDep::V4(p)))
        };

        // In, with its next hop resolved.
        lab.announce(a, P4, "65002 65001", NH4).await;
        lab.resolve(NH4, true).await;
        assert!(lab.installed(P4), "N={n}");
        assert!(tracked(&lab), "N={n}");

        // Invalid: out, and its next hop is no longer tracked.
        lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
        assert_eq!(lab.state(P4, a), None, "N={n}");
        assert!(!lab.installed(P4), "N={n}");
        assert!(!tracked(&lab), "the next hop was let go at N={n}");

        // Not-found: in again. The next hop is tracked again, and until
        // the RIB answers for it the route is neither installed nor
        // advertised.
        lab.vrps(&[]).await;
        assert_eq!(lab.state(P4, a), Some(NotFound), "N={n}");
        assert!(tracked(&lab), "the next hop is tracked again at N={n}");
        assert!(!lab.installed(P4), "held for its next hop at N={n}");
        assert!(!lab.advertised(P4, c), "held for its next hop at N={n}");

        lab.resolve(NH4, true).await;
        assert!(lab.installed(P4), "N={n}");
        assert!(lab.advertised(P4, c), "N={n}");

        // And it follows the next hop from here on.
        lab.resolve(NH4, false).await;
        assert!(!lab.installed(P4), "N={n}");
        assert!(!lab.advertised(P4, c), "N={n}");
    }
}

/// At N>1 a row to receive again travels from its shard to main and
/// back. If the neighbor sends the prefix again in between, the newer
/// route is the one that stays.
#[tokio::test]
async fn a_newer_update_is_not_overwritten_by_the_older_row() {
    let mut lab = Lab::new(2);
    let a = lab.peer(NH4, 65002, |peer| {
        bind(peer, V4U, InOut::Input, deny(Invalid));
    });
    lab.announce(a, P4, "65002 65001", NH4).await;
    lab.resolve(NH4, true).await;
    let path = |lab: &Lab| {
        lab.row(P4, a)
            .and_then(|row| row.attr.aspath.as_ref().map(|path| path.to_string()))
    };
    assert_eq!(path(&lab).as_deref(), Some("65002 65001"));

    // The VRPs change (valid now: permitted, and to be received again
    // because the neighbor's policy looks at the state) …
    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    while let Ok(msg) = lab.bgp.rpki_rx.try_recv() {
        lab.bgp.process_rpki_msg(msg);
    }
    // … and before the shard's answer is read, the neighbor sends the
    // prefix again with another path.
    lab.announce_only(a, P4, "65002 65003 65001", NH4);
    lab.settle().await;

    assert_eq!(path(&lab).as_deref(), Some("65002 65003 65001"));
    assert_eq!(lab.state(P4, a), Some(Valid));
    assert_eq!(
        lab.received(P4, a)
            .await
            .and_then(|row| row.attr.aspath.as_ref().map(|path| path.to_string()))
            .as_deref(),
        Some("65002 65003 65001"),
        "the Adj-RIB-In holds what the neighbor sent last"
    );
}

/// The same for a withdraw: the row handed to main is gone when it
/// comes back, and stays gone.
#[tokio::test]
async fn a_withdrawn_route_is_not_brought_back() {
    let mut lab = Lab::new(2);
    let a = lab.peer(NH4, 65002, |peer| {
        bind(peer, V4U, InOut::Input, deny(Invalid));
    });
    lab.announce(a, P4, "65002 65001", NH4).await;
    lab.resolve(NH4, true).await;
    assert!(lab.installed(P4));

    lab.rpki
        .set_statics_for_test(&[("192.0.2.0/24", 24, 65001)]);
    while let Ok(msg) = lab.bgp.rpki_rx.try_recv() {
        lab.bgp.process_rpki_msg(msg);
    }
    let mut packet = UpdatePacket::new();
    packet.ipv4_withdraw.push(Ipv4Nlri {
        id: 0,
        prefix: P4.parse().unwrap(),
    });
    lab.receive(a, packet);
    lab.settle().await;

    assert_eq!(lab.state(P4, a), None);
    assert!(lab.received(P4, a).await.is_none());
    assert!(!lab.installed(P4));
}

/// A policy that looks at the state through a `call` is seen too.
#[tokio::test]
async fn a_called_policy_that_matches_on_rpki_counts() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let mut outer = PolicyList::default();
        outer.entry(10).call_name = Some("INNER".to_string());
        outer.entry(10).call_policy = Some(std::sync::Arc::new(deny(Invalid)));
        outer.entry(10).action = PolicyAction::Permit;
        let a = lab.peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, outer.clone());
            bind(peer, V6U, InOut::Input, outer.clone());
        });
        for (prefix, nh) in [(P4, NH4), (P6, NH6)] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert_eq!(lab.state(prefix, a), Some(NotFound), "{prefix} at N={n}");
        }
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for prefix in [P4, P6] {
            assert_eq!(lab.state(prefix, a), None, "{prefix} at N={n}");
        }
    }
}

/// Two neighbors send the prefix; only one has a policy that looks at
/// the state. Its path goes when the route turns invalid, the other's
/// stays with the new state, and the selection moves to it.
#[tokio::test]
async fn each_neighbors_row_goes_its_own_way() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let strict = lab.peer(NH4, 65002, |peer| {
            bind(peer, V4U, InOut::Input, deny(Invalid));
        });
        let open = lab.peer("10.0.0.3", 65003, |_| {});
        lab.announce(strict, P4, "65002 65001", NH4).await;
        lab.announce(open, P4, "65003 65008 65001", "10.0.0.3")
            .await;
        lab.resolve(NH4, true).await;
        lab.resolve("10.0.0.3", true).await;
        assert!(
            lab.row(P4, strict).unwrap().best_path,
            "shorter path, N={n}"
        );

        lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
        assert_eq!(lab.state(P4, strict), None, "N={n}");
        assert_eq!(lab.state(P4, open), Some(Invalid), "N={n}");
        assert!(lab.row(P4, open).unwrap().best_path, "N={n}");
        assert!(lab.installed(P4), "N={n}");
    }
}

/// The state takes no part in best-path selection: of two paths that
/// differ in nothing the selection looks at before the router-id, the
/// invalid one from the lower router-id wins over the valid one.
#[tokio::test]
async fn the_state_is_not_a_step_of_best_path_selection() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let low = lab.peer(NH4, 65002, |_| {});
        let high = lab.peer("10.0.0.3", 65003, |_| {});
        lab.vrps(&[("192.0.2.0/24", 24, 65003)]).await;
        lab.announce(low, P4, "65002", NH4).await;
        lab.announce(high, P4, "65003", "10.0.0.3").await;
        lab.resolve(NH4, true).await;
        lab.resolve("10.0.0.3", true).await;
        assert_eq!(lab.state(P4, low), Some(Invalid), "N={n}");
        assert_eq!(lab.state(P4, high), Some(Valid), "N={n}");
        assert!(lab.row(P4, low).unwrap().best_path, "N={n}");
        assert!(!lab.row(P4, high).unwrap().best_path, "N={n}");
    }
}

/// A policy bound later is run over what the neighbor sent before, each
/// route in the state it was given on receipt. With
/// `soft-reconfiguration inbound` that is a replay of the Adj-RIB-In,
/// and the state is read off its rows.
#[tokio::test]
async fn an_inbound_policy_bound_later_reads_the_state_of_the_stored_route() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |peer| peer.config.soft_reconfig_in = true);
        lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
        lab.announce(a, P4, "65002 65001", NH4).await;
        lab.announce(a, "203.0.113.0/24", "65002 65001", NH4).await;
        lab.resolve(NH4, true).await;
        assert_eq!(lab.state(P4, a), Some(Invalid), "N={n}");

        lab.rebind_in(a, deny(Invalid)).await;
        assert_eq!(lab.state(P4, a), None, "N={n}");
        assert_eq!(lab.state("203.0.113.0/24", a), Some(NotFound), "N={n}");
        assert!(!lab.installed(P4), "N={n}");

        lab.rebind_in(a, deny(NotFound)).await;
        assert_eq!(lab.state(P4, a), Some(Invalid), "N={n}");
        assert_eq!(lab.state("203.0.113.0/24", a), None, "N={n}");
        let peer = lab.bgp.peers.get_by_idx(a).unwrap();
        assert_eq!(
            peer.counter[bgp_packet::BgpType::RouteRefresh as usize].sent,
            0,
            "N={n}"
        );
    }
}

/// A neighbor that comes up when the routes are there is sent those its
/// outbound policy lets out, by the state they have.
#[tokio::test]
async fn a_neighbor_that_comes_up_later_is_sent_what_its_policy_lets_out() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for (prefix, nh) in [
            (P4, NH4),
            ("203.0.113.0/24", NH4),
            (P6, NH6),
            ("2001:db8:3::/48", NH6),
        ] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
        }
        let late = lab.peer("10.0.0.4", 65004, |peer| {
            bind(peer, V4U, InOut::Output, deny(Invalid));
            bind(peer, V6U, InOut::Output, deny(Invalid));
        });
        assert!(!lab.advertised("203.0.113.0/24", late), "not yet, N={n}");
        lab.sync(late);
        lab.settle().await;
        assert!(lab.advertised("203.0.113.0/24", late), "N={n}");
        assert!(lab.advertised("2001:db8:3::/48", late), "N={n}");
        assert!(!lab.advertised(P4, late), "N={n}");
        assert!(!lab.advertised(P6, late), "N={n}");
    }
}

/// The same through the resumable cursor.
#[tokio::test]
async fn a_neighbor_dumped_in_chunks_is_sent_what_its_policy_lets_out() {
    let mut lab = Lab::new(1);
    let a = lab.peer(NH4, 65002, |_| {});
    lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
    for prefix in [P4, "203.0.113.0/24"] {
        lab.announce(a, prefix, "65002 65001", NH4).await;
    }
    lab.resolve(NH4, true).await;
    let late = lab.peer("10.0.0.4", 65004, |peer| {
        bind(peer, V4U, InOut::Output, deny(Invalid));
    });
    assert!(!lab.advertised("203.0.113.0/24", late), "not yet");
    lab.sync_in_chunks(late);
    assert!(lab.advertised("203.0.113.0/24", late));
    assert!(!lab.advertised(P4, late));
}

/// A neighbor that is sent every path of a prefix (AddPath) has each
/// one run through its outbound policy in the state of that path, when
/// the path comes and when its state changes.
#[tokio::test]
async fn an_addpath_neighbor_is_sent_the_paths_its_policy_lets_out() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        let c = lab.peer("10.0.0.4", 65004, |peer| {
            for fam in [V4U, V6U] {
                peer.opt.add_path.entry(fam).or_default().send = true;
                bind(peer, fam, InOut::Output, deny(Invalid));
            }
        });
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for (prefix, nh) in [
            (P4, NH4),
            ("203.0.113.0/24", NH4),
            (P6, NH6),
            ("2001:db8:3::/48", NH6),
        ] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
        }
        assert!(lab.advertised("203.0.113.0/24", c), "N={n}");
        assert!(lab.advertised("2001:db8:3::/48", c), "N={n}");
        assert!(!lab.advertised(P4, c), "N={n}");
        assert!(!lab.advertised(P6, c), "N={n}");

        lab.vrps(&[]).await;
        assert!(lab.advertised(P4, c), "not-found now, N={n}");
        assert!(lab.advertised(P6, c), "not-found now, N={n}");

        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        assert!(!lab.advertised(P4, c), "invalid again, N={n}");
        assert!(!lab.advertised(P6, c), "invalid again, N={n}");
        assert!(lab.advertised("203.0.113.0/24", c), "N={n}");
        assert!(lab.advertised("2001:db8:3::/48", c), "N={n}");
    }
}

/// An outbound policy bound later withdraws what it does not let out,
/// and one unbound again sends it back.
#[tokio::test]
async fn an_outbound_policy_bound_later_reads_the_state_of_the_route() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        let c = lab.peer("10.0.0.4", 65004, |_| {});
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65009)])
            .await;
        for (prefix, nh) in [
            (P4, NH4),
            ("203.0.113.0/24", NH4),
            (P6, NH6),
            ("2001:db8:3::/48", NH6),
        ] {
            lab.announce(a, prefix, "65002 65001", nh).await;
            lab.resolve(nh, true).await;
            assert!(lab.advertised(prefix, c), "{prefix} at N={n}");
        }

        lab.rebind_out(c, deny(Invalid)).await;
        assert!(!lab.advertised(P4, c), "N={n}");
        assert!(!lab.advertised(P6, c), "N={n}");
        assert!(lab.advertised("203.0.113.0/24", c), "N={n}");
        assert!(lab.advertised("2001:db8:3::/48", c), "N={n}");

        lab.rebind_out(c, deny(NotFound)).await;
        assert!(lab.advertised(P4, c), "N={n}");
        assert!(lab.advertised(P6, c), "N={n}");
        assert!(!lab.advertised("203.0.113.0/24", c), "N={n}");
        assert!(!lab.advertised("2001:db8:3::/48", c), "N={n}");
    }
}

/// An IPv6 row kept for a neighbor whose session is down (a graceful
/// restart) has its state brought up to date and is otherwise left
/// alone: the receive path, which would run the policy, reads the live
/// session. The neighbor sends the route again when it is back.
#[tokio::test]
async fn an_ipv6_row_of_a_neighbor_that_is_down_is_only_given_its_state() {
    let mut lab = Lab::new(1);
    let a = lab.peer(NH4, 65002, |peer| {
        bind(peer, V6U, InOut::Input, deny(Invalid));
    });
    lab.announce(a, P6, "65002 65001", NH6).await;
    lab.resolve(NH6, true).await;
    assert_eq!(lab.state(P6, a), Some(NotFound));

    lab.bgp.peers.get_mut_by_idx(a).unwrap().state = State::Active;
    lab.vrps(&[("2001:db8:1::/48", 48, 65009)]).await;
    assert_eq!(lab.state(P6, a), Some(Invalid));
    assert_eq!(
        lab.received(P6, a).await.map(|row| row.rpki.origin),
        Some(Invalid)
    );

    // Back up, and the route sent again: the policy sees it.
    lab.bgp.peers.get_mut_by_idx(a).unwrap().state = State::Established;
    lab.announce(a, P6, "65002 65001", NH6).await;
    assert_eq!(lab.state(P6, a), None);
}

/// The AS number the configuration gives the instance — after it was
/// attached, as at startup — is the origin of a route with no AS_PATH,
/// in the instance and in every shard.
#[tokio::test]
async fn the_configured_as_is_the_origin_of_an_empty_path() {
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let line = |asn: &str| crate::config::Args([asn.to_string()].into());
        crate::bgp::config::config_global_asn_for_test(&mut lab.bgp, line("65010"));
        let i = lab.peer("10.0.0.3", 65010, |peer| peer.peer_type = PeerType::IBGP);
        lab.vrps(&[("192.0.2.0/24", 24, 65010), ("2001:db8:1::/48", 48, 65010)])
            .await;
        lab.announce(i, P4, "", "10.0.0.3").await;
        lab.announce(i, P6, "", NH6).await;
        assert_eq!(lab.state(P4, i), Some(Valid), "N={n}");
        assert_eq!(lab.state(P6, i), Some(Valid), "N={n}");

        crate::bgp::config::config_global_asn_for_test(&mut lab.bgp, line("65011"));
        lab.announce(i, P4, "", "10.0.0.3").await;
        lab.announce(i, P6, "", NH6).await;
        assert_eq!(lab.state(P4, i), Some(Invalid), "N={n}");
        assert_eq!(lab.state(P6, i), Some(Invalid), "N={n}");
    }
}

/// The paths `show bgp rpki <state> [ipv4|ipv6]` parses to are answered
/// by the instance, from the rows it holds — its replica of the pool's
/// for IPv4 at N>1.
#[tokio::test]
async fn show_bgp_rpki_is_answered_by_the_instance() {
    use crate::config::Args;
    for n in SHARDS {
        let mut lab = Lab::new(n);
        let a = lab.peer(NH4, 65002, |_| {});
        lab.vrps(&[("192.0.2.0/24", 24, 65009), ("2001:db8:1::/48", 48, 65001)])
            .await;
        lab.announce(a, P4, "65002 65001", NH4).await;
        lab.announce(a, "203.0.113.0/24", "65002 65001", NH4).await;
        lab.announce(a, P6, "65002 65001", NH6).await;
        let show = |lab: &Lab, path: &str, state: &str| {
            let f = lab
                .bgp
                .show_cb
                .get(path)
                .unwrap_or_else(|| panic!("{path}"));
            f(&lab.bgp, Args([state.to_string()].into()), false).unwrap()
        };
        for path in ["/show/bgp/rpki", "/show/bgp/rpki/ipv4"] {
            let out = show(&lab, path, "invalid");
            assert!(out.contains("192.0.2.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("203.0.113.0/24"), "{path} at N={n}:\n{out}");
            let out = show(&lab, path, "not-found");
            assert!(out.contains("203.0.113.0/24"), "{path} at N={n}:\n{out}");
            assert!(!out.contains("192.0.2.0/24"), "{path} at N={n}:\n{out}");
        }
        let out = show(&lab, "/show/bgp/rpki/ipv6", "valid");
        assert!(out.contains("2001:db8:1::/48"), "N={n}:\n{out}");
        assert!(!out.contains("192.0.2.0/24"), "N={n}:\n{out}");

        // The table itself, and what it reads after a change in place.
        let table = lab.bgp.show_cb["/show/bgp/ipv4"];
        let out = table(&lab.bgp, Args(Default::default()), false).unwrap();
        assert!(out.contains("\nI"), "N={n}:\n{out}");
        lab.vrps(&[("192.0.2.0/24", 24, 65001), ("2001:db8:1::/48", 48, 65001)])
            .await;
        let out = table(&lab.bgp, Args(Default::default()), false).unwrap();
        assert!(out.contains("\nV"), "N={n}:\n{out}");
        assert!(!out.contains("\nI"), "N={n}:\n{out}");
    }
}

/// `show bgp vrf X rpki …` for a VRF with no BGP task — not configured
/// under `router bgp`, or not yet started — comes to the default
/// instance with `vrf` in its path, and is told so rather than answered
/// from the default instance's routes.
#[tokio::test]
async fn show_bgp_vrf_rpki_for_a_vrf_that_is_not_running_says_so() {
    use crate::config::Args;
    let mut lab = Lab::new(1);
    let a = lab.peer(NH4, 65002, |_| {});
    lab.vrps(&[("192.0.2.0/24", 24, 65009)]).await;
    lab.announce(a, P4, "65002 65001", NH4).await;
    for path in [
        "/show/bgp/vrf/rpki",
        "/show/bgp/vrf/rpki/ipv4",
        "/show/bgp/vrf/rpki/ipv6",
    ] {
        let f = lab
            .bgp
            .show_cb
            .get(path)
            .unwrap_or_else(|| panic!("{path}"));
        let args = Args(["red".to_string(), "invalid".to_string()].into());
        let out = f(&lab.bgp, args, false).unwrap();
        assert_eq!(out, "% BGP VRF red is not running\n", "{path}");
    }
}

/// The prefixes of the pool scenarios do not all live on one shard.
#[test]
fn the_scenarios_use_both_shards_of_a_pool() {
    let shards: std::collections::BTreeSet<usize> = [
        "192.0.2.0/24",
        "192.0.2.128/25",
        "198.51.100.0/24",
        "203.0.113.0/24",
    ]
    .iter()
    .map(|p| {
        let p: Ipv4Net = p.parse().unwrap();
        crate::bgp::shard::pool::shard_of(IpAddr::V4(p.addr()), 2)
    })
    .collect();
    assert_eq!(shards.len(), 2);
}

// The verification of AS_PATHs against the ASPA records, in the same
// lab.
#[path = "aspa.rs"]
mod aspa;

#[path = "rpki_originated.rs"]
mod originated;

#[path = "rpki_egress.rs"]
mod egress;

#[path = "rpki_state_community.rs"]
mod state_community;

#[path = "rpki_labeled.rs"]
mod labeled;

#[path = "redist_policy.rs"]
mod redist_policy;
