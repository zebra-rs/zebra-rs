//! BGP4-V2-MIB-ZEBRA, registered independently from the IPv4 subtree.
use super::*;
use crate::bgp::{
    peer_key::PeerOrigin,
    prefix_counts::{Counts, V4, V4Request},
    shard::BgpShard,
};
use bgp_packet::{Afi, AfiSafi, Safi};
use std::time::Duration;
use tokio::sync::Semaphore;

pub(super) enum Source<'a> {
    Main(&'a Bgp),
    Vrf(&'a PeerMap, &'a BgpShard, u32),
}

/// Match the families for which both Adj-RIBs have prefix counts.
/// MUP's combined v4/v6 store cannot supply per-family values.
fn counted(f: AfiSafi) -> bool {
    matches!(
        (f.afi, f.safi),
        (
            Afi::Ip | Afi::Ip6,
            Safi::Unicast | Safi::MplsLabel | Safi::MplsVpn | Safi::Flowspec
        ) | (Afi::L2vpn, Safi::Evpn)
            | (Afi::LinkState, Safi::LinkState)
    )
}

#[derive(Clone, Copy, Debug)]
struct Endpoint {
    ip: IpAddr,
    zone: Option<u32>,
}

impl Endpoint {
    fn new(ip: IpAddr, ifindex: Option<u32>) -> Self {
        let zone = match ip {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => ifindex.filter(|&i| i != 0),
            _ => None,
        };
        Self { ip, zone }
    }

    fn remote(peer: &Peer) -> Option<Self> {
        let zone = match peer.origin {
            PeerOrigin::Interface { ifindex } => {
                if !matches!(peer.address, IpAddr::V6(v6) if v6.is_unicast_link_local())
                    || ifindex == 0
                {
                    return None;
                }
                Some(ifindex)
            }
            _ => None,
        };
        Some(Self::new(peer.address, zone))
    }

    fn kind(self) -> u32 {
        match (self.ip, self.zone) {
            (IpAddr::V4(_), _) => 1,
            (IpAddr::V6(_), None) => 2,
            (IpAddr::V6(_), Some(_)) => 4,
        }
    }

    fn bytes(self) -> Vec<u8> {
        match self.ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => {
                let mut bytes = ip.octets().to_vec();
                if let Some(index) = self.zone {
                    bytes.extend(index.to_be_bytes());
                }
                bytes
            }
        }
    }

    fn index(self) -> Oid {
        let bytes = self.bytes();
        let mut suffix = vec![self.kind(), bytes.len() as u32];
        suffix.extend(bytes.into_iter().map(u32::from));
        suffix
    }
}

#[derive(Debug, Clone)]
struct Row {
    ident: usize,
    families: Vec<(AfiSafi, Counts)>,
    remote: Endpoint,
    local: Option<Endpoint>,
    local_as: Option<u32>,
    remote_as: Option<u32>,
    identifier: Option<Ipv4Addr>,
    state: i32,
    error: [u8; 2],
    admin: i32,
}

#[derive(Debug, Clone)]
struct Sample {
    root: Oid,
    when: Instant,
    asn: u32,
    rows: Vec<Row>,
}

fn root(pen: u32) -> Oid {
    vec![1, 3, 6, 1, 4, 1, pen, 1]
}

fn cell(root: &[u32], col: u32, index: &[u32]) -> Oid {
    [root, &[2, 1, col], index].concat()
}

impl Sample {
    fn capture(pen: u32, source: Source<'_>) -> (Self, Option<V4Request>) {
        let (peers, shard, asn, offload) = match source {
            Source::Main(bgp) => (
                &bgp.peers,
                &bgp.shard,
                bgp.asn,
                Some(bgp).filter(|b| {
                    b.shards.is_some()
                        || crate::bgp::peer_egress::peer_egress_task_enabled()
                        || crate::bgp::group_egress::egress_group_task_enabled()
                }),
            ),
            Source::Vrf(peers, shard, asn) => (peers, shard, asn, None),
        };
        let when = Instant::now();
        let rows = peers
            .iter_all()
            .filter_map(|(_, p)| {
                let remote = Endpoint::remote(p)?;
                let negotiated = matches!(p.state, State::OpenConfirm | State::Established);
                let connected = negotiated || p.state == State::OpenSent;
                let c = &p.snmp.connection;
                let mut families = Vec::new();
                if p.state.is_established() {
                    for (mp, caps) in &p.cap_map.entries {
                        let family = AfiSafi::new(mp.afi, mp.safi);
                        if !caps.negotiated() || !counted(family) {
                            continue;
                        }
                        let counts = if family == V4 && offload.is_some() {
                            Counts::default()
                        } else {
                            Counts::local(shard, p, family)
                        };
                        families.push((family, counts));
                    }
                }
                Some(Row {
                    ident: p.ident,
                    families,
                    remote,
                    local: p
                        .param
                        .local_addr
                        .filter(|_| connected)
                        .map(|a| Endpoint::new(a.ip(), remote.zone)),
                    local_as: c.local_as.filter(|_| connected),
                    remote_as: c.resolved_as.filter(|_| negotiated),
                    identifier: negotiated.then_some(p.remote_id),
                    state: number(p.state),
                    error: c.error,
                    admin: if p.config.shutdown { 1 } else { 2 },
                })
            })
            .collect();
        (
            Self {
                root: root(pen),
                when,
                asn,
                rows,
            },
            offload.map(V4Request::start),
        )
    }

    fn apply_v4(&mut self, request: &V4Request) {
        for row in &mut self.rows {
            if let Some((_, counts)) = row.families.iter_mut().find(|(f, _)| *f == V4) {
                *counts = request.get(row.ident);
            }
        }
    }
}

impl Snapshot for Sample {
    const DESCRIPTION: &'static str = "zebra-rs BGP4-V2-MIB-ZEBRA";
    fn root(&self) -> &[u32] {
        &self.root
    }
    fn sampled(&self) -> Instant {
        self.when
    }
    fn mib(&self) -> Mib {
        use Value::*;
        let mut mib = Mib::default();
        let root = self.root();
        mib.objects.insert([root, &[1]].concat());
        // Unsigned32 and Gauge32 share the AgentX application tag.
        mib.entries
            .insert([root, &[1, 0]].concat(), Gauge(self.asn));
        for col in 3..=10 {
            mib.objects.insert(cell(root, col, &[]));
        }
        for col in [3, 4] {
            mib.objects.insert([root, &[4, 1, col]].concat());
        }
        for row in &self.rows {
            let index = row.remote.index();
            let mut put = |col, v| {
                mib.entries.insert(cell(root, col, &index), v);
            };
            put(3, Integer(row.state));
            put(4, Octets(row.error.to_vec()));
            if let Some(asn) = row.local_as {
                put(5, Gauge(asn));
            }
            if let Some(asn) = row.remote_as {
                put(6, Gauge(asn));
            }
            if let Some(id) = row.identifier {
                put(7, Address(id.octets()));
            }
            if let Some(local) = row.local {
                put(8, Integer(local.kind() as i32));
                put(9, Octets(local.bytes()));
            }
            put(10, Integer(row.admin));
            for (family, counts) in &row.families {
                let af = [
                    u32::from(u16::from(family.afi)),
                    u32::from(u8::from(family.safi)),
                ];
                for (col, value) in [(3, counts.received), (4, counts.sent)] {
                    if let Some(value) = value {
                        let oid = [root, &[4, 1, col], &index, &af].concat();
                        mib.entries
                            .insert(oid, Gauge(u32::try_from(value).unwrap_or(u32::MAX)));
                    }
                }
            }
        }
        mib
    }
}

#[derive(Debug)]
pub(super) struct Session {
    pub pen: u32,
    samples: watch::Sender<Arc<Sample>>,
    notifications: Notifications,
    round: Arc<Semaphore>,
}

impl Session {
    pub fn start(path: &str, context: &str, pen: u32, source: Source<'_>) -> Self {
        let (sample, pending) = Sample::capture(pen, source);
        let (samples, notifications) =
            agentx::start_in_context(path.into(), sample, context.into());
        let session = Self {
            pen,
            samples,
            notifications,
            round: Arc::new(Semaphore::new(1)),
        };
        // The first registration may serve peer state immediately. Fetch
        // any remote counters before the first periodic refresh.
        if let Some(request) = pending {
            let sample = session.samples.borrow().clone();
            let permit = session.round.clone().try_acquire_owned().unwrap();
            session.complete(sample, request, permit);
        }
        session
    }
    pub fn update(&self, source: Source<'_>) {
        let Ok(permit) = self.round.clone().try_acquire_owned() else {
            return;
        };
        let (sample, pending) = Sample::capture(self.pen, source);
        if let Some(request) = pending {
            self.complete(Arc::new(sample), request, permit);
        } else {
            self.samples.send_replace(Arc::new(sample));
        }
    }
    fn complete(
        &self,
        mut sample: Arc<Sample>,
        mut request: V4Request,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let tx = self.samples.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // Never wait on a routing worker in the BGP task. Keep a
            // stalled round shorter than the one-second sampling period.
            let deadline = tokio::time::Instant::from_std(sample.when + Duration::from_millis(750));
            request.collect(Some(deadline)).await;
            let snapshot = Arc::make_mut(&mut sample);
            snapshot.apply_v4(&request);
            // Invalidate the AgentX index if it served the initial sample.
            snapshot.when = Instant::now();
            tx.send_replace(sample);
        });
    }
    pub fn notify(&self, peer: &Peer, old: State, kind: u32) {
        let Some(remote) = Endpoint::remote(peer) else {
            return;
        };
        let root = root(self.pen);
        let index = remote.index();
        let c = &peer.snmp.connection;
        let mut vars = vec![
            (
                vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0],
                Value::Object([root.as_slice(), &[0, kind]].concat()),
            ),
            (cell(&root, 3, &index), Value::Integer(number(peer.state))),
            (cell(&root, 4, &index), Value::Octets(c.error.to_vec())),
        ];
        // The retained connection may describe an earlier session on a
        // failed reconnect. Only include ASNs from this OPEN exchange.
        let active =
            matches!(old, State::OpenConfirm | State::Established) || peer.state.is_established();
        let local = c.local_as.filter(|_| active || old == State::OpenSent);
        let remote = c.resolved_as.filter(|_| active);
        for (col, asn) in [(5, local), (6, remote)] {
            if let Some(asn) = asn {
                vars.push((cell(&root, col, &index), Value::Gauge(asn)));
            }
        }
        self.notifications.send(vars);
    }
    pub fn status(&self) -> serde_json::Value {
        let (registered, queued, error) = self.notifications.status();
        let stats = &self.notifications.stats;
        serde_json::json!({
            "enterprise_number":self.pen,"registered":registered,"queued":queued,"error":error,
            "peers":self.samples.borrow().rows.len(),
            "dropped":stats.dropped.load(Relaxed),"failed":stats.failed.load(Relaxed),
            "acknowledged":stats.acknowledged.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::inst::local_withdraw_noop_tests::{V4U, V6U, add_peer, fresh_bgp};

    #[tokio::test]
    async fn full_asns_are_scoped_to_the_current_open() {
        let (mut bgp, _) = fresh_bgp();
        let id = add_peer(&mut bgp, "192.0.2.9", V4U);
        let p = bgp.peers.get_mut_by_idx(id).unwrap();
        p.snmp.connection.remote_as = Some(23456);
        p.snmp.connection.resolved_as = Some(4_200_000_001);
        p.snmp.connection.local_as = Some(65042);
        let sample = Sample::capture(32473, Source::Vrf(&bgp.peers, &bgp.shard, 4_200_000_002)).0;
        let col = |n| cell(sample.root(), n, &[1, 4, 192, 0, 2, 9]);
        let mib = sample.mib();
        assert_eq!(
            mib.entries[&[sample.root(), &[1, 0]].concat()],
            Value::Gauge(4_200_000_002)
        );
        assert_eq!(mib.entries[&col(5)], Value::Gauge(65042));
        assert_eq!(mib.entries[&col(6)], Value::Gauge(4_200_000_001));
        let legacy = super::super::Sample::capture(&bgp).mib();
        assert_eq!(
            legacy.entries[&super::super::cell(9, "192.0.2.9".parse().unwrap())],
            Value::Integer(23456)
        );
        bgp.peers.get_mut_by_idx(id).unwrap().state = State::Idle;
        let down = Sample::capture(32473, Source::Vrf(&bgp.peers, &bgp.shard, 65000))
            .0
            .mib();
        assert_eq!(down.entries[&col(3)], Value::Integer(1));
        for n in 5..=9 {
            assert!(!down.entries.contains_key(&col(n)));
        }
    }

    #[tokio::test]
    async fn link_local_index_distinguishes_interfaces() {
        let (mut bgp, _) = fresh_bgp();
        let mut peers = PeerMap::new();
        for ifindex in [1, 257, 258] {
            add_peer(&mut bgp, "fe80::1", V6U);
            let mut peer = bgp.peers.remove(&"fe80::1".parse().unwrap()).unwrap();
            peer.origin = PeerOrigin::Interface { ifindex };
            if ifindex == 258 {
                peer.address = "::".parse().unwrap();
            }
            peers.insert_with_key(PeerKey::Interface(ifindex), peer);
        }
        let sample = Sample::capture(32473, Source::Vrf(&peers, &bgp.shard, 65000)).0;
        assert_eq!(sample.rows.len(), 2);
        let mib = sample.mib();
        for high in [0, 1] {
            let index = [
                4, 20, 254, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, high, 1,
            ];
            assert_eq!(
                mib.entries[&cell(sample.root(), 3, &index)],
                Value::Integer(6)
            );
        }
    }

    #[tokio::test]
    async fn transport_and_negotiated_families_are_independent() {
        use crate::bgp::inst::local_withdraw_noop_tests::source_rib;
        use bgp_packet::CapMultiProtocol;
        let (mut bgp, _) = fresh_bgp();
        let id = add_peer(&mut bgp, "192.0.2.9", V4U);
        let peer = bgp.peers.get_mut_by_idx(id).unwrap();
        let v6 = CapMultiProtocol::new(&Afi::Ip6, &Safi::Unicast);
        let caps = peer.cap_map.entries.entry(v6).or_default();
        caps.send = true;
        caps.recv = true;
        peer.cap_map
            .entries
            .entry(CapMultiProtocol::new(&Afi::Ip, &Safi::MplsVpn))
            .or_default()
            .send = true;
        let rib = source_rib("2001:db8::1".parse().unwrap(), false);
        for net in ["2001:db8:1::/48", "2001:db8:2::/48"] {
            bgp.shard.adj_in_add_v6(id, net.parse().unwrap(), &rib);
        }
        peer.adj_out
            .v6
            .record_out("2001:db8:3::/48".parse().unwrap(), rib, false);
        let capture = |b: &Bgp| {
            Sample::capture(32473, Source::Vrf(&b.peers, &b.shard, b.asn))
                .0
                .mib()
        };
        let mib = capture(&bgp);
        let oid =
            |col, afi, safi| [root(32473), vec![4, 1, col, 1, 4, 192, 0, 2, 9, afi, safi]].concat();
        assert_eq!(mib.entries[&oid(3, 1, 1)], Value::Gauge(0));
        assert_eq!(mib.entries[&oid(3, 2, 1)], Value::Gauge(2));
        assert_eq!(mib.entries[&oid(4, 2, 1)], Value::Gauge(1));
        assert!(!mib.entries.contains_key(&oid(3, 1, 128)));
        bgp.peers.get_mut_by_idx(id).unwrap().state = State::Idle;
        assert!(!capture(&bgp).entries.contains_key(&oid(3, 2, 1)));
    }
}
