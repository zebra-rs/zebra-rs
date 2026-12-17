//! FRRouting's experimental BGP4V2-MIB peer profile. The instance in
//! the index is always 1. AgentX contexts separate routing instances.
use super::*;

const ROOT: &[u32] = &[1, 3, 6, 1, 3, 5, 1];
const ERRORS: [u32; 6] = [1, 2, 4, 6, 7, 9];

fn addr(ip: IpAddr) -> (i32, Vec<u8>) {
    match ip {
        IpAddr::V4(a) => (1, a.octets().to_vec()),
        IpAddr::V6(a) => (2, a.octets().to_vec()),
    }
}

fn index(ip: IpAddr) -> Oid {
    let (kind, bytes) = addr(ip);
    let mut index = vec![1, kind as u32];
    // FRR uses an IMPLIED remote address. No length subidentifier.
    index.extend(bytes.into_iter().map(u32::from));
    index
}

fn cell(table: u32, col: u32, suffix: &[u32]) -> Oid {
    [ROOT, &[1, table, 1, col], suffix].concat()
}

#[derive(Debug, Default, Clone)]
pub(in crate::bgp) struct Error {
    pub received: bool,
    pub text: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct Diagnostic {
    code: [u8; 2],
    text: Option<String>,
}

impl Diagnostic {
    fn capture(c: &Connection, received: bool) -> Self {
        if received == c.detail.received {
            Self {
                code: c.error,
                text: c.detail.text.clone(),
            }
        } else {
            Self::default()
        }
    }
    fn values(&self) -> [Value; 3] {
        [
            Value::Gauge(self.code[0].into()),
            Value::Gauge(self.code[1].into()),
            Value::Octets(self.text.as_deref().unwrap_or_default().as_bytes().to_vec()),
        ]
    }
}

#[derive(Debug)]
struct PeerRow {
    remote: IpAddr,
    local: Option<IpAddr>,
    ports: [u16; 2],
    local_as: u32,
    remote_as: u32,
    local_id: Ipv4Addr,
    remote_id: Ipv4Addr,
    admin: i32,
    state: i32,
    description: Option<String>,
    received: Diagnostic,
    sent: Diagnostic,
    elapsed: u32,
    updates: u32,
}

fn ports(p: &Peer, connected: bool) -> [u16; 2] {
    [p.param.local_addr, p.param.remote_addr]
        .map(|a| a.filter(|_| connected).map_or(0, |a| a.port()))
}

#[derive(Debug)]
struct Sample {
    when: Instant,
    rows: Vec<PeerRow>,
}
impl Sample {
    fn capture(peers: &PeerMap) -> Self {
        let when = Instant::now();
        let ms = crate::bgp::peer::monotonic_ms();
        let rows = peers
            .iter_all()
            .filter_map(|(key, p)| {
                // No zone identifier in FRR's index. Never merge scoped peers.
                let PeerKey::Addr(remote) = key else {
                    return None;
                };
                let c = &p.snmp.connection;
                let negotiated = matches!(p.state, State::Established | State::OpenConfirm);
                let connected = negotiated || p.state == State::OpenSent;
                let last = c.incoming.last_update_ms.load(Relaxed);
                Some(PeerRow {
                    remote: *remote,
                    local: p.param.local_addr.filter(|_| connected).map(|a| a.ip()),
                    ports: ports(p, connected),
                    local_as: c
                        .local_as
                        .filter(|_| connected)
                        .unwrap_or_else(|| p.open_local_as()),
                    remote_as: c.resolved_as.filter(|_| negotiated).unwrap_or(p.remote_as),
                    local_id: p.local_identifier.unwrap_or(p.router_id),
                    remote_id: if negotiated {
                        p.remote_id
                    } else {
                        Ipv4Addr::UNSPECIFIED
                    },
                    admin: if p.config.shutdown { 1 } else { 2 },
                    state: number(p.state),
                    description: p.config.description.clone(),
                    received: Diagnostic::capture(c, true),
                    sent: Diagnostic::capture(c, false),
                    elapsed: p.snmp.changed.map_or(0, |t| {
                        when.saturating_duration_since(t)
                            .as_secs()
                            .min(u32::MAX.into()) as u32
                    }),
                    updates: if last == 0 {
                        0
                    } else {
                        (ms.saturating_sub(last) / 1000).min(u32::MAX.into()) as u32
                    },
                })
            })
            .collect();
        Self { when, rows }
    }
}

impl Snapshot for Sample {
    const DESCRIPTION: &'static str = "zebra-rs BGP4V2-MIB (FRR peer profile)";
    fn root(&self) -> &[u32] {
        ROOT
    }
    fn sampled(&self) -> Instant {
        self.when
    }
    fn mib(&self) -> Mib {
        use Value::*;
        let mut mib = Mib::default();
        mib.objects.extend((1..=14).map(|n| cell(2, n, &[])));
        mib.objects.extend(ERRORS.map(|n| cell(3, n, &[])));
        mib.objects.extend([1, 2].map(|n| cell(4, n, &[])));
        for row in &self.rows {
            let suffix = index(row.remote);
            let mut put = |table, col, v| {
                mib.entries.insert(cell(table, col, &suffix), v);
            };
            let (lt, local) = row.local.map(addr).unwrap_or_else(|| (0, vec![0; 4]));
            let (rt, remote) = addr(row.remote);
            put(2, 1, Gauge(0));
            put(2, 2, Integer(lt));
            put(2, 3, Octets(local));
            put(2, 4, Integer(rt));
            put(2, 5, Octets(remote));
            put(2, 6, Gauge(row.ports[0].into()));
            put(2, 7, Gauge(row.local_as));
            put(2, 8, Octets(row.local_id.octets().to_vec()));
            put(2, 9, Gauge(row.ports[1].into()));
            put(2, 10, Gauge(row.remote_as));
            put(2, 11, Octets(row.remote_id.octets().to_vec()));
            put(2, 12, Integer(row.admin));
            put(2, 13, Integer(row.state));
            if let Some(desc) = &row.description {
                put(2, 14, Octets(desc.as_bytes().to_vec()));
            }
            for (n, v) in ERRORS
                .into_iter()
                .zip(row.received.values().into_iter().chain(row.sent.values()))
            {
                put(3, n, v);
            }
            put(4, 1, Gauge(row.elapsed));
            put(4, 2, Gauge(row.updates));
        }
        mib
    }
}

fn event(peer: &Peer, old: State, kind: u32) -> Option<agentx::Notification> {
    if matches!(
        peer.origin,
        crate::bgp::peer_key::PeerOrigin::Interface { .. }
    ) {
        return None;
    }
    let suffix = index(peer.address);
    let [local, remote] = ports(
        peer,
        kind == 1
            || matches!(
                old,
                State::Established | State::OpenConfirm | State::OpenSent
            ),
    );
    let mut vars = vec![
        (
            vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0],
            Value::Object([ROOT, &[0, kind]].concat()),
        ),
        (cell(2, 13, &suffix), Value::Integer(number(peer.state))),
        (cell(2, 6, &suffix), Value::Gauge(local.into())),
        (cell(2, 9, &suffix), Value::Gauge(remote.into())),
    ];
    if kind == 2 {
        let received = Diagnostic::capture(&peer.snmp.connection, true);
        for (col, value) in [1, 2, 4].into_iter().zip(received.values()) {
            vars.push((cell(3, col, &suffix), value));
        }
    }
    Some(vars)
}

#[derive(Debug)]
pub(super) struct Session {
    samples: watch::Sender<Arc<Sample>>,
    notifications: Notifications,
}
impl Session {
    pub fn start(path: &str, context: &str, peers: &PeerMap) -> Self {
        let (samples, notifications) =
            agentx::start_in_context(path.into(), Sample::capture(peers), context.into());
        Self {
            samples,
            notifications,
        }
    }
    pub fn update(&self, peers: &PeerMap) {
        self.samples.send_replace(Arc::new(Sample::capture(peers)));
    }
    pub fn notify(&self, p: &Peer, old: State, kind: u32) {
        if let Some(vars) = event(p, old, kind) {
            self.notifications.send(vars);
        }
    }
    pub fn status(&self) -> serde_json::Value {
        let (registered, queued, error) = self.notifications.status();
        let stats = &self.notifications.stats;
        serde_json::json!({
            "registered":registered,"queued":queued,"error":error,"peers":self.samples.borrow().rows.len(),
            "dropped":stats.dropped.load(Relaxed),"failed":stats.failed.load(Relaxed),
            "acknowledged":stats.acknowledged.load(Relaxed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::inst::local_withdraw_noop_tests::{V4U, V6U, add_peer, fresh_bgp};

    #[tokio::test]
    async fn indexes_and_traps_match_the_frr_peer_profile() {
        let (mut bgp, _) = fresh_bgp();
        let v4 = add_peer(&mut bgp, "192.0.2.9", V4U);
        let v6 = add_peer(&mut bgp, "2001:db8::1", V6U);
        let peer = bgp.peers.get_mut_by_idx(v4).unwrap();
        peer.param.remote_addr = Some("192.0.2.9:44556".parse().unwrap());
        let up = event(peer, State::OpenConfirm, 1).unwrap();
        assert_eq!(up.len(), 4);
        assert_eq!(up[0].1, Value::Object(vec![1, 3, 6, 1, 3, 5, 1, 0, 1]));
        assert_eq!(
            up[1],
            (
                vec![1, 3, 6, 1, 3, 5, 1, 1, 2, 1, 13, 1, 1, 192, 0, 2, 9],
                Value::Integer(6)
            )
        );
        assert_eq!(up[2].1, Value::Gauge(179));
        assert_eq!(up[3].1, Value::Gauge(44556));
        peer.state = State::Idle;
        peer.snmp.connection.notification(
            &bgp_packet::NotificationPacket::new(bgp_packet::NotifyCode::Cease, 2, vec![]),
            false,
        );
        let down = event(peer, State::Established, 2).unwrap();
        assert_eq!(down.len(), 7);
        assert_eq!(
            down[4].1,
            Value::Gauge(0),
            "outbound errors must not be reported as received"
        );
        let mib = Sample::capture(&bgp.peers).mib();
        assert_eq!(
            mib.entries[&cell(3, 6, &[1, 1, 192, 0, 2, 9])],
            Value::Gauge(6)
        );
        assert_eq!(
            mib.entries[&cell(2, 6, &[1, 1, 192, 0, 2, 9])],
            Value::Gauge(0)
        );
        let peer = bgp.peers.get_mut_by_idx(v6).unwrap();
        let up = event(peer, State::OpenConfirm, 1).unwrap();
        assert_eq!(
            up[1].0,
            vec![
                1, 3, 6, 1, 3, 5, 1, 1, 2, 1, 13, 1, 2, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 1
            ]
        );
        assert_eq!(mib.entries[&up[1].0], Value::Integer(6));
    }
}
