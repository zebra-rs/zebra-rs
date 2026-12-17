//! BGP4-MIB and BGP4-V2-MIB-ZEBRA for the default instance and named VRFs. All transport work is off the FSM.
mod frr;
mod m2;
use super::{
    Bgp,
    peer::{Peer, State},
    peer_key::PeerKey,
    peer_map::PeerMap,
};
use crate::{
    agentx::{self, Mib, Notifications, Oid, Snapshot, Value},
    config::Args,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};
use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct Traffic {
    updates: AtomicU32,
    last_update_ms: AtomicU64,
    total: AtomicU32,
}
impl Traffic {
    pub fn record(&self, frame: &[u8], received_ms: Option<u64>) {
        if frame.get(18) == Some(&(bgp_packet::BgpType::Update as u8)) {
            if let Some(ms) = received_ms {
                self.last_update_ms.store(ms, Relaxed);
            }
            self.updates.fetch_add(1, Relaxed);
        }
        self.total.fetch_add(1, Relaxed);
    }
}

#[derive(Debug, Default)]
pub struct Connection {
    pub incoming: Arc<Traffic>,
    pub outgoing: Arc<Traffic>,
    pub remote_as: Option<u16>,
    pub local_as: Option<u32>,
    pub resolved_as: Option<u32>,
    pub version: u8,
    pub error: [u8; 2],
    pub(super) detail: frr::Error,
}

impl Connection {
    pub fn notification(&mut self, packet: &bgp_packet::NotificationPacket, received: bool) {
        self.error = [packet.code.into(), packet.sub_code];
        self.detail = frr::Error {
            received,
            text: packet.shutdown_communication(),
        };
    }
}

#[derive(Default, Debug)]
pub struct History {
    pub connection: Connection,
    established: u32,
    changed: Option<Instant>,
}

fn number(state: State) -> i32 {
    match state {
        State::Idle => 1,
        State::Connect => 2,
        State::Active => 3,
        State::OpenSent => 4,
        State::OpenConfirm => 5,
        State::Established => 6,
    }
}
impl History {
    pub fn transition(&mut self, old: State, new: State) {
        if old.is_established() != new.is_established() {
            self.changed = Some(Instant::now());
            if new.is_established() {
                self.established = self.established.wrapping_add(1);
            }
        }
    }
}

struct Row {
    addr: Ipv4Addr,
    identifier: Ipv4Addr,
    state: i32,
    admin: i32,
    version: u8,
    local_addr: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    retry: u16,
    negotiated_hold: u16,
    negotiated_keepalive: u16,
    configured_hold: u16,
    origination: Option<u16>,
    advertisement: u16,
    update_elapsed: u32,
    remote_as: Option<u16>,
    counts: [u32; 4],
    error: [u8; 2],
    transitions: u32,
    elapsed: u32,
}
impl Row {
    fn capture(addr: Ipv4Addr, p: &Peer, now: Instant, now_ms: u64) -> Self {
        let c = &p.snmp.connection;
        let negotiated = matches!(p.state, State::OpenConfirm | State::Established);
        // PeerParam retains the last endpoints for the CLI across a reset.
        // The MIB describes only the current TCP connection.
        let connected = negotiated || p.state == State::OpenSent;
        let local = p.param.local_addr.filter(|_| connected);
        let remote = p.param.remote_addr.filter(|_| connected);
        let timer = &p.config.timer;
        let last = c.incoming.last_update_ms.load(Relaxed);
        Self {
            addr,
            identifier: if negotiated {
                p.remote_id
            } else {
                Ipv4Addr::UNSPECIFIED
            },
            state: number(p.state),
            admin: if p.config.shutdown { 1 } else { 2 },
            version: if negotiated { c.version } else { 0 },
            local_addr: match local.map(|addr| addr.ip()) {
                Some(IpAddr::V4(ip)) => ip,
                _ => Ipv4Addr::UNSPECIFIED,
            },
            local_port: local.map_or(0, |addr| addr.port()),
            remote_port: remote.map_or(0, |addr| addr.port()),
            retry: timer.connect_retry_time() as u16,
            negotiated_hold: if negotiated { p.param.hold_time } else { 0 },
            negotiated_keepalive: if negotiated { p.param.keepalive } else { 0 },
            configured_hold: timer.hold_time() as u16,
            origination: timer.orig_interval,
            advertisement: timer
                .min_adv_interval
                .unwrap_or_else(|| p.adv_interval.secs_for(p.peer_type) as u16),
            update_elapsed: if last == 0 {
                0
            } else {
                (now_ms.saturating_sub(last) / 1000).min(u32::MAX as u64) as u32
            },
            remote_as: c.remote_as,
            counts: [
                c.incoming.updates.load(Relaxed),
                c.outgoing.updates.load(Relaxed),
                c.incoming.total.load(Relaxed),
                c.outgoing.total.load(Relaxed),
            ],
            error: c.error,
            transitions: p.snmp.established,
            elapsed: p.snmp.changed.map_or(0, |t| {
                now.saturating_duration_since(t)
                    .as_secs()
                    .min(u32::MAX as u64) as u32
            }),
        }
    }
}
struct Sample {
    when: Instant,
    asn: u32,
    router_id: Ipv4Addr,
    rows: Vec<Row>,
}
fn name(suffix: &[u32]) -> Oid {
    [Sample::ROOT, suffix].concat()
}
fn cell(column: u32, addr: Ipv4Addr) -> Oid {
    let [a, b, c, d] = addr.octets().map(u32::from);
    name(&[3, 1, column, a, b, c, d])
}
impl Sample {
    fn capture(bgp: &Bgp) -> Self {
        Self::from_peers(&bgp.peers, bgp.asn, bgp.router_id)
    }
    fn from_peers(peers: &PeerMap, asn: u32, router_id: Ipv4Addr) -> Self {
        let when = Instant::now();
        let now_ms = super::peer::monotonic_ms();
        let rows = peers
            .iter_all()
            .filter_map(|(key, p)| match key {
                PeerKey::Addr(IpAddr::V4(addr)) => Some(Row::capture(*addr, p, when, now_ms)),
                _ => None,
            })
            .collect();
        Self {
            when,
            asn,
            router_id,
            rows,
        }
    }
}
impl Sample {
    const ROOT: &'static [u32] = &[1, 3, 6, 1, 2, 1, 15];
}
impl Snapshot for Sample {
    fn root(&self) -> &[u32] {
        Self::ROOT
    }
    const DESCRIPTION: &'static str = "zebra-rs BGP4-MIB";
    fn sampled(&self) -> Instant {
        self.when
    }
    fn mib(&self) -> Mib {
        use Value::*;
        let mut mib = Mib::default();
        for scalar in [1, 2, 4] {
            mib.objects.insert(name(&[scalar]));
        }
        for col in 1..=24 {
            mib.objects.insert(name(&[3, 1, col]));
        }
        let entries = &mut mib.entries;
        entries.insert(name(&[1, 0]), Octets(vec![0x10]));
        if let Ok(asn) = u16::try_from(self.asn) {
            entries.insert(name(&[2, 0]), Integer(asn.into()));
        }
        entries.insert(name(&[4, 0]), Address(self.router_id.octets()));
        for row in &self.rows {
            let mut put = |col, v| {
                entries.insert(cell(col, row.addr), v);
            };
            put(1, Address(row.identifier.octets()));
            put(2, Integer(row.state));
            put(3, Integer(row.admin));
            put(4, Integer(row.version.into()));
            put(5, Address(row.local_addr.octets()));
            put(6, Integer(row.local_port.into()));
            put(7, Address(row.addr.octets()));
            put(8, Integer(row.remote_port.into()));
            if let Some(asn) = row.remote_as {
                put(9, Integer(asn.into()));
            }
            for (col, n) in (10..=13).zip(row.counts) {
                put(col, Counter(n));
            }
            put(14, Octets(row.error.to_vec()));
            put(15, Counter(row.transitions));
            put(16, Gauge(row.elapsed));
            put(17, Integer(row.retry.into()));
            put(18, Integer(row.negotiated_hold.into()));
            put(19, Integer(row.negotiated_keepalive.into()));
            put(20, Integer(row.configured_hold.into()));
            put(21, Integer((row.configured_hold / 3).into()));
            // RFC 4273 restricts these two intervals to 1..65535. An
            // unconfigured origination interval has no running default.
            if let Some(interval) = row.origination.filter(|v| *v > 0) {
                put(22, Integer(interval.into()));
            }
            if row.advertisement > 0 {
                put(23, Integer(row.advertisement.into()));
            }
            put(24, Gauge(row.update_elapsed));
        }
        mib
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum TrapFormat {
    #[default]
    Rfc4273,
    Rfc1657,
    M2,
    Frr,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Traps {
    established: bool,
    backward: bool,
    only_established: bool,
    format: TrapFormat,
}
impl Traps {
    fn kind(&self, old: State, new: State) -> Option<u32> {
        if self.established && new.is_established() && old != new {
            Some(1)
        } else if self.backward
            && number(old) > number(new)
            && (!self.only_established || old.is_established())
        {
            Some(2)
        } else {
            None
        }
    }
    fn event(
        &self,
        addr: Ipv4Addr,
        old: State,
        new: State,
        error: [u8; 2],
    ) -> Option<agentx::Notification> {
        let event = self.kind(old, new)?;
        let mut vars = vec![(
            vec![1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0],
            Value::Object(name(&[
                if self.format == TrapFormat::Rfc1657 {
                    7
                } else {
                    0
                },
                event,
            ])),
        )];
        if self.format == TrapFormat::Rfc4273 {
            vars.push((cell(7, addr), Value::Address(addr.octets())));
        }
        vars.push((cell(14, addr), Value::Octets(error.to_vec())));
        vars.push((cell(2, addr), Value::Integer(number(new))));
        Some(vars)
    }
}

#[derive(Debug)]
pub struct Sink {
    traps: Traps,
    notifications: Notifications,
    extension: Option<m2::Session>,
    frr: Option<frr::Session>,
}
impl PeerMap {
    pub fn notify_transition(&self, id: usize, old: State) {
        let (Some(sink), Some(peer)) = (&self.snmp, self.get_by_idx(id)) else {
            return;
        };
        if sink.traps.format == TrapFormat::Frr {
            if let Some(session) = &sink.frr
                && let Some(kind) = sink.traps.kind(old, peer.state)
            {
                session.notify(peer, old, kind);
            }
        } else if sink.traps.format == TrapFormat::M2 {
            if let Some(session) = &sink.extension
                && let Some(kind) = sink.traps.kind(old, peer.state)
            {
                session.notify(peer, old, kind);
            }
        } else if let IpAddr::V4(addr) = peer.address
            && let Some(event) = sink
                .traps
                .event(addr, old, peer.state, peer.snmp.connection.error)
        {
            sink.notifications.send(event);
        }
    }
}

#[derive(Default)]
pub struct Snmp {
    contexts: std::collections::BTreeSet<String>,
    active_contexts: std::collections::BTreeSet<String>,
    pen: Option<u32>,
    bgp4v2: bool,
    path: Option<String>,
    traps: Traps,
    active: Option<(String, watch::Sender<Arc<Sample>>)>,
}
impl Bgp {
    pub fn snmp_callback_build(&mut self) {
        self.callback_add("/router/bgp/snmp/agentx/bgp4v2", |b, mut args, op| {
            b.snmp.bgp4v2 = op.is_set() && args.boolean()?;
            Some(())
        });
        self.callback_add(
            "/router/bgp/snmp/agentx/enterprise-number",
            |b, mut args, op| {
                b.snmp.pen = if op.is_set() { Some(args.u32()?) } else { None };
                Some(())
            },
        );
        self.callback_add("/router/bgp/snmp/agentx/vrf", |b, mut args, op| {
            let name = args.string()?;
            if op.is_set() {
                b.snmp.contexts.insert(name);
            } else {
                b.snmp.contexts.remove(&name);
            }
            Some(())
        });
        self.callback_add("/router/bgp/snmp/agentx/socket", |b, mut args, op| {
            b.snmp.path = if op.is_set() {
                Some(args.string()?)
            } else {
                None
            };
            Some(())
        });
        self.callback_add("/router/bgp/snmp/agentx/traps/format", |b, mut args, op| {
            let format = if op.is_set() {
                args.string()?
            } else {
                String::new()
            };
            b.snmp.traps.format = match format.as_str() {
                "rfc1657" => TrapFormat::Rfc1657,
                "bgp-m2" => TrapFormat::M2,
                "bgp4v2" => TrapFormat::Frr,
                _ => TrapFormat::Rfc4273,
            };
            Some(())
        });
        self.callback_add(
            "/router/bgp/snmp/agentx/traps/established",
            |b, mut args, op| {
                b.snmp.traps.established = op.is_set() && args.boolean()?;
                Some(())
            },
        );
        self.callback_add(
            "/router/bgp/snmp/agentx/traps/backward-transition",
            |b, mut args, op| {
                b.snmp.traps.backward = op.is_set() && args.boolean()?;
                Some(())
            },
        );
        self.callback_add(
            "/router/bgp/snmp/agentx/traps/backward-traps-only-from-established",
            |b, mut args, op| {
                b.snmp.traps.only_established = op.is_set() && args.boolean()?;
                Some(())
            },
        );
    }
    pub fn snmp_commit(&mut self) {
        let changed = self.snmp.active.as_ref().map(|(path, _)| path) != self.snmp.path.as_ref();
        let pen_changed = self
            .peers
            .snmp
            .as_ref()
            .and_then(|s| s.extension.as_ref())
            .map(|s| s.pen)
            != self.snmp.pen;
        let frr_changed =
            self.peers.snmp.as_ref().is_some_and(|s| s.frr.is_some()) != self.snmp.bgp4v2;
        if changed {
            self.peers.snmp = None;
            self.snmp.active = None;
            if let Some(path) = self
                .snmp
                .path
                .clone()
                .filter(|p| std::path::Path::new(p).is_absolute())
            {
                let (tx, notifications) = agentx::start(path.clone(), Sample::capture(self));
                self.snmp.active = Some((path, tx));
                self.peers.snmp = Some(Sink {
                    traps: self.snmp.traps.clone(),
                    notifications,
                    extension: None,
                    frr: None,
                });
            }
        } else if let Some(sink) = &mut self.peers.snmp {
            sink.traps = self.snmp.traps.clone();
        }
        if (changed || pen_changed)
            && let Some((path, _)) = &self.snmp.active
        {
            let extension = self
                .snmp
                .pen
                .map(|pen| m2::Session::start(path, "", pen, m2::Source::Main(self)));
            if let Some(sink) = &mut self.peers.snmp {
                sink.extension = extension;
            }
        }
        if (changed || frr_changed)
            && let Some((path, _)) = &self.snmp.active
        {
            let session = self
                .snmp
                .bgp4v2
                .then(|| frr::Session::start(path, "", &self.peers));
            if let Some(sink) = &mut self.peers.snmp {
                sink.frr = session;
            }
        }
        if changed || pen_changed || frr_changed || self.snmp.contexts != self.snmp.active_contexts
        {
            for (name, handle) in &self.vrf_registry {
                if self.snmp.active_contexts.contains(name) || self.snmp.contexts.contains(name) {
                    self.snmp.tell_vrf(handle, name);
                }
            }
            self.snmp.active_contexts.clone_from(&self.snmp.contexts);
        }
    }
    pub fn snmp_tick(&self) {
        if let Some((_, tx)) = &self.snmp.active {
            tx.send_replace(Arc::new(Sample::capture(self)));
            if let Some(session) = self.peers.snmp.as_ref().and_then(|s| s.frr.as_ref()) {
                session.update(&self.peers);
            }
            if let Some(ext) = self.peers.snmp.as_ref().and_then(|s| s.extension.as_ref()) {
                ext.update(m2::Source::Main(self));
            }
        }
    }
}
impl Snmp {
    fn tell_vrf(&self, handle: &super::vrf::BgpVrfHandle, name: &str) {
        let path = self
            .active
            .as_ref()
            .filter(|_| self.contexts.contains(name))
            .map(|(path, _)| (path.clone(), self.pen, self.bgp4v2));
        let _ = handle.inbox.send(super::vrf::msg::BgpVrfMsg::Snmp(path));
    }

    pub(super) fn on_spawn(&self, handle: &super::vrf::BgpVrfHandle, name: &str) {
        if self.active.is_some() && self.active_contexts.contains(name) {
            self.tell_vrf(handle, name);
        }
    }
}

// Dropping the VRF also drops the session and its private copy of the MIB.
// No VRF data flows into the default-context worker or trap stream.
pub(crate) struct VrfMonitor {
    path: String,
    extension: Option<m2::Session>,
    frr: Option<frr::Session>,
    samples: watch::Sender<Arc<Sample>>,
    _session: Notifications,
    tick: tokio::time::Interval,
}

impl super::vrf::inst::BgpVrf {
    pub(crate) fn set_snmp_context(&mut self, config: Option<(String, Option<u32>, bool)>) {
        let Some((path, pen, enable_frr)) = config else {
            self.snmp = None;
            return;
        };
        if let Some(m) = &mut self.snmp
            && m.path == path
        {
            if m.frr.is_some() != enable_frr {
                m.frr = enable_frr.then(|| frr::Session::start(&path, &self.name, &self.peers));
            }
            if m.extension.as_ref().map(|s| s.pen) != pen {
                m.extension = pen.map(|p| {
                    m2::Session::start(
                        &path,
                        &self.name,
                        p,
                        m2::Source::Vrf(&self.peers, &self.shard, self.asn),
                    )
                });
            }
            return;
        }
        self.snmp = Some({
            let extension = pen.map(|p| {
                m2::Session::start(
                    &path,
                    &self.name,
                    p,
                    m2::Source::Vrf(&self.peers, &self.shard, self.asn),
                )
            });
            let sample = Sample::from_peers(&self.peers, self.asn, self.router_id);
            let (samples, session) =
                agentx::start_in_context(path.clone(), sample, self.name.clone());
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            VrfMonitor {
                frr: enable_frr.then(|| frr::Session::start(&path, &self.name, &self.peers)),
                extension,
                path,
                samples,
                _session: session,
                tick,
            }
        });
    }
    pub(crate) fn sample_snmp_context(&self) {
        if let Some(m) = &self.snmp {
            if let Some(session) = &m.frr {
                session.update(&self.peers);
            }
            if let Some(ext) = &m.extension {
                ext.update(m2::Source::Vrf(&self.peers, &self.shard, self.asn));
            }
            m.samples.send_replace(Arc::new(Sample::from_peers(
                &self.peers,
                self.asn,
                self.router_id,
            )));
        }
    }
}

pub(crate) async fn vrf_tick(monitor: &mut Option<VrfMonitor>) {
    match monitor {
        Some(m) => {
            m.tick.tick().await;
        }
        None => std::future::pending().await,
    }
}

pub fn show(bgp: &Bgp, _: Args, json: bool) -> Result<String, std::fmt::Error> {
    let Some((path, tx)) = &bgp.snmp.active else {
        return Ok(if json {
            r#"{"enabled":false}"#
        } else {
            "BGP SNMP disabled\n"
        }
        .into());
    };
    let Some(sink) = &bgp.peers.snmp else {
        return Err(std::fmt::Error);
    };
    let (registered, queued, error) = sink.notifications.status();
    let stats = &sink.notifications.stats;
    let sample = tx.borrow();
    let mut status = serde_json::json!({
        "enabled": true,
        "socket": path,
        "registered": registered,
        "error": error,
        "peers": sample.rows.len(),
        "age_ms": sample.when.elapsed().as_millis(),
        "queued": queued,
        "dropped": stats.dropped.load(Relaxed),
        "failed": stats.failed.load(Relaxed),
        "acknowledged": stats.acknowledged.load(Relaxed),
        "configured_contexts": bgp.snmp.active_contexts,
    });
    if let Some(session) = &sink.frr {
        status["bgp4v2"] = session.status();
    } else if sink.traps.format == TrapFormat::Frr {
        status["bgp4v2"] = serde_json::json!({"error":"bgp4v2 traps require bgp4v2 true"});
    }
    if let Some(ext) = &sink.extension {
        status["bgp_m2"] = ext.status();
    } else if sink.traps.format == TrapFormat::M2 {
        status["bgp_m2"] = serde_json::json!({"error":"bgp-m2 traps require enterprise-number"});
    }
    if json {
        return Ok(status.to_string());
    }
    Ok(status
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| format!("{k}: {v}\n"))
        .collect())
}

#[cfg(test)]
mod tests;
