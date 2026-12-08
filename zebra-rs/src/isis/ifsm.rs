use anyhow::Result;
use isis_macros::isis_pdu_handler;
use isis_packet::*;

use crate::context::Timer;
use crate::fmt::DisplayOpt;
use crate::isis::link::DisStatus;
use crate::isis::network::P2P_ISS;
use crate::isis_pdu_trace;
use crate::rib::MacAddr;

use super::auth;
use super::config::IsisAuthType;
use super::link::{Afis, HelloPaddingPolicy, LinkTop};
use super::lsp::{Packet, PacketMessage};
use super::neigh::Neighbor;
use super::nfsm::nbr_hold_timer_expire;
use super::{Level, Message, NfsmState};
use bytes::BytesMut;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum IfsmEvent {
    Start,
    Stop,
    HelloTimerExpire,
    CsnpTimerExpire,
    HelloOriginate,
    DisSelection,
}

/// Build the Protocols Supported TLV (RFC 1195 TLV 129) from the
/// per-interface AFI configuration. The NLPIDs advertised in an IIH
/// must reflect what *this circuit* runs, not what the instance runs
/// somewhere else: a v4-only interface must not advertise IPv6 just
/// because another interface in the same instance has IPv6 enabled.
pub fn proto_supported(enable: &Afis<bool>) -> IsisTlvProtoSupported {
    let mut nlpids = vec![];
    if enable.v4 {
        nlpids.push(IsisProto::Ipv4.into());
    }
    if enable.v6 {
        nlpids.push(IsisProto::Ipv6.into());
    }
    IsisTlvProtoSupported { nlpids }
}

/// Interface Address TLVs for an outbound IIH: IPv4 (RFC 1195 TLV
/// 132) plus IPv6 (RFC 5308 TLV 232 for link-local; non-standard TLV
/// 233 for global) — each family only when IS-IS for that family is
/// enabled on this link, so we don't advertise a capability we won't
/// honor. Shared by the LAN and P2P Hello generators.
fn push_if_addr_tlvs(tlvs: &mut Vec<IsisTlv>, link: &LinkTop) {
    if link.config.enable.v4 {
        // One packed TLV per MAX_ADDRS chunk (the FRR/Cisco form),
        // secondaries included — they are real interface addresses.
        let addrs: Vec<_> = link.state.v4addr.iter().map(|e| e.prefix.addr()).collect();
        for chunk in addrs.chunks(IsisTlvIpv4IfAddr::MAX_ADDRS) {
            tlvs.push(
                IsisTlvIpv4IfAddr {
                    addrs: chunk.to_vec(),
                }
                .into(),
            );
        }
    }
    if link.config.enable.v6 {
        let laddrs: Vec<_> = link.state.v6laddr.iter().map(|p| p.addr()).collect();
        for chunk in laddrs.chunks(IsisTlvIpv6IfAddr::MAX_ADDRS) {
            tlvs.push(
                IsisTlvIpv6IfAddr {
                    addrs: chunk.to_vec(),
                }
                .into(),
            );
        }
        let gaddrs: Vec<_> = link.state.v6addr.iter().map(|p| p.addr()).collect();
        for chunk in gaddrs.chunks(IsisTlvIpv6GlobalIfAddr::MAX_ADDRS) {
            tlvs.push(
                IsisTlvIpv6GlobalIfAddr {
                    addrs: chunk.to_vec(),
                }
                .into(),
            );
        }
    }
}

/// RFC 5306 §3.1 — when this instance is staged for restart, every
/// outbound IIH carries a Restart TLV with RR=1. Remaining Time
/// echoes the operator-requested grace period so helpers can seed
/// their T3 from a non-zero value. Returns None when no restart is
/// staged or when the restarter-enabled knob is off, so the IIH
/// build path stays unchanged for normal operation.
fn restarter_rr_tlv(link: &LinkTop) -> Option<IsisTlv> {
    if !link.up_config.gr_restarter_enabled {
        return None;
    }
    let r = link.restarting?;
    Some(IsisTlv::Restart(IsisTlvRestart {
        flags: ISIS_RESTART_FLAG_RR,
        remaining_time: Some(r.grace_period_secs.min(u16::MAX as u32) as u16),
        restarting_neighbor: None,
    }))
}

/// RFC 5306 §3.2(b) — for every neighbor on this link/level currently
/// observed in helper mode, produce a Restart TLV with RA=1, Remaining
/// Time set to the actual seconds until the hold timer for that
/// neighbor expires, and (LAN only) Restarting Neighbor System ID set
/// to the restarter's System ID. `include_restarting_neighbor` is
/// false for P2P, where the field is unused. Returns an empty Vec
/// when GR helper mode is disabled in config, so disabled instances
/// never advertise themselves as helpers.
fn helper_ra_tlvs(link: &LinkTop, level: Level, include_restarting_neighbor: bool) -> Vec<IsisTlv> {
    let mut out = Vec::new();
    if !link.up_config.gr_helper_enabled {
        return out;
    }
    for nbr in link.state.nbrs.get(&level).values() {
        if !nbr.gr.helper_active {
            continue;
        }
        let remaining: u16 = nbr
            .hold_timer
            .as_ref()
            .map(|t| t.rem_sec().min(u16::MAX as u64) as u16)
            .unwrap_or(0);
        let restarting_neighbor = if include_restarting_neighbor {
            Some(nbr.sys_id)
        } else {
            None
        };
        out.push(IsisTlv::Restart(IsisTlvRestart {
            flags: ISIS_RESTART_FLAG_RA,
            remaining_time: Some(remaining),
            restarting_neighbor,
        }));
    }
    out
}

pub fn hello_generate(link: &LinkTop, level: Level) -> IsisHello {
    // Outside Circuits source IIHs from the Proxy System ID (RFC 9666
    // §5.1) so the outside neighbor adjacencies — and its TLV 22 —
    // terminate on the proxy node. The unwrap fallback never reaches
    // the wire: `hello_send` suppresses outside IIHs until the id is
    // learned.
    let source_id = link
        .hello_source_id()
        .unwrap_or_else(|| link.up_config.net.sys_id());
    let lan_id = link
        .state
        .adj
        .get(&level)
        .map(|(neighbor_id, _)| neighbor_id)
        .unwrap_or_default();
    // tracing::info!("[Hello:Gen] LAN ID:{}", lan_id);
    let mut hello = IsisHello {
        circuit_type: link.state.level(),
        source_id,
        hold_time: link.config.hold_time(),
        pdu_len: 0,
        priority: link.config.priority(),
        lan_id,
        tlvs: Vec::new(),
    };
    let tlv = proto_supported(&link.config.enable);
    hello.tlvs.push(tlv.into());

    let area_addr = link.up_config.net.area_id();
    let tlv = IsisTlvAreaAddr {
        area_addrs: vec![area_addr],
    };
    hello.tlvs.push(tlv.into());

    push_if_addr_tlvs(&mut hello.tlvs, link);

    let mut neighbors = Vec::new();
    for nbr in link.state.nbrs.get(&level).values() {
        if (nbr.state == NfsmState::Init || nbr.state == NfsmState::Up)
            && let Some(mac) = nbr.mac
        {
            neighbors.push(NeighborAddr {
                octets: mac.octets(),
            })
        }
    }
    // TLV 6 holds at most MAX_NEIGHBORS (42) 6-octet SNPAs; shard a
    // larger adjacency set across multiple instances so no neighbor is
    // silently dropped. An empty set still emits one empty TLV so the
    // wire stays identical to the pre-shard form.
    if neighbors.is_empty() {
        hello.tlvs.push(IsisTlvIsNeighbor { neighbors }.into());
    } else {
        for chunk in neighbors.chunks(IsisTlvIsNeighbor::MAX_NEIGHBORS) {
            hello.tlvs.push(
                IsisTlvIsNeighbor {
                    neighbors: chunk.to_vec(),
                }
                .into(),
            );
        }
    }

    // RFC 5306 §3.1 RR for this instance, if we're the staged
    // restarter. Empty for normal operation.
    if let Some(tlv) = restarter_rr_tlv(link) {
        hello.tlvs.push(tlv);
    }

    // RFC 5306 §3.2(b) RA reply for each helper-active neighbor at
    // this level. Empty when no peer is mid-restart, so non-GR
    // deployments pay nothing.
    hello.tlvs.extend(helper_ra_tlvs(link, level, true));

    // Auth TLV lives at the end of the real TLVs, *before* padding.
    // For HMAC-MD5 it's a zero-filled placeholder that `hello_send`
    // patches in after the HMAC is computed; for cleartext we attach
    // the password bytes directly and the recv side compares them
    // as-is. Including it before padding keeps the PDU exactly at MTU
    // (the padding helper sees the auth TLV's size when it computes
    // the remaining budget).
    let resolved = auth::resolve_send(&link.config.hello_auth, link.key_chains, chrono::Utc::now());
    auth::append_auth_tlv(&mut hello.tlvs, resolved.as_ref());
    if link.config.hello_padding() == HelloPaddingPolicy::Always {
        hello.padding(link.hello_pad_target());
    }
    hello
}

pub fn hello_p2p_generate(link: &LinkTop, level: Level) -> IsisP2pHello {
    // Same Outside-Circuit proxy sourcing as `hello_generate`.
    let source_id = link
        .hello_source_id()
        .unwrap_or_else(|| link.up_config.net.sys_id());

    // P2P Hello doesn't use LAN ID
    let mut hello = IsisP2pHello {
        circuit_type: link.state.level(),
        source_id,
        hold_time: link.config.hold_time(),
        pdu_len: 0,
        // ISO 10589 Local Circuit ID: the id reserved for this circuit
        // at IS-IS enable, same value the 3-way TLV below advertises.
        circuit_id: link.circuit_id,
        tlvs: Vec::new(),
    };

    let tlv = proto_supported(&link.config.enable);
    hello.tlvs.push(tlv.into());

    // Add area address TLV
    let area_addr = link.up_config.net.area_id();
    let tlv = IsisTlvAreaAddr {
        area_addrs: vec![area_addr],
    };
    hello.tlvs.push(tlv.into());

    push_if_addr_tlvs(&mut hello.tlvs, link);

    // Three-way handshake (RFC 5303). On a point-to-point circuit the
    // adjacency is per-circuit, not per-level: one neighbor is reachable
    // over the link and the P2P IIH carries a single P2P-3way TLV
    // regardless of which level(s) the circuit runs. So look the neighbor
    // up across both levels rather than only the firing timer's `level`.
    //
    // Why it matters: on an L1L2 circuit a per-level lookup makes the L2
    // Hello (when the peer is L1-only, so there is no L2 neighbor) emit
    // neighbor_id=None. The peer reads that as "you no longer list me" —
    // `nbr_hello_interpret` leaves has_my_sys_id false and the Up->Init
    // guard in `hello_p2p_recv` tears the adjacency back down — so it flaps
    // against the L1 Hello (which does list the peer) and LSP sync never
    // completes. Reporting the same neighbor on every level's IIH keeps the
    // 3-way state consistent.
    let nbr = link
        .state
        .nbrs
        .get(&Level::L1)
        .first_key_value()
        .or_else(|| link.state.nbrs.get(&Level::L2).first_key_value());
    // Extended Local Circuit ID: the circuit id reserved at IS-IS
    // enable, not the ifindex — one identity for the circuit whether it
    // names a LAN pseudonode or a P2P 3-way handshake. RFC 5303 only
    // requires the value be unique among this router's circuits and
    // echoed back verbatim by the peer, which the allocator guarantees.
    let tlv = if let Some((_, nbr)) = nbr {
        IsisTlvP2p3Way {
            state: nbr.state.into(),
            circuit_id: Some(link.circuit_id as u32),
            neighbor_id: Some(nbr.sys_id),
            neighbor_circuit_id: nbr.circuit_id,
        }
    } else {
        IsisTlvP2p3Way {
            state: NfsmState::Down.into(),
            circuit_id: Some(link.circuit_id as u32),
            neighbor_id: None,
            neighbor_circuit_id: None,
        }
    };
    hello.tlvs.push(tlv.into());

    // RFC 5306 §3.1 RR for this instance, if staged for restart.
    if let Some(tlv) = restarter_rr_tlv(link) {
        hello.tlvs.push(tlv);
    }

    // RFC 5306 §3.2(b) RA reply on P2P. Restarting Neighbor System ID
    // is unused on P2P circuits, so omit it. At most one TLV emitted
    // since P2P has a single neighbor; empty otherwise.
    hello.tlvs.extend(helper_ra_tlvs(link, level, false));

    let resolved = auth::resolve_send(&link.config.hello_auth, link.key_chains, chrono::Utc::now());
    auth::append_auth_tlv(&mut hello.tlvs, resolved.as_ref());
    if link.config.hello_padding() == HelloPaddingPolicy::Always {
        hello.padding(link.hello_pad_target());
    }
    hello
}

fn hello_timer(link: &LinkTop, level: Level) -> Timer {
    let tx = link.tx.clone();
    let ifindex = link.ifindex;
    Timer::repeat(link.config.hello_interval(), move || {
        let tx = tx.clone();
        async move {
            use IfsmEvent::*;
            let msg = Message::Ifsm(HelloTimerExpire, ifindex, Some(level));
            let _ = tx.send(msg);
        }
    })
}

#[isis_pdu_handler(Hello, Send)]
pub fn hello_send(link: &mut LinkTop, level: Level) -> Result<()> {
    // Regenerate the Hello at every send so the IS Neighbor TLV and
    // lan_id field always reflect current link state. Caching the
    // PDU between sends would let an Init→Up transition (or a DIS
    // election outcome) that didn't fire HelloOriginate at exactly
    // the right moment leave a stale cached PDU on the wire — which
    // on broadcast LANs deadlocks the 3-way handshake (peer never
    // sees us in their IS Neighbor TLV → peer's nbr stays Init →
    // peer's DIS election never fires → peer's lan_id stays empty
    // → our deferred DisStatus never recovers).
    if !has_level(link.state.level(), level) {
        return Ok(());
    }

    // IS-IS is not enabled on this interface: nothing is sent on it.
    // The instance holds a link record for every interface of the
    // system, and most never run IS-IS. `Start` is only sent for an
    // enabled one, but a Hello is asked for from many places that do not
    // know — a change of the interface's hardware address, a neighbour's
    // hold timer running out, a configuration leaf of the interface —
    // and any of them, reaching here, sent a Hello and armed the
    // periodic one: on an interface IS-IS had been taken off, and on one
    // it had never been on. This is the single choke point for Hello
    // transmission, so the guard covers the immediate send in
    // `hello_originate` and the periodic `HelloTimerExpire` path alike.
    if !link.config.enabled() {
        return Ok(());
    }

    // Passive circuit (operator-set `passive`, or any loopback): never
    // emit Hellos, for the same reason and at the same point.
    if link.is_passive() {
        return Ok(());
    }

    // No identity, no wire (FRR parity, mirroring OSPF's unspecified
    // Router-ID gate): until the NET is configured the instance has no
    // system-id, and a Hello would go out as 0000.0000.0000 — peers
    // key a neighbor under that impostor identity and carry it in
    // their IIH neighbor lists, poisoning the 3-way handshake. Within
    // one commit `net` applies first (`ext:sort "1"`), so the exposed
    // window is a config sequence that enables circuits in an earlier
    // commit than the NET — or deletes the NET while circuits are up.
    // The armed timer only fires into this gate; `config_net` kicks an
    // immediate Hello on every enabled circuit once the identity lands.
    if link.up_config.net.sys_id().is_empty() {
        return Ok(());
    }

    // RFC 9666 §5.1: an Outside Circuit runs L2 only, and its IIHs are
    // sourced from the Proxy System ID — a router that has not yet
    // learned it MUST NOT send IIHs there, so the outside adjacency
    // can never form under our real identity.
    if link.is_outside_circuit() {
        if level == Level::L1 {
            return Ok(());
        }
        if link.hello_source_id().is_none() {
            return Ok(());
        }
    }

    let hello = if link.is_p2p() {
        IsisPdu::P2pHello(hello_p2p_generate(link, level))
    } else {
        match level {
            Level::L1 => IsisPdu::L1Hello(hello_generate(link, level)),
            Level::L2 => IsisPdu::L2Hello(hello_generate(link, level)),
        }
    };

    let (packet, mac) = match &hello {
        IsisPdu::L1Hello(h) => (
            IsisPacket::from(IsisType::L1Hello, IsisPdu::L1Hello(h.clone())),
            None,
        ),
        IsisPdu::L2Hello(h) => (
            IsisPacket::from(IsisType::L2Hello, IsisPdu::L2Hello(h.clone())),
            None,
        ),
        IsisPdu::P2pHello(h) => (
            IsisPacket::from(IsisType::P2pHello, IsisPdu::P2pHello(h.clone())),
            MacAddr::from_vec(P2P_ISS.to_vec()),
        ),
        _ => return Ok(()),
    };

    if mac.is_none() {
        isis_pdu_trace!(link, &level, "[Hello:Send] {}", link.state.name);
    } else {
        isis_pdu_trace!(link, &level, "[P2P Hello:Send] {}", link.state.name);
    }

    // Stash the just-sent PDU for show output and the
    // "level-active" flag at link.rs (hello_padding reload checks
    // `link.state.hello.l1.is_some()`); the cache is no longer the
    // source of truth at send time.
    *link.state.hello.get_mut(&level) = Some(hello);

    let ifindex = link.ifindex;
    // Any HMAC algorithm (md5 or RFC 5310 SHA family) needs the
    // bytes patched after serialization, so we pre-emit and send
    // as `Packet::Bytes`. Cleartext + no-auth use the existing
    // serialize-on-send path with `Packet::Packet`.
    let resolved = auth::resolve_send(&link.config.hello_auth, link.key_chains, chrono::Utc::now());
    let outgoing = match resolved {
        Some(r) if matches!(r.auth_type, IsisAuthType::Md5) || r.auth_type.is_generic_crypto() => {
            let mut buf = BytesMut::new();
            packet.emit(&mut buf);
            auth::sign_inplace(
                &mut buf,
                packet.length_indicator as usize,
                r.auth_type,
                &r.key,
            );
            link.state.auth_tx_signed += 1;
            Packet::Bytes(buf)
        }
        Some(_) => {
            // Cleartext (text) or other non-HMAC auth-type — TLV
            // already carries the secret bytes from `hello_generate`;
            // nothing to patch in.
            link.state.auth_tx_signed += 1;
            Packet::Packet(packet)
        }
        None => Packet::Packet(packet),
    };

    let _ = link
        .ptx
        .send(PacketMessage::Send(outgoing, ifindex, level, mac));
    Ok(())
}

pub fn has_level(is_level: IsLevel, level: Level) -> bool {
    match level {
        Level::L1 => matches!(is_level, IsLevel::L1 | IsLevel::L1L2),
        Level::L2 => matches!(is_level, IsLevel::L2 | IsLevel::L1L2),
    }
}

pub fn hello_originate(link: &mut LinkTop, level: Level) {
    // An interface IS-IS is not enabled on, and a passive circuit (incl.
    // loopbacks), run no Hello protocol: don't send, and make sure no
    // periodic timer survives a transition into either. `hello_send`
    // guards too, but clearing the timer here avoids arming a no-op
    // repeat.
    if !link.config.enabled() || link.is_passive() {
        *link.timer.hello.get_mut(&level) = None;
        return;
    }
    if has_level(link.state.level(), level) {
        // hello_send regenerates the PDU itself; we only send one
        // immediately and (re-)arm the periodic timer here.
        let _ = hello_send(link, level);
        *link.timer.hello.get_mut(&level) = Some(hello_timer(link, level));
    }
}

pub fn start(link: &mut LinkTop) {
    // Passive circuits (operator-set `passive`, or any loopback) run no
    // Hello protocol, so there is nothing to start. Non-passive links
    // arm Hellos per level below.
    if link.is_passive() {
        return;
    }
    for level in [Level::L1, Level::L2] {
        hello_originate(link, level);
    }
}

pub fn stop(link: &mut LinkTop) {
    for level in [Level::L1, Level::L2] {
        *link.state.hello.get_mut(&level) = None;
        *link.timer.hello.get_mut(&level) = None;
    }
}

/// The levels the circuit runs become `new_level`: the interface's
/// `circuit-type` was set or deleted.
///
/// A level the circuit no longer runs ends there (`level_leave`). A level
/// it takes up starts its Hello: the timer of a level is armed where the
/// circuit runs the level, so nothing else would send the first one, and
/// two routers that both take the level up would each wait to hear the
/// other. Either way the LSP of the level is built again, with or without
/// the circuit's prefixes.
///
/// On a point-to-point link the Hello says which levels the circuit runs,
/// and the neighbour ends or starts its side on it (`hello_p2p_recv`). A
/// level the circuit keeps therefore sends one now when no level taken up
/// has, rather than when its timer next fires.
pub fn circuit_level_set(link: &mut LinkTop, new_level: IsLevel) {
    let old_level = link.state.level();
    if old_level == new_level {
        return;
    }
    link.state.set_level(new_level);

    for level in [Level::L1, Level::L2] {
        if has_level(old_level, level) && !has_level(new_level, level) {
            level_leave(link, level);
        }
    }

    // The instance holds a link record for every interface of the system:
    // on one IS-IS is not enabled on there is nothing to start.
    if !link.config.enabled() {
        return;
    }
    let mut told = false;
    for level in [Level::L1, Level::L2] {
        if has_level(new_level, level) && !has_level(old_level, level) {
            hello_originate(link, level);
            let _ = link.tx.send(Message::LspOriginate(level, None));
            told = true;
        }
    }
    if !told
        && link.is_p2p()
        && let Some(level) = [Level::L1, Level::L2]
            .into_iter()
            .find(|level| has_level(new_level, *level))
    {
        hello_originate(link, level);
    }
}

/// The circuit stops running `level`. Its Hello stops, and each adjacency
/// it has at the level ends now, the way one ends whose hold time has run
/// out (`nbr_hold_timer_expire`): the neighbour leaves the LSP, its
/// labels and SIDs go back, and its BFD session is given back unless the
/// adjacency of the other level uses it. A neighbour held down at the
/// level after a BFD failure is no longer held: there is no adjacency
/// for it to come back to.
///
/// The adjacency stayed until the hold time of the neighbour's last Hello
/// had run out, since Hellos of the level were no longer read: in the LSP
/// and with routes over it, at a level the circuit was not in.
///
/// On a LAN the circuit is no member of the level's LAN any more: it is
/// not its Designated IS, whose pseudonode LSP is purged, and it points
/// at no pseudonode.
fn level_leave(link: &mut LinkTop, level: Level) {
    *link.timer.hello.get_mut(&level) = None;
    *link.state.hello.get_mut(&level) = None;

    // A neighbour held down has an entry only if it was heard from since
    // its session failed.
    let mut sys_ids: Vec<IsisSysId> = link.state.nbrs.get(&level).keys().copied().collect();
    for sys_id in link.state.bfd_holddown.get(&level) {
        if !sys_ids.contains(sys_id) {
            sys_ids.push(*sys_id);
        }
    }
    for sys_id in sys_ids {
        nbr_hold_timer_expire(link, level, sys_id, true);
    }

    if *link.state.dis_status.get(&level) == DisStatus::Myself {
        dis_dropping(link, level);
    }
    *link.state.dis_status.get_mut(&level) = DisStatus::NotSelected;
    *link.state.adj.get_mut(&level) = None;
    link.lsdb.get_mut(&level).adj_clear(link.ifindex);
    *link.timer.csnp.get_mut(&level) = None;
    *link.timer.dis.get_mut(&level) = None;

    // The circuit's prefixes leave the LSP of the level with its
    // neighbours; the new LSP is what schedules the SPF.
    if link.config.enabled() {
        let _ = link.tx.send(Message::LspOriginate(level, None));
    }
}

pub fn dis_becoming(link: &mut LinkTop, level: Level) {
    use IfsmEvent::*;

    // The circuit id is allocated when the interface is enabled. The id
    // space is only 1..=255, so it can be exhausted. In that case it is
    // safe to suspend DIS processing rather than go forward.
    if link.circuit_id == 0 {
        tracing::warn!(
            "isis: {} elected DIS without a circuit id; suspending DIS processing",
            link.state.name
        );
        return;
    }
    let lsp_id = IsisLspId::new(link.up_config.net.sys_id(), link.circuit_id, 0);

    // Register adjacency with LAN ID.
    *link.state.adj.get_mut(&level) = Some((lsp_id.neighbor_id(), None));
    link.lsdb.get_mut(&level).adj_set(link.ifindex);

    // Regenerate Hello.
    link.event(Message::Ifsm(HelloOriginate, link.ifindex, Some(level)));
}

pub fn dis_dropping(link: &mut LinkTop, level: Level) {
    // Only purge if we have an adjacency (meaning we were DIS)
    let Some((adj, _)) = link.state.adj.get(&level) else {
        return;
    };

    // Create pseudonode LSP ID from the adjacency
    let pseudonode_lsp_id = IsisLspId::from_neighbor_id(*adj, 0);

    // Send purge message to the main IS-IS instance
    link.tx
        .send(Message::LspPurge(level, pseudonode_lsp_id))
        .unwrap();

    // LAN_ID is cleared.
    *link.state.adj.get_mut(&level) = None;
}

pub fn mac_str(mac: &Option<MacAddr>) -> String {
    if let Some(mac) = mac {
        format!("{}", mac)
    } else {
        "".to_string()
    }
}

pub fn csnp_timer(link: &LinkTop, level: Level) -> Timer {
    let tx = link.tx.clone();
    let ifindex = link.ifindex;
    Timer::immediate_repeat(link.config.csnp_interval(), move || {
        let tx = tx.clone();
        async move {
            use IfsmEvent::*;
            let msg = Message::Ifsm(CsnpTimerExpire, ifindex, Some(level));
            let _ = tx.send(msg);
        }
    })
}

// DIS Selection
/// Debounce interval for a LAN DIS (re)election, in milliseconds.
/// Election triggers that arrive within this window coalesce into one
/// run — long enough to let a burst of hellos (each carrying a peer's
/// priority / SNPA / LAN-ID) settle, short enough that convergence is
/// not visibly delayed.
const DIS_ELECT_DEBOUNCE_MS: u64 = 100;

/// Schedule a debounced LAN DIS (re)election on this circuit and level.
///
/// Running `dis_selection` synchronously at every trigger (each hello,
/// each adjacency change) elected from inconsistent, mid-update snapshots
/// and could split-brain / flap the DIS. Instead every trigger arms this
/// single coalescing timer: the first arms it, later ones fold in while
/// it is pending, and when it fires exactly one election runs against the
/// settled neighbour state. Mirrors FRR's scheduled `isis_run_dr`
/// (`run_dr_elect` flag + `t_run_dr` timer, isis_dr.c). The timer slot is
/// cleared in the `DisSelection` handler so the next trigger re-arms it.
pub fn dis_schedule(link: &mut LinkTop, level: Level) {
    if link.timer.dis.get(&level).is_some() {
        return;
    }
    let tx = link.tx.clone();
    let ifindex = link.ifindex;
    *link.timer.dis.get_mut(&level) = Some(Timer::once_ms(DIS_ELECT_DEBOUNCE_MS, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.send(Message::Ifsm(IfsmEvent::DisSelection, ifindex, Some(level)));
        }
    }));
}

pub fn dis_selection(link: &mut LinkTop, level: Level) {
    // A point-to-point circuit has no Designated IS: its one adjacency is
    // listed under the neighbour's own id, and there is no pseudonode.
    // An election is asked for here all the same — by a change of the
    // interface's hardware address, by a `priority` leaf, by a timer
    // armed while the circuit was a LAN and run out after it had been
    // made point-to-point. It found the one neighbour Up, elected this
    // router, and put a pseudonode where the adjacency was: the LSP then
    // listed a LAN the neighbour did not, and the link was one-way.
    if link.is_p2p() {
        return;
    }

    // 8.4.5 LAN designated intermediate systems
    //
    // A LAN Designated Intermediate System is the highest priority Intermediate
    // system in a particular set on the LAN, with numerically highest MAC
    // source SNPAAddress breaking ties. (See 7.1.8 for how to compare LAN
    // addresses.)
    fn is_better(nbr: &Neighbor, curr_priority: u8, curr_mac: &Option<MacAddr>) -> bool {
        nbr.priority > curr_priority
            || (nbr.priority == curr_priority
                && match (&nbr.mac, curr_mac) {
                    (Some(n_mac), Some(c_mac)) => n_mac > c_mac,
                    _ => false,
                })
    }

    // Store current DIS state for tracking
    let old_status = *link.state.dis_status.get(&level);
    // let old_sys_id = *link.state.dis_sys_id.get(&level);

    // Reset current status.
    let mut best_sys_id: Option<IsisSysId> = None;
    let mut best_priority = link.config.priority();
    let mut best_mac = link.state.mac;

    // We will check at least one Up state neighbor exists.
    let mut nbrs_up = 0;

    // Track Up neighbor count and candidate DIS.
    for (sys_id, nbr) in link.state.nbrs.get_mut(&level).iter_mut() {
        // Clear neighbor DIS flag, this will be updated following DIS
        // selection process.
        nbr.is_dis = false;

        // Skip neighbor which state is not Up.
        if nbr.state != NfsmState::Up {
            continue;
        }

        if is_better(nbr, best_priority, &best_mac) {
            best_priority = nbr.priority;
            best_mac = nbr.mac;
            best_sys_id = Some(*sys_id);
        }
        nbrs_up += 1;
    }

    // Logging.
    if link.tracing.should_trace_fsm() {
        tracing::info!(
            "[NBR] DIS selection on {} up neighbor count {}",
            link.ifindex,
            nbrs_up
        );
    }

    // DIS selection and get new status and new sys_id.
    let (new_status, new_sys_id, lan_id, reason) = if nbrs_up == 0 {
        (
            DisStatus::NotSelected,
            None,
            None,
            "No up neighbors".to_string(),
        )
    } else if let Some(ref sys_id) = best_sys_id {
        // DIS is other IS.
        let Some(nbr) = link.state.nbrs.get_mut(&level).get_mut(sys_id) else {
            return;
        };
        nbr.is_dis = true;

        // Defer the DisStatus::Other transition until the elected DIS
        // has published a LAN ID. Without it we can't register the
        // pseudonode adjacency, so transitioning now would leave us in
        // Other-with-adj=None — CSNPs would be dropped (packet.rs
        // csnp_recv guards on adj.is_some()), the self LSP would miss
        // its pseudonode reach entry, and `show isis interface` would
        // report an inconsistent DIS without a binding. Election
        // outcome is recorded (`nbr.is_dis = true`); the next hello from
        // this DIS carries a non-empty LAN-ID, which hello_recv detects
        // as a changed DIS input and schedules a re-election for — and
        // that run completes the transition cleanly.
        if nbr.lan_id.is_empty() {
            if link.tracing.should_trace_fsm() {
                tracing::info!(
                    "[NBR] DIS election: {} elected but LAN ID not yet known, deferring transition",
                    nbr.sys_id
                );
            }
            return;
        }

        let reason = format!(
            "Neighbor is {} elected (priority: {}, mac: {})",
            nbr.sys_id,
            nbr.priority,
            mac_str(&nbr.mac),
        );

        (DisStatus::Other, Some(nbr.sys_id), Some(nbr.lan_id), reason)
    } else {
        // DIS is myself.
        let sys_id = Some(link.up_config.net.sys_id());
        let reason = format!(
            "Self is elected (priority: {}, neighbors: {})",
            link.config.priority(),
            nbrs_up
        );
        (DisStatus::Myself, sys_id, None, reason)
    };

    if link.tracing.should_trace_fsm() {
        tracing::info!(
            "[NBR] DIS selection {:?} -> {:?} {}",
            old_status,
            new_status,
            reason
        );
    }

    // A change of the *elected DIS* while our status stays Other (a
    // higher-priority IS joined or a peer raised its priority, so the LAN
    // switches from DIS X to DIS Y — both leaving us a non-DIS member).
    // Status is unchanged (Other -> Other), but the pseudonode we point at
    // moved: the currently registered adjacency LAN-ID no longer matches
    // the newly elected DIS's. Without treating this as a change, the block
    // below is skipped and we keep a dangling adjacency to the old DIS's
    // pseudonode — which that ex-DIS has since purged — so SPF routes
    // through a pseudonode that no longer exists and the LAN splits.
    let dis_identity_changed = match (link.state.adj.get(&level), &lan_id) {
        (Some((cur_lan_id, _)), Some(new_lan_id)) => cur_lan_id != new_lan_id,
        _ => false,
    };

    // Perform DIS change when status or the elected DIS identity changed.
    if old_status != new_status || dis_identity_changed {
        match old_status {
            DisStatus::NotSelected => {
                // Nothing to do.
            }
            DisStatus::Myself => {
                // Remove pseudo node LSP and clear LAN_ID.
                dis_dropping(link, level);

                // Stop CSNP timer.
                *link.timer.csnp.get_mut(&level) = None;
            }
            DisStatus::Other => {
                // No need of stopping CSNP timer.
                // No need of removing pseudo node LSP.
                // Clear adj information.
                *link.state.adj.get_mut(&level) = None;
            }
        }
        match new_status {
            DisStatus::NotSelected => {
                // Nothing to do.
            }
            DisStatus::Myself => {
                dis_becoming(link, level);
            }
            DisStatus::Other => {
                use IfsmEvent::*;
                if link.tracing.should_trace_fsm() {
                    tracing::info!(
                        "[NBR] Adjacency {:?} LAN ID {}",
                        link.state.adj.get(&level),
                        DisplayOpt(&lan_id)
                    );
                }
                if link.state.adj.get(&level).is_none()
                    && let Some(lan_id) = lan_id
                {
                    if link.tracing.should_trace_fsm() {
                        tracing::info!("[NBR] Adjacency set {}", lan_id);
                    }
                    *link.state.adj.get_mut(&level) = Some((lan_id, None));
                    link.lsdb.get_mut(&level).adj_set(link.ifindex);
                    link.event(Message::Ifsm(HelloOriginate, link.ifindex, Some(level)));
                }
            }
        }

        // Update link's DIS status to the new one.
        *link.state.dis_status.get_mut(&level) = new_status;

        // LSP Originate.
        link.event(Message::LspOriginate(level, None));

        // CSNP timer for when DIS is me.
        if new_status == DisStatus::Myself && link.timer.csnp.get(&level).is_none() {
            *link.timer.csnp.get_mut(&level) = Some(csnp_timer(link, level));
        }

        // Record changes.
        link.state
            .dis_stats
            .get_mut(&level)
            .record_change(old_status, new_status, new_sys_id, reason);
    }

    // (Re)originate our pseudonode LSP whenever we are the DIS on this
    // LAN — not only when we *became* DIS. `dis_selection` runs on every
    // LAN adjacency Up/Down transition (packet.rs Init<->Up, nfsm hold
    // expiry), so a router that joins or leaves while we stay DIS reaches
    // this point with old_status == new_status == Myself and the block
    // above is skipped. Without re-originating here that member is never
    // folded into (ISO 10589 §7.3.16) — or out of — the pseudonode LSP's
    // TLV 22 IS-reach list, so it is unreachable in every speaker's SPF.
    // `process_dis_originate` is idempotent on the member set (it only
    // bumps the sequence when the set actually changed), so firing this on
    // every transition does not churn the LSP. `dis_becoming` registered
    // the pseudonode adjacency when we first became DIS, so the
    // neighbor_id is present. Mirrors FRR lsp_regenerate_schedule_pseudo()
    // on adjacency state change (isis_adjacency.c).
    if new_status == DisStatus::Myself
        && let Some((neighbor_id, _)) = link.state.adj.get(&level)
    {
        link.event(Message::DisOriginate(level, *neighbor_id, None));
    }
}
