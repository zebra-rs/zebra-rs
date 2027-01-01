use std::collections::BTreeMap;
use std::time::Duration;

use bytes::BytesMut;
use isis_packet::*;
use tokio::time::Instant;

use crate::context::Timer;

use super::{Level, LinkTop, Lsdb, Message, MsgSender, Packet, PacketMessage, auth, psnp_send_pdu};

#[derive(Default)]
pub struct LspFloodMap(pub BTreeMap<IsisLspId, IsisLspEntry>);

impl LspFloodMap {
    pub fn set(&mut self, lsp: &IsisLspEntry) {
        self.0.insert(lsp.lsp_id, lsp.clone());
    }

    pub fn clear(&mut self, lsp_id: &IsisLspId) {
        self.0.remove(lsp_id);
    }
}

/// One version of an LSP: a new one has another sequence number, and
/// a purge has the sequence number of what it purges and no lifetime.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LspVersion {
    seq_number: u32,
    checksum: u16,
    purge: bool,
}

impl LspVersion {
    fn of(lsp: &IsisLsp) -> Self {
        Self {
            seq_number: lsp.seq_number,
            checksum: lsp.checksum,
            purge: lsp.hold_time == 0,
        }
    }
}

/// An LSP that went out on a circuit: which version, and when.
struct LspSent {
    version: LspVersion,
    at: Instant,
}

#[derive(Default)]
pub struct LspFlood {
    pub srm: LspFloodMap,
    pub srm_timer: Option<Timer>,
    pub ssn: LspFloodMap,
    pub ssn_timer: Option<Timer>,
    /// The LSPs sent on the circuit within its interval:
    /// [`LSP_RETRANSMIT_INTERVAL_MS`] on a point-to-point circuit,
    /// [`LSP_RESEND_INTERVAL_MS`] on a LAN.
    sent: BTreeMap<IsisLspId, LspSent>,
    /// The pass for the LSPs that are to go when their interval is over:
    /// those a pass put off, and on a point-to-point circuit those it
    /// sent, which go again unless they are acknowledged.
    resend_timer: Option<Timer>,
}

impl Lsdb {
    pub fn adj_set(&mut self, ifindex: u32) {
        self.adj.entry(ifindex).or_default();
    }

    pub fn adj_clear(&mut self, ifindex: u32) {
        self.adj.remove(&ifindex);
    }

    pub fn srm_set(&mut self, tx: &MsgSender, level: Level, lsp_id: &IsisLspId, ifindex: u32) {
        if let Some(flags) = self.adj.get_mut(&ifindex) {
            flags.srm.set(&IsisLspEntry {
                lsp_id: *lsp_id,
                ..Default::default()
            });
            if flags.srm_timer.is_none() {
                flags.srm_timer = Some(srm_timer(tx, level, ifindex));
            }
        }
    }

    pub fn srm_set_all(&mut self, tx: &MsgSender, level: Level, lsp_id: &IsisLspId) {
        for (link, flags) in self.adj.iter_mut() {
            flags.srm.set(&IsisLspEntry {
                lsp_id: *lsp_id,
                ..Default::default()
            });
            if flags.srm_timer.is_none() {
                flags.srm_timer = Some(srm_timer(tx, level, *link));
            }
        }
    }

    pub fn srm_set_other(
        &mut self,
        tx: &MsgSender,
        level: Level,
        lsp_id: &IsisLspId,
        ifindex: u32,
    ) {
        for (link, flags) in self.adj.iter_mut() {
            if *link != ifindex {
                flags.srm.set(&IsisLspEntry {
                    lsp_id: *lsp_id,
                    ..Default::default()
                });
                if flags.srm_timer.is_none() {
                    flags.srm_timer = Some(srm_timer(tx, level, *link));
                }
            }
        }
    }

    pub fn srm_clear(&mut self, lsp_id: &IsisLspId, ifindex: u32) {
        if let Some(flags) = self.adj.get_mut(&ifindex) {
            flags.srm.clear(lsp_id);
        }
    }

    pub fn ssn_set(&mut self, tx: &MsgSender, level: Level, lsp: &IsisLspEntry, ifindex: u32) {
        if let Some(flags) = self.adj.get_mut(&ifindex) {
            flags.ssn.set(lsp);
            if flags.ssn_timer.is_none() {
                flags.ssn_timer = Some(ssn_timer(tx, level, ifindex));
            }
        }
    }

    pub fn ssn_clear(&mut self, lsp_id: &IsisLspId, ifindex: u32) {
        if let Some(flags) = self.adj.get_mut(&ifindex) {
            flags.ssn.clear(lsp_id);
        }
    }

    pub fn ssn_clear_other(&mut self, lsp_id: &IsisLspId, ifindex: u32) {
        for (link, flags) in self.adj.iter_mut() {
            if *link != ifindex {
                flags.ssn.clear(lsp_id);
            }
        }
    }
}

pub fn srm_set(top: &mut LinkTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb
        .get_mut(&level)
        .srm_set(top.tx, level, lsp_id, top.ifindex);
}

pub fn srm_set_other(top: &mut LinkTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb
        .get_mut(&level)
        .srm_set_other(top.tx, level, lsp_id, top.ifindex);
}

pub fn srm_clear(top: &mut LinkTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb.get_mut(&level).srm_clear(lsp_id, top.ifindex);
}

pub fn ssn_set(top: &mut LinkTop, level: Level, lsp: &IsisLspEntry) {
    top.lsdb
        .get_mut(&level)
        .ssn_set(top.tx, level, lsp, top.ifindex);
}

pub fn ssn_clear(top: &mut LinkTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb.get_mut(&level).ssn_clear(lsp_id, top.ifindex);
}

pub fn ssn_clear_other(top: &mut LinkTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb
        .get_mut(&level)
        .ssn_clear_other(lsp_id, top.ifindex);
}

pub fn srm_advertise(top: &mut LinkTop, level: Level, ifindex: u32) {
    let now = Instant::now();

    // On a point-to-point circuit an LSP is sent until the neighbour
    // acknowledges it (ISO 10589 7.3.15.5 a): it keeps its SRM flag when
    // it is sent, and what clears the flag is a sequence numbers PDU of
    // the neighbour, or the LSP itself coming back. On a LAN nobody
    // acknowledges an LSP and it is sent once.
    let until_acknowledged = top.is_p2p();
    let resend_interval = Duration::from_millis(if until_acknowledged {
        LSP_RETRANSMIT_INTERVAL_MS
    } else {
        LSP_RESEND_INTERVAL_MS
    });

    // Extract SRM entries first to avoid borrow checker issues.
    let srm_entries: Vec<IsisLspId> = {
        let Some(adj) = top.lsdb.get_mut(&level).adj.get_mut(&ifindex) else {
            return;
        };
        adj.srm_timer = None;
        adj.resend_timer = None;
        adj.sent
            .retain(|_, sent| now.duration_since(sent.at) < resend_interval);

        if adj.srm.0.is_empty() {
            return;
        }

        adj.srm.0.keys().cloned().collect()
    };

    // An LSP is flooded as a single link-layer frame — IS-IS PDUs are
    // never fragmented at the link layer. When the configured lsp-mtu
    // is larger than this interface's MTU, an LSP generated at that
    // size cannot fit on the wire, so drop it rather than emit a frame
    // the kernel (or peer) will reject. The SRM flags are still cleared
    // below so we don't busy-loop re-arming the send timer; the LSPs
    // re-flood once the MTU mismatch is resolved and origination next
    // marks them.
    let lsp_mtu = top.up_config.lsp_mtu() as u32;
    let if_mtu = top.state.mtu;
    if lsp_mtu > if_mtu {
        tracing::warn!(
            "[LspFlood] {}: dropping {} LSP flood: lsp-mtu {} exceeds interface MTU {}",
            top.state.name,
            level,
            lsp_mtu,
            if_mtu
        );
        if let Some(adj) = top.lsdb.get_mut(&level).adj.get_mut(&ifindex) {
            for lsp_id in &srm_entries {
                adj.srm.0.remove(lsp_id);
            }
        }
        return;
    }

    // RFC 9666 §5.2: toward Outside Routers, L2 LSPs of Inside
    // Routers (or any LSP carrying the Area Proxy TLV) must not be
    // flooded — only the Proxy LSP and other outside LSPs cross the
    // boundary. This transmit choke point covers every SRM setter
    // (origination fan-out, §7.3.15.1 re-flood, PSNP/CSNP-driven
    // requests), so an outside peer requesting a suppressed LSP gets
    // silence rather than a leak.
    let boundary = level == Level::L2 && top.is_outside_circuit();

    // The soonest an LSP that is still marked after this pass may go:
    // one the pass puts off, or one it sends on a point-to-point
    // circuit.
    let mut resend_in: Option<Duration> = None;

    // Send LSPs for each SRM entry.
    for lsp_id in srm_entries {
        if boundary
            && super::area_proxy::boundary_filtered(
                top.lsdb.get(&Level::L1),
                top.lsdb.get(&Level::L2),
                &lsp_id,
            )
        {
            if let Some(adj) = top.lsdb.get_mut(&level).adj.get_mut(&ifindex) {
                adj.srm.0.remove(&lsp_id);
            }
            continue;
        }
        let lsdb = top.lsdb.get(&level);
        let mut sent = None;
        if let Some(lsa) = lsdb.get(&lsp_id) {
            let version = LspVersion::of(&lsa.lsp);

            // This version went out on this circuit a moment ago: it
            // keeps its SRM flag and waits for the rest of the interval.
            if let Some(last) = lsdb.adj.get(&ifindex).and_then(|adj| adj.sent.get(&lsp_id))
                && last.version == version
            {
                let wait = resend_interval.saturating_sub(now.duration_since(last.at));
                resend_in = Some(resend_in.map_or(wait, |soonest| soonest.min(wait)));
                continue;
            }

            let hold_time = lsa.remaining_lifetime();

            if !lsa.bytes.is_empty() {
                let mut buf = BytesMut::from(&lsa.bytes[..]);
                isis_packet::write_hold_time(&mut buf, hold_time);

                let _ = top.ptx.send(PacketMessage::Send(
                    Packet::Bytes(buf),
                    ifindex,
                    level,
                    top.dest(),
                ));
                sent = Some(LspSent { version, at: now });
            }
        }

        let Some(adj) = top.lsdb.get_mut(&level).adj.get_mut(&ifindex) else {
            continue;
        };
        let Some(sent) = sent else {
            // Nothing went out: there is no such LSP any more, or
            // nothing of it to send.
            adj.srm.0.remove(&lsp_id);
            continue;
        };
        adj.sent.insert(lsp_id, sent);
        if until_acknowledged {
            // Still marked: it goes again an interval from now unless
            // the neighbour has acknowledged it by then.
            resend_in =
                Some(resend_in.map_or(resend_interval, |soonest| soonest.min(resend_interval)));
        } else {
            adj.srm.0.remove(&lsp_id);
        }
    }

    if let Some(wait) = resend_in
        && let Some(adj) = top.lsdb.get_mut(&level).adj.get_mut(&ifindex)
    {
        adj.resend_timer = Some(resend_timer(top.tx, level, ifindex, wait));
    }
}

pub fn ssn_advertise(link: &mut LinkTop, level: Level) {
    // Drain the SSN set first so the boundary filter below can borrow
    // the LSDB immutably.
    let drained: Vec<IsisLspEntry> = {
        let Some(adj) = link.lsdb.get_mut(&level).adj.get_mut(&link.ifindex) else {
            return;
        };
        adj.ssn_timer = None;
        if adj.ssn.0.is_empty() {
            return;
        }
        let mut entries = Vec::new();
        while let Some((_, entry)) = adj.ssn.0.pop_first() {
            entries.push(entry);
        }
        entries
    };

    // RFC 9666 §5.2: PSNPs toward Outside Routers must not reference
    // boundary-filtered LSPs (an ack or request for a suppressed LSP
    // would resurrect it); an emptied PSNP is not sent at all.
    let boundary = level == Level::L2 && link.is_outside_circuit();
    let drained: Vec<IsisLspEntry> = if boundary {
        drained
            .into_iter()
            .filter(|entry| {
                !super::area_proxy::boundary_filtered(
                    link.lsdb.get(&Level::L1),
                    link.lsdb.get(&Level::L2),
                    &entry.lsp_id,
                )
            })
            .collect()
    } else {
        drained
    };
    if drained.is_empty() {
        return;
    }

    // §5.2: SNPs on an Outside Circuit are sourced from the Proxy
    // System ID, like the IIHs that formed the adjacency.
    let source_id = link
        .hello_source_id()
        .unwrap_or_else(|| link.up_config.net.sys_id());

    // Interface MTU.
    let mtu = link.state.mtu as usize;

    // PSNPs are signed per RFC 5304 §3 with the level's area or
    // domain password; the Auth TLV is appended after the LspEntries
    // TLV and so eats into the per-fragment entry budget.
    let auth_cfg = super::lsp::level_auth_cfg(link.up_config, level);
    let resolved = auth::resolve_send(auth_cfg, link.key_chains, chrono::Utc::now());
    let auth_size = auth::auth_tlv_wire_size(resolved.as_ref());

    let available_len = {
        let mut buf = BytesMut::new();

        let psnp = IsisPsnp {
            source_id: IsisSysId::default(),
            source_id_circuit: 0,
            ..Default::default()
        };

        let packet = IsisPacket::from(IsisType::L1Psnp, IsisPdu::L1Psnp(psnp.clone()));
        packet.emit(&mut buf);
        if parse(&buf).is_err() {
            return;
        }

        let packet_len = buf.len();
        let base_len = 3;
        let tlv_header_len = 2;

        let total_base_len = packet_len + base_len + tlv_header_len + auth_size;
        if mtu <= total_base_len {
            return;
        }
        mtu - total_base_len
    };

    // 16 is IsisLspEntry's length. Cap at MAX_ENTRIES (15): a single
    // LspEntries TLV's one-octet Length field only spans 255 bytes, so a
    // larger batch would wrap the length byte while emit() writes every
    // entry. Larger ack sets span more PSNPs.
    let entry_size_max = (available_len / 16).min(IsisTlvLspEntries::MAX_ENTRIES);

    let mut psnps: Vec<IsisPsnp> = vec![];
    let mut tlvs = IsisTlvLspEntries::default();

    let mut entry_size = 0;

    for entry in drained {
        tlvs.entries.push(entry);

        entry_size += 1;
        if entry_size == entry_size_max {
            let mut psnp_tlvs: Vec<IsisTlv> = vec![tlvs.clone().into()];
            auth::append_auth_tlv(&mut psnp_tlvs, resolved.as_ref());
            let psnp = IsisPsnp {
                pdu_len: 0,
                source_id,
                source_id_circuit: 0,
                tlvs: psnp_tlvs,
            };
            psnps.push(psnp);

            tlvs.entries.clear();
            entry_size = 0;
        }
    }
    if !tlvs.entries.is_empty() {
        let mut psnp_tlvs: Vec<IsisTlv> = vec![tlvs.into()];
        auth::append_auth_tlv(&mut psnp_tlvs, resolved.as_ref());
        let psnp = IsisPsnp {
            pdu_len: 0,
            source_id,
            source_id_circuit: 0,
            tlvs: psnp_tlvs,
        };
        psnps.push(psnp);
    }

    for psnp in psnps.into_iter() {
        psnp_send_pdu(link, level, psnp);
    }
}

/// How long an LSP marked for a circuit (its SRM flag) waits before the
/// circuit's marked LSPs are sent, in milliseconds.
///
/// The wait gathers what is marked together, the fragments of one
/// origination or the LSPs a CSNP asks for, into one pass over the
/// circuit. It is on the path of every LSP at every hop, so it is what
/// flooding costs per hop.
///
/// 33 ms is `minimumBroadcastLSPTransmissionInterval`, the interval
/// ISO 10589 puts between two LSPs on a LAN (7.3.15.6 in the text of
/// RFC 1142). It is used here as the wait before a pass, on every
/// circuit type.
///
/// This was `Timer::once(0, …)`, and [`Timer::once`] takes whole
/// seconds and makes zero one: every LSP waited a second at every hop.
pub(crate) const LSP_FLOOD_DELAY_MS: u64 = 33;

fn srm_timer(tx: &MsgSender, level: Level, ifindex: u32) -> Timer {
    let tx = tx.clone();
    Timer::once_ms(LSP_FLOOD_DELAY_MS, move || {
        let tx = tx.clone();
        let msg = Message::Srm(level, ifindex);
        async move {
            let _ = tx.send(msg);
        }
    })
}

/// The least time between two sends of the same version of an LSP on
/// one circuit, in milliseconds.
///
/// A pass sends every LSP marked for the circuit, and a neighbour can
/// have any of them marked again at once: a PSNP that asks for it, or
/// a CSNP that does not list it. When passes were a second apart that
/// was at most one copy a second. With passes [`LSP_FLOOD_DELAY_MS`]
/// apart it would be thirty, of a whole database for one short CSNP.
/// So a version that went out less than this long ago keeps its mark
/// and goes when the interval is over, if it is still marked then. A
/// new version, or a purge, is another version: it goes at once.
///
/// A second is what the bound was. It is the interval of a LAN; a
/// point-to-point circuit has [`LSP_RETRANSMIT_INTERVAL_MS`].
pub(crate) const LSP_RESEND_INTERVAL_MS: u64 = 1000;

/// How long a point-to-point circuit waits for an LSP it has sent to be
/// acknowledged before it sends the LSP again, in milliseconds.
///
/// ISO 10589 7.3.15.5: an LSP sent on a point-to-point circuit keeps
/// its SRM flag, a sequence numbers PDU of the neighbour clears it, and
/// "the interval between two consecutive transmissions of the same LSP
/// shall be at least minimumLSPTransmissionInterval", five seconds. A
/// neighbour acknowledges within a second, so an LSP is sent twice only
/// when it, or its acknowledgement, was lost.
///
/// The LSP used to lose its flag when it was sent, as on a LAN, and an
/// LSP that was lost was not sent again: the neighbour kept the old one
/// until a CSNP showed the difference.
///
/// It is also the least time between two sends of the same version on
/// such a circuit, whoever asks, in the place of
/// [`LSP_RESEND_INTERVAL_MS`].
pub(crate) const LSP_RETRANSMIT_INTERVAL_MS: u64 = 5000;

/// The pass for the LSPs that are to go when their interval is over,
/// `wait` from now.
fn resend_timer(tx: &MsgSender, level: Level, ifindex: u32, wait: Duration) -> Timer {
    let tx = tx.clone();
    Timer::once_ms((wait.as_millis() as u64).max(1), move || {
        let tx = tx.clone();
        let msg = Message::Srm(level, ifindex);
        async move {
            let _ = tx.send(msg);
        }
    })
}

fn ssn_timer(tx: &MsgSender, level: Level, ifindex: u32) -> Timer {
    let tx = tx.clone();
    Timer::once(1, move || {
        let tx = tx.clone();
        let msg = Message::Ssn(level, ifindex);
        async move {
            let _ = tx.send(msg);
        }
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc::{self, UnboundedReceiver};
    use tokio::time::Instant;

    use super::*;

    const IFINDEX: u32 = 7;
    const DELAY: Duration = Duration::from_millis(LSP_FLOOD_DELAY_MS);

    fn lsp_id(n: u8) -> IsisLspId {
        IsisLspId {
            id: [0, 0, 0, 0, 0, n, 0, 0],
        }
    }

    fn lsdb_with_circuits(ifindexes: &[u32]) -> Lsdb {
        let mut lsdb = Lsdb::default();
        for ifindex in ifindexes {
            lsdb.adj_set(*ifindex);
        }
        lsdb
    }

    /// The next pass over a circuit: its level and its interface. A pass
    /// that does not come is a failure, not a test that never ends.
    async fn next_pass(rx: &mut UnboundedReceiver<Message>) -> (Level, u32) {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(Message::Srm(level, ifindex))) => (level, ifindex),
            Ok(_) => panic!("not a pass over a circuit"),
            Err(_) => panic!("no pass over a circuit"),
        }
    }

    /// Nothing more is on its way: the clock runs on for two seconds, and
    /// a timer still armed would fire in them.
    async fn no_more_passes(rx: &mut UnboundedReceiver<Message>) {
        let more = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        assert!(more.is_err(), "a pass nothing asked for");
    }

    /// An LSP marked for a circuit goes out `LSP_FLOOD_DELAY_MS` later:
    /// that wait is paid at every hop an LSP crosses, and it was a whole
    /// second while the timer was armed with zero seconds, which
    /// `Timer::once` makes one.
    #[tokio::test(start_paused = true)]
    async fn a_marked_lsp_is_sent_after_the_flood_delay() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut lsdb = lsdb_with_circuits(&[IFINDEX]);

        let marked = Instant::now();
        lsdb.srm_set(&tx, Level::L2, &lsp_id(1), IFINDEX);

        assert_eq!(next_pass(&mut rx).await, (Level::L2, IFINDEX));
        assert_eq!(marked.elapsed(), DELAY);
        // Far from the second it used to be, whatever the value becomes.
        assert!(DELAY < Duration::from_millis(100));
        no_more_passes(&mut rx).await;
    }

    /// What is marked while the wait runs goes out in the same pass: a
    /// later mark neither starts a second pass nor puts the first one off.
    #[tokio::test(start_paused = true)]
    async fn lsps_marked_during_the_wait_share_one_pass() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut lsdb = lsdb_with_circuits(&[IFINDEX]);

        let marked = Instant::now();
        lsdb.srm_set(&tx, Level::L2, &lsp_id(1), IFINDEX);
        // The timer's task starts its clock when it first runs.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(LSP_FLOOD_DELAY_MS / 2)).await;
        lsdb.srm_set(&tx, Level::L2, &lsp_id(2), IFINDEX);

        assert_eq!(next_pass(&mut rx).await, (Level::L2, IFINDEX));
        assert_eq!(marked.elapsed(), DELAY);
        let flags = lsdb.adj.get(&IFINDEX).expect("the circuit");
        assert_eq!(flags.srm.0.len(), 2, "both wait for that pass");

        // One pass, not two.
        no_more_passes(&mut rx).await;
    }

    /// An LSP of our own is marked for every circuit, each with its own
    /// wait.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_marked_for_all_circuits_is_sent_on_each() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut lsdb = lsdb_with_circuits(&[IFINDEX, IFINDEX + 1]);

        let marked = Instant::now();
        lsdb.srm_set_all(&tx, Level::L1, &lsp_id(1));

        let mut passes = vec![next_pass(&mut rx).await, next_pass(&mut rx).await];
        passes.sort_by_key(|(_, ifindex)| *ifindex);
        assert_eq!(passes, [(Level::L1, IFINDEX), (Level::L1, IFINDEX + 1)]);
        assert_eq!(marked.elapsed(), DELAY);
        no_more_passes(&mut rx).await;
    }

    /// An LSP that came in on one circuit is marked for the others, and
    /// goes on after the same wait: this is the hop of an LSP crossing a
    /// router. Nothing is sent back where it came from.
    #[tokio::test(start_paused = true)]
    async fn a_received_lsp_goes_on_over_the_other_circuits() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut lsdb = lsdb_with_circuits(&[IFINDEX, IFINDEX + 1]);

        let received = Instant::now();
        lsdb.srm_set_other(&tx, Level::L2, &lsp_id(1), IFINDEX);

        assert_eq!(next_pass(&mut rx).await, (Level::L2, IFINDEX + 1));
        assert_eq!(received.elapsed(), DELAY);

        let came_from = lsdb.adj.get(&IFINDEX).expect("the circuit");
        assert!(came_from.srm.0.is_empty());
        assert!(came_from.srm_timer.is_none());
        no_more_passes(&mut rx).await;
    }

    // -- The least time between two sends of one version on one circuit.

    use crate::isis::Isis;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::isis::lsdb::Lsa;

    const OTHER_IFINDEX: u32 = 8;
    const RESEND: Duration = Duration::from_millis(LSP_RESEND_INTERVAL_MS);

    /// An instance with circuits 7 and 8, each with flood state at
    /// Level 2, and what the instance hands to the wire.
    fn isis_with_two_circuits() -> (Isis, UnboundedReceiver<PacketMessage>) {
        let mut isis = fresh_isis();
        let (ptx, prx) = mpsc::unbounded_channel();
        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            isis.links.insert(
                ifindex,
                IsisLink {
                    ifindex,
                    ptx: ptx.clone(),
                    _read_task: crate::context::Task::spawn(async {}),
                    flags: netlink_packet_route::link::LinkFlags::empty(),
                    circuit_id: 0,
                    config: LinkConfig::default(),
                    state: LinkState::default(),
                    timer: LinkTimer::default(),
                },
            );
            // An LSP is not sent on a circuit it does not fit.
            isis.links.get_mut(&ifindex).unwrap().state.mtu = 1500;
            isis.lsdb.get_mut(&Level::L2).adj_set(ifindex);
        }
        (isis, prx)
    }

    /// The database holds this version of LSP `n`. Its last two bytes
    /// say which LSP and which version it is, for [`sent`].
    fn hold(isis: &mut Isis, n: u8, seq_number: u32, checksum: u16, hold_time: u16) {
        let mut lsa = Lsa::new(IsisLsp {
            lsp_id: lsp_id(n),
            seq_number,
            checksum,
            hold_time,
            ..Default::default()
        });
        lsa.bytes = vec![0; 64];
        lsa.bytes[62] = n;
        lsa.bytes[63] = seq_number as u8;
        isis.lsdb.get_mut(&Level::L2).map.insert(lsp_id(n), lsa);
    }

    /// Version `seq_number` of LSP `n`, as it is first received.
    fn hold_version(isis: &mut Isis, n: u8, seq_number: u32) {
        hold(isis, n, seq_number, 0x1111, 1200);
    }

    fn mark(isis: &mut Isis, ifindex: u32, n: u8) {
        let mut top = isis.link_top(ifindex).unwrap();
        srm_set(&mut top, Level::L2, &lsp_id(n));
    }

    fn is_marked(isis: &Isis, ifindex: u32, n: u8) -> bool {
        let flood = isis.lsdb.get(&Level::L2).adj.get(&ifindex).unwrap();
        flood.srm.0.contains_key(&lsp_id(n))
    }

    fn pass(isis: &mut Isis, ifindex: u32) {
        let mut top = isis.link_top(ifindex).unwrap();
        srm_advertise(&mut top, Level::L2, ifindex);
    }

    /// What went to the wire since the last call: (circuit, LSP, version).
    fn sent(prx: &mut UnboundedReceiver<PacketMessage>) -> Vec<(u32, u8, u8)> {
        let mut out = Vec::new();
        while let Ok(PacketMessage::Send(packet, ifindex, _, _)) = prx.try_recv() {
            let Packet::Bytes(bytes) = packet else {
                panic!("an LSP is sent as the bytes it was received in");
            };
            out.push((ifindex, bytes[62], bytes[63]));
        }
        out
    }

    // -- The Remaining Lifetime an LSP is sent with.

    /// The bytes of version `seq_number` of LSP `n`. The Remaining
    /// Lifetime in them is FFFF, which nothing sends: what goes out is
    /// written when the LSP is sent.
    fn bytes_of(n: u8, seq_number: u32) -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[10..12].copy_from_slice(&[0xFF, 0xFF]);
        bytes[62] = n;
        bytes[63] = seq_number as u8;
        bytes
    }

    fn version(n: u8, seq_number: u32, lifetime: u16) -> IsisLsp {
        IsisLsp {
            lsp_id: lsp_id(n),
            seq_number,
            checksum: 0x1111,
            hold_time: lifetime,
            ..Default::default()
        }
    }

    /// Version `seq_number` of LSP `n` arrives on circuit 7 with this
    /// Remaining Lifetime, none for a purge. The database takes it as
    /// it takes any LSP off the wire, its timer started.
    fn receive(isis: &mut Isis, n: u8, seq_number: u32, lifetime: u16) {
        let mut top = isis.link_top(IFINDEX).unwrap();
        let lsp = version(n, seq_number, lifetime);
        crate::isis::lsdb::insert_lsp(&mut top, Level::L2, lsp, bytes_of(n, seq_number));
        let held = isis.lsdb.get(&Level::L2).get(&lsp_id(n)).expect("held");
        assert_eq!(
            (held.lsp.seq_number, held.lsp.hold_time),
            (seq_number, lifetime),
            "the database takes the version"
        );
    }

    /// This router purges its own LSP `n`: the purge is stored as its
    /// own LSPs are.
    fn originate_purge(isis: &mut Isis, n: u8, seq_number: u32) {
        let mut top = isis.top();
        crate::isis::lsdb::insert_self_originate(
            &mut top,
            Level::L2,
            version(n, seq_number, 0),
            Some(bytes_of(n, seq_number)),
        );
    }

    /// The seconds left on the timer of LSP `n` in the database.
    fn timer_of(isis: &Isis, n: u8) -> u64 {
        let lsa = isis.lsdb.get(&Level::L2).get(&lsp_id(n)).expect("held");
        lsa.hold_timer.as_ref().expect("a timer").rem_sec()
    }

    /// What went to the wire since the last call: (LSP, the Remaining
    /// Lifetime it went with).
    fn sent_lifetimes(prx: &mut UnboundedReceiver<PacketMessage>) -> Vec<(u8, u16)> {
        let mut out = Vec::new();
        while let Ok(PacketMessage::Send(packet, _, _, _)) = prx.try_recv() {
            let Packet::Bytes(bytes) = packet else {
                panic!("an LSP is sent as the bytes it was received in");
            };
            out.push((bytes[62], u16::from_be_bytes([bytes[10], bytes[11]])));
        }
        out
    }

    /// A purge that is passed on has no Remaining Lifetime. It is kept
    /// for a minute and its timer counts that minute down, which is not
    /// its lifetime: 59 went out, and the next router was sent an LSP.
    #[tokio::test(start_paused = true)]
    async fn a_purge_that_is_passed_on_has_no_lifetime_left() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        receive(&mut isis, 1, 5, 1200);
        // Its purge, with the same sequence number.
        receive(&mut isis, 1, 5, 0);
        assert!(timer_of(&isis, 1) > 0, "the purge is kept for a while");

        mark(&mut isis, OTHER_IFINDEX, 1);
        pass(&mut isis, OTHER_IFINDEX);

        assert_eq!(sent_lifetimes(&mut prx), [(1, 0)]);
    }

    /// The same for a purge this router originates, of its pseudonode
    /// LSP when it stops being the DIS, say.
    #[tokio::test(start_paused = true)]
    async fn a_purge_this_router_originates_has_no_lifetime_left() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        originate_purge(&mut isis, 2, 6);
        assert!(timer_of(&isis, 2) > 0, "the purge is kept for a while");

        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            mark(&mut isis, ifindex, 2);
            pass(&mut isis, ifindex);
        }

        assert_eq!(sent_lifetimes(&mut prx), [(2, 0), (2, 0)]);
    }

    /// An LSP that is not a purge goes out with what is left of its
    /// lifetime, read off its timer when it is sent: not the lifetime
    /// it arrived with, and not the one in the bytes kept of it.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_is_sent_with_the_lifetime_it_has_left() {
        use crate::context::Timer;

        let (mut isis, mut prx) = isis_with_two_circuits();
        receive(&mut isis, 3, 1, 1200);
        // Five hundred seconds later its timer has 700 left.
        let lsa = isis.lsdb.get_mut(&Level::L2).map.get_mut(&lsp_id(3));
        lsa.unwrap().hold_timer = Some(Timer::once(700, || async {}));
        // Two seconds of lifetime are lifetime still.
        receive(&mut isis, 4, 1, 2);

        for n in [3, 4] {
            mark(&mut isis, OTHER_IFINDEX, n);
        }
        pass(&mut isis, OTHER_IFINDEX);

        let sent = sent_lifetimes(&mut prx);
        let [(3, long), (4, short)] = sent[..] else {
            panic!("both LSPs go out, in the order of their IDs: {sent:?}");
        };
        // A timer has run for a moment by the time it is read.
        assert!((698..=700).contains(&long), "{long}");
        assert!((1..=2).contains(&short), "{short}");
    }

    // -- A point-to-point circuit: sent until acknowledged.

    const P2P_IFINDEX: u32 = 9;
    const RETRANSMIT: Duration = Duration::from_millis(LSP_RETRANSMIT_INTERVAL_MS);

    /// An instance with circuit 7, a LAN, and circuit 9, a point-to-point
    /// circuit, each with flood state at Level 2, and what the instance
    /// hands to the wire.
    fn isis_with_a_point_to_point_circuit() -> (Isis, UnboundedReceiver<PacketMessage>) {
        use crate::isis::link::NetworkType;

        let mut isis = fresh_isis();
        let (ptx, prx) = mpsc::unbounded_channel();
        for (ifindex, network_type) in
            [(IFINDEX, NetworkType::Lan), (P2P_IFINDEX, NetworkType::P2p)]
        {
            isis.links.insert(
                ifindex,
                IsisLink {
                    ifindex,
                    ptx: ptx.clone(),
                    _read_task: crate::context::Task::spawn(async {}),
                    flags: netlink_packet_route::link::LinkFlags::empty(),
                    circuit_id: 0,
                    config: LinkConfig {
                        network_type: Some(network_type),
                        ..Default::default()
                    },
                    state: LinkState::default(),
                    timer: LinkTimer::default(),
                },
            );
            isis.links.get_mut(&ifindex).unwrap().state.mtu = 1500;
            isis.lsdb.get_mut(&Level::L2).adj_set(ifindex);
        }
        (isis, prx)
    }

    /// What a PSNP of the neighbour that lists the LSP does.
    fn acknowledge(isis: &mut Isis, ifindex: u32, n: u8) {
        let mut top = isis.link_top(ifindex).unwrap();
        srm_clear(&mut top, Level::L2, &lsp_id(n));
    }

    /// No pass in the next `secs` seconds: longer than any interval.
    async fn no_pass_for(rx: &mut UnboundedReceiver<Message>, secs: u64) {
        let more = tokio::time::timeout(Duration::from_secs(secs), rx.recv()).await;
        assert!(more.is_err(), "a pass nothing asked for");
    }

    /// On a point-to-point circuit an LSP that is sent stays marked, and
    /// goes again every five seconds until the neighbour acknowledges
    /// it. It was sent once, and an LSP that was lost on the way was not
    /// sent again.
    #[tokio::test(start_paused = true)]
    async fn on_a_point_to_point_circuit_an_lsp_is_sent_until_it_is_acknowledged() {
        // ISO 10589's minimumLSPTransmissionInterval.
        assert_eq!(RETRANSMIT, Duration::from_secs(5));
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);

        let first = Instant::now();
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);
        assert!(is_marked(&isis, P2P_IFINDEX, 1), "not acknowledged yet");

        for again in 1..=3 {
            assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
            assert_eq!(first.elapsed(), RETRANSMIT * again);
            pass(&mut isis, P2P_IFINDEX);
            assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);
            assert!(is_marked(&isis, P2P_IFINDEX, 1));
        }

        acknowledge(&mut isis, P2P_IFINDEX, 1);
        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), []);
        no_pass_for(&mut isis.rx, 30).await;
    }

    /// The usual case: the neighbour acknowledges within a second, and
    /// the LSP has gone once.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_that_is_acknowledged_is_not_sent_again() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);

        tokio::time::advance(Duration::from_secs(1)).await;
        acknowledge(&mut isis, P2P_IFINDEX, 1);
        assert!(!is_marked(&isis, P2P_IFINDEX, 1));

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), []);
        no_pass_for(&mut isis.rx, 30).await;
    }

    /// On a LAN nobody acknowledges an LSP: it is sent once and is no
    /// longer marked, and nothing is armed to send it again.
    #[tokio::test(start_paused = true)]
    async fn on_a_lan_an_lsp_is_sent_once() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);
        assert!(!is_marked(&isis, IFINDEX, 1));
        no_pass_for(&mut isis.rx, 30).await;
    }

    /// A new version does not wait for the old one to be acknowledged,
    /// and it is the new one that is sent again.
    #[tokio::test(start_paused = true)]
    async fn a_new_version_is_sent_at_once_and_is_what_is_sent_again() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);

        tokio::time::advance(Duration::from_secs(1)).await;
        let second = Instant::now();
        hold_version(&mut isis, 1, 2);
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 2)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        assert_eq!(second.elapsed(), RETRANSMIT);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 2)]);
    }

    /// A neighbour that asks for the LSP again, with a PSNP or a CSNP,
    /// gets it when the five seconds are over, not before: that is the
    /// least time between two sends of an LSP on such a circuit.
    #[tokio::test(start_paused = true)]
    async fn on_a_point_to_point_circuit_asking_again_does_not_bring_it_sooner() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);

        let first = Instant::now();
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);

        // Past the interval of a LAN.
        tokio::time::advance(RESEND + Duration::from_millis(500)).await;
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), []);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        assert_eq!(first.elapsed(), RETRANSMIT);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);
    }

    /// Two LSPs sent two seconds apart are each sent again five seconds
    /// after their own time.
    #[tokio::test(start_paused = true)]
    async fn lsps_sent_at_different_times_are_each_sent_again_at_their_own() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);
        hold_version(&mut isis, 2, 1);

        let first = Instant::now();
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        tokio::time::advance(Duration::from_secs(2)).await;
        mark(&mut isis, P2P_IFINDEX, 2);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1), (P2P_IFINDEX, 2, 1)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        assert_eq!(first.elapsed(), RETRANSMIT);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        assert_eq!(first.elapsed(), RETRANSMIT + Duration::from_secs(2));
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 2, 1)]);
    }

    /// An LSP that has gone from the database, or has nothing to send,
    /// does not stay marked for ever.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_that_does_not_go_out_does_not_stay_marked() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();

        // Gone after it was sent.
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);
        isis.lsdb.get_mut(&Level::L2).map.remove(&lsp_id(1));
        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, P2P_IFINDEX));
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), []);
        assert!(!is_marked(&isis, P2P_IFINDEX, 1));
        no_pass_for(&mut isis.rx, 30).await;

        // Never there.
        mark(&mut isis, P2P_IFINDEX, 2);
        pass(&mut isis, P2P_IFINDEX);
        assert!(!is_marked(&isis, P2P_IFINDEX, 2));

        // There, with no bytes to send.
        hold_version(&mut isis, 3, 1);
        isis.lsdb
            .get_mut(&Level::L2)
            .map
            .get_mut(&lsp_id(3))
            .unwrap()
            .bytes
            .clear();
        mark(&mut isis, P2P_IFINDEX, 3);
        pass(&mut isis, P2P_IFINDEX);
        assert!(!is_marked(&isis, P2P_IFINDEX, 3));
        assert_eq!(sent(&mut prx), []);

        // The two marks armed a pass each time; neither left one behind
        // to send anything again.
        for _ in 0..10 {
            let armed = tokio::time::timeout(Duration::from_secs(30), isis.rx.recv()).await;
            let Ok(Some(_)) = armed else {
                break;
            };
            pass(&mut isis, P2P_IFINDEX);
        }
        assert_eq!(sent(&mut prx), []);
    }

    /// When the adjacency ends, what was not acknowledged is nobody's
    /// to send any more.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_adjacency_ends_the_sending() {
        let (mut isis, mut prx) = isis_with_a_point_to_point_circuit();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, P2P_IFINDEX, 1);
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), [(P2P_IFINDEX, 1, 1)]);

        isis.lsdb.get_mut(&Level::L2).adj_clear(P2P_IFINDEX);
        no_pass_for(&mut isis.rx, 30).await;

        // A new adjacency starts with nothing marked.
        isis.lsdb.get_mut(&Level::L2).adj_set(P2P_IFINDEX);
        assert!(!is_marked(&isis, P2P_IFINDEX, 1));
        pass(&mut isis, P2P_IFINDEX);
        assert_eq!(sent(&mut prx), []);
    }

    // -- A LAN: the least time between two sends of one version.

    /// A version that went out on a circuit is not sent on it again
    /// within the interval, however often it is marked: a neighbour that
    /// keeps asking gets one copy an interval, as it did when passes
    /// were a second apart. It keeps its mark and goes when the interval
    /// is over.
    #[tokio::test(start_paused = true)]
    async fn the_same_version_is_not_sent_again_within_the_interval() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);

        let first = Instant::now();
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);
        assert!(!is_marked(&isis, IFINDEX, 1));

        for _ in 0..3 {
            mark(&mut isis, IFINDEX, 1);
            pass(&mut isis, IFINDEX);
            assert_eq!(sent(&mut prx), []);
            assert!(is_marked(&isis, IFINDEX, 1), "it is still to be sent");
        }

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        assert_eq!(first.elapsed(), RESEND);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);
        assert!(!is_marked(&isis, IFINDEX, 1));
        no_more_passes(&mut isis.rx).await;

        // No more often than the passes of a second apart allowed.
        assert!(RESEND >= Duration::from_secs(1));
    }

    /// The wait is what is left of the interval, not a new one, and it
    /// holds back nothing else: another LSP marked meanwhile goes in the
    /// pass that puts the first one off.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_put_off_waits_for_the_rest_of_the_interval_alone() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        hold_version(&mut isis, 2, 1);

        let first = Instant::now();
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        tokio::time::advance(Duration::from_millis(400)).await;
        mark(&mut isis, IFINDEX, 1);
        mark(&mut isis, IFINDEX, 2);
        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 2, 1)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        assert_eq!(first.elapsed(), RESEND);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);
        no_more_passes(&mut isis.rx).await;
    }

    /// Two LSPs put off in one pass each go when their own interval is
    /// over: the next pass is for the first of them, and it puts the
    /// other off again.
    #[tokio::test(start_paused = true)]
    async fn lsps_put_off_together_each_go_at_their_own_time() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        hold_version(&mut isis, 2, 1);

        let first = Instant::now();
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        tokio::time::advance(Duration::from_millis(300)).await;
        mark(&mut isis, IFINDEX, 2);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1), (IFINDEX, 2, 1)]);

        tokio::time::advance(Duration::from_millis(200)).await;
        mark(&mut isis, IFINDEX, 1);
        mark(&mut isis, IFINDEX, 2);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), []);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        assert_eq!(first.elapsed(), RESEND);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        assert_eq!(first.elapsed(), RESEND + Duration::from_millis(300));
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 2, 1)]);
        no_more_passes(&mut isis.rx).await;
    }

    /// The pass for what is put off is asked for once, whether or not
    /// it is then run.
    #[tokio::test(start_paused = true)]
    async fn the_pass_for_what_is_put_off_is_asked_for_once() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        no_more_passes(&mut isis.rx).await;
    }

    /// Another version is another LSP to send: a new sequence number,
    /// a purge of the same one, or the same number with another
    /// checksum all go in the next pass.
    #[tokio::test(start_paused = true)]
    async fn another_version_goes_at_once() {
        // (sequence number, checksum, lifetime) after (1, 0x1111, 1200).
        for (seq_number, checksum, hold_time) in
            [(2, 0x1111, 1200), (1, 0x1111, 0), (1, 0x2222, 1200)]
        {
            let (mut isis, mut prx) = isis_with_two_circuits();
            hold(&mut isis, 1, 1, 0x1111, 1200);
            mark(&mut isis, IFINDEX, 1);
            pass(&mut isis, IFINDEX);
            assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

            hold(&mut isis, 1, seq_number, checksum, hold_time);
            mark(&mut isis, IFINDEX, 1);
            pass(&mut isis, IFINDEX);
            assert_eq!(
                sent(&mut prx),
                [(IFINDEX, 1, seq_number as u8)],
                "{seq_number} {checksum:#x} {hold_time}"
            );
            assert!(!is_marked(&isis, IFINDEX, 1));
        }
    }

    /// The interval is kept for each circuit: what went out on one is
    /// sent on another at once.
    #[tokio::test(start_paused = true)]
    async fn each_circuit_has_its_own_interval() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        mark(&mut isis, OTHER_IFINDEX, 1);
        pass(&mut isis, OTHER_IFINDEX);
        assert_eq!(sent(&mut prx), [(OTHER_IFINDEX, 1, 1)]);
    }

    /// An LSP that is acknowledged while it waits has lost its mark, and
    /// is not sent when its turn comes.
    #[tokio::test(start_paused = true)]
    async fn an_lsp_acknowledged_while_it_waits_is_not_sent() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        let mut top = isis.link_top(IFINDEX).unwrap();
        srm_clear(&mut top, Level::L2, &lsp_id(1));

        assert_eq!(next_pass(&mut isis.rx).await, (Level::L2, IFINDEX));
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), []);
        no_more_passes(&mut isis.rx).await;
    }

    /// Once the interval is over the version may go again at once, and
    /// a circuit whose adjacency starts again has no interval to wait
    /// for: the new neighbour is sent the database as it is marked.
    #[tokio::test(start_paused = true)]
    async fn the_interval_ends_and_a_new_adjacency_has_none() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        hold_version(&mut isis, 1, 1);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)]);

        tokio::time::advance(RESEND).await;
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)], "the interval is over");

        isis.lsdb.get_mut(&Level::L2).adj_clear(IFINDEX);
        isis.lsdb.get_mut(&Level::L2).adj_set(IFINDEX);
        mark(&mut isis, IFINDEX, 1);
        pass(&mut isis, IFINDEX);
        assert_eq!(sent(&mut prx), [(IFINDEX, 1, 1)], "a new adjacency");
    }
}
