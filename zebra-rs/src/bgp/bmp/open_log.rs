//! The OPEN messages of a peer's connections, kept for the Peer Up.
//!
//! A Peer Up carries the OPEN the router sent and the OPEN the peer sent
//! (RFC 7854 §4.10), octet for octet: they are what tells a monitoring
//! station how to read everything else it is sent about the session. The
//! FSM keeps neither. It builds ours and hands it to the writer, and it
//! takes the peer's apart and keeps the parts.
//!
//! A peer can have two connections for a while (RFC 4271 §6.8), each with
//! its own pair of OPENs, and the session runs on whichever wins. So the log
//! is by connection, and the Peer Up asks for the pair of the connection
//! that carries the session.

use bytes::Bytes;

use crate::bgp::peer::ConnId;

/// The connections of a peer that own a slot: the primary one and the one
/// parked for collision resolution.
pub type LiveConns = [Option<ConnId>; 2];

#[derive(Debug, Default)]
pub struct OpenLog {
    sent: Vec<(ConnId, Bytes)>,
    received: Vec<(ConnId, Bytes)>,
}

impl OpenLog {
    /// Our OPEN went out on `conn`.
    pub fn record_sent(&mut self, conn: ConnId, open: Bytes, live: LiveConns) {
        record(&mut self.sent, conn, open, live);
    }

    /// The peer's OPEN came in on `conn`. One from a connection that owns
    /// no slot any more is of no session to come.
    pub fn record_received(&mut self, conn: ConnId, open: Bytes, live: LiveConns) {
        if live.contains(&Some(conn)) {
            record(&mut self.received, conn, open, live);
        }
    }

    pub fn sent(&self, conn: ConnId) -> Option<Bytes> {
        find(&self.sent, conn)
    }

    pub fn received(&self, conn: ConnId) -> Option<Bytes> {
        find(&self.received, conn)
    }
}

/// Keep `open` for `conn`, and forget every connection that is gone: the
/// log never holds more than the live ones and the one being recorded.
fn record(log: &mut Vec<(ConnId, Bytes)>, conn: ConnId, open: Bytes, live: LiveConns) {
    log.retain(|(known, _)| *known != conn && live.contains(&Some(*known)));
    log.push((conn, open));
}

fn find(log: &[(ConnId, Bytes)], conn: ConnId) -> Option<Bytes> {
    log.iter()
        .find(|(known, _)| *known == conn)
        .map(|(_, open)| open.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(tag: u8) -> Bytes {
        Bytes::from(vec![tag])
    }

    #[test]
    fn each_connection_has_its_own_pair() {
        let mut log = OpenLog::default();
        let live = [Some(1), Some(2)];
        log.record_sent(1, open(1), live);
        log.record_sent(2, open(2), live);
        log.record_received(2, open(3), live);
        assert_eq!(log.sent(1), Some(open(1)));
        assert_eq!(log.sent(2), Some(open(2)));
        assert_eq!(log.received(1), None);
        assert_eq!(log.received(2), Some(open(3)));
    }

    /// The primary waits for its OPEN while one connection after another
    /// is parked and closed: its own OPEN must still be there at the end.
    #[test]
    fn a_live_connection_outlasts_any_number_of_dead_ones() {
        let mut log = OpenLog::default();
        log.record_sent(1, open(1), [Some(1), None]);
        for parked in 2..10 {
            log.record_sent(parked, open(parked as u8), [Some(1), Some(parked)]);
        }
        assert_eq!(log.sent(1), Some(open(1)));
        assert_eq!(log.sent(9), Some(open(9)));
        assert_eq!(log.sent(8), None, "a closed connection is forgotten");
        assert_eq!(log.sent.len(), 2);
    }

    #[test]
    fn an_open_from_a_dead_connection_is_not_kept() {
        let mut log = OpenLog::default();
        log.record_received(7, open(7), [Some(8), None]);
        assert_eq!(log.received(7), None);
    }

    #[test]
    fn a_second_open_on_a_connection_replaces_the_first() {
        let mut log = OpenLog::default();
        let live = [Some(1), None];
        log.record_received(1, open(1), live);
        log.record_received(1, open(2), live);
        assert_eq!(log.received(1), Some(open(2)));
        assert_eq!(log.received.len(), 1);
    }
}
