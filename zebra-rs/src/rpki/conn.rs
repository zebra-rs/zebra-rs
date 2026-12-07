//! The TCP connection to a cache: octets in, PDUs out.
//!
//! One task per connection. It knows the framing of RTR and nothing of
//! the protocol: what it reads goes to the RPKI task as PDUs
//! ([`ConnEvent`]), and what the RPKI task hands it ([`ConnCmd`]) goes
//! out. The session itself is [`super::rtr::Session`].
//!
//! The events of every connection share one bounded queue. A cache that
//! sends faster than the RPKI task takes its PDUs in is left waiting in
//! TCP, not buffered here.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::BytesMut;
use rtr_packet::{Packet, ParseError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

/// How long a connection attempt may take. Left to itself, TCP gives up
/// on a cache that does not answer only after minutes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a write may take. A router's PDUs are a few octets each: one
/// that does not fit the socket buffer means the cache reads nothing.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the cache is given to read an Error Report before the
/// connection is closed under it.
const LINGER: Duration = Duration::from_secs(1);

/// TCP keepalive (RFC 8210 §9 asks for it): a cache that vanished is
/// noticed between two queries, which can be an hour apart.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Octets asked of the socket at a time; with it, the most PDUs one
/// event carries (a prefix PDU is 20 octets or more).
const READ_CHUNK: usize = 64 * 1024;

/// Events of all connections the RPKI task has not taken yet.
pub const EVENT_QUEUE: usize = 16;

/// From a connection to the RPKI task.
#[derive(Debug)]
pub enum ConnEvent {
    /// The connection is open.
    Open,
    /// PDUs, in the order they came.
    Pdus(Vec<Packet>),
    /// What follows the PDUs handed over so far is not a PDU. `front` is
    /// the start of it. Nothing more is read.
    Garbled { error: ParseError, front: Vec<u8> },
    /// The connection could not be opened, or is gone. The task has
    /// ended.
    Lost(String),
}

/// From the RPKI task to a connection. Dropping the sender closes the
/// connection.
#[derive(Debug)]
pub enum ConnCmd {
    Send(Packet),
    /// Send this, then close.
    Close(Packet),
}

/// Where a connection's events go, each under the connection's number.
pub type Events = mpsc::Sender<(u64, ConnEvent)>;

/// Opens connection `id` to a cache and returns what to command it by.
/// A test puts its own in the place of [`tcp`].
pub type Connector =
    Box<dyn FnMut(u64, SocketAddr, Events) -> UnboundedSender<ConnCmd> + Send + Sync>;

/// The connector of the daemon: plain TCP (RFC 8210 §9), in the default
/// VRF.
pub fn tcp() -> Connector {
    Box::new(|id, remote, events| {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(id, remote, events, rx));
        tx
    })
}

async fn connect(remote: SocketAddr) -> io::Result<TcpStream> {
    let socket = match remote {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(remote)).await {
        Ok(connected) => connected?,
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no answer from the cache",
            ));
        }
    };
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    // Neither is worth losing the session over.
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn write(wr: &mut OwnedWriteHalf, packet: &Packet) -> io::Result<()> {
    let mut out = BytesMut::with_capacity(packet.wire_len());
    packet.emit(&mut out);
    match tokio::time::timeout(WRITE_TIMEOUT, wr.write_all(&out)).await {
        Ok(written) => written,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the cache does not read",
        )),
    }
}

/// Every whole PDU at the front of `buf`, and the error that stopped the
/// reading if one did.
fn decode(buf: &mut BytesMut) -> (Vec<Packet>, Option<ParseError>) {
    let mut pdus = Vec::new();
    loop {
        match Packet::decode(buf) {
            Ok(Some(packet)) => pdus.push(packet),
            Ok(None) => return (pdus, None),
            Err(error) => return (pdus, Some(error)),
        }
    }
}

/// The start of the PDU at the front of `buf` that `error` is about: all
/// of it that is there, by the length its header claims.
fn front(buf: &BytesMut, error: &ParseError) -> Vec<u8> {
    let claimed = error
        .header()
        .and_then(|header| usize::try_from(header.length).ok())
        .unwrap_or(usize::MAX);
    buf[..claimed.min(buf.len())].to_vec()
}

async fn run(id: u64, remote: SocketAddr, events: Events, mut cmds: UnboundedReceiver<ConnCmd>) {
    let connected = tokio::select! {
        biased;
        // Given up before it opened. Nothing is sent to a connection
        // that has not reported itself open.
        _ = cmds.recv() => return,
        connected = connect(remote) => connected,
    };
    let stream = match connected {
        Ok(stream) => stream,
        Err(e) => {
            let _ = events
                .send((id, ConnEvent::Lost(format!("connect failed: {e}"))))
                .await;
            return;
        }
    };
    if events.send((id, ConnEvent::Open)).await.is_err() {
        return;
    }

    let (mut rd, mut wr) = stream.into_split();
    let mut buf = BytesMut::with_capacity(READ_CHUNK);
    let mut reading = true;
    let lost = loop {
        tokio::select! {
            cmd = cmds.recv() => match cmd {
                None => return,
                Some(ConnCmd::Send(packet)) => {
                    if let Err(e) = write(&mut wr, &packet).await {
                        break format!("write failed: {e}");
                    }
                }
                Some(ConnCmd::Close(packet)) => {
                    // Best effort: the session is over either way. The
                    // read side is drained for a moment, so that the
                    // close does not turn into a reset that overtakes
                    // the report.
                    if write(&mut wr, &packet).await.is_ok() && wr.shutdown().await.is_ok() {
                        let _ = tokio::time::timeout(LINGER, async {
                            let mut sink = [0u8; 4096];
                            while matches!(rd.read(&mut sink).await, Ok(n) if n > 0) {}
                        })
                        .await;
                    }
                    return;
                }
            },
            read = async {
                buf.reserve(READ_CHUNK);
                rd.read_buf(&mut buf).await
            }, if reading => match read {
                Ok(0) => break "the cache closed the connection".to_string(),
                Ok(_) => {
                    let (pdus, error) = decode(&mut buf);
                    if !pdus.is_empty() && events.send((id, ConnEvent::Pdus(pdus))).await.is_err() {
                        return;
                    }
                    if let Some(error) = error {
                        let front = front(&buf, &error);
                        if events
                            .send((id, ConnEvent::Garbled { error, front }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        // The RPKI task closes, with an Error Report or
                        // without.
                        reading = false;
                    }
                }
                Err(e) => break format!("read failed: {e}"),
            },
        }
    };
    let _ = events.send((id, ConnEvent::Lost(lost))).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtr_packet::{ErrorCode, ErrorReport, Pdu, Version};
    use tokio::net::TcpListener;

    fn bytes(packet: &Packet) -> BytesMut {
        let mut out = BytesMut::new();
        packet.emit(&mut out);
        out
    }

    fn v1(pdu: Pdu) -> Packet {
        Packet::new(Version::V1, pdu)
    }

    /// What `f` comes to, which it has five seconds for: a test that
    /// waits for what never comes fails, it does not hang.
    async fn in_time<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("done in time")
    }

    async fn next(rx: &mut mpsc::Receiver<(u64, ConnEvent)>) -> (u64, ConnEvent) {
        in_time(rx.recv()).await.expect("the queue is open")
    }

    /// A listener, and a connection to it under number 7.
    async fn pair() -> (
        TcpStream,
        UnboundedSender<ConnCmd>,
        mpsc::Receiver<(u64, ConnEvent)>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let tx = tcp()(7, listener.local_addr().unwrap(), events);
        let (cache, _) = in_time(listener.accept()).await.unwrap();
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));
        (cache, tx, rx)
    }

    #[tokio::test]
    async fn pdus_go_out_and_come_in_whole() {
        let (mut cache, tx, mut rx) = pair().await;

        tx.send(ConnCmd::Send(v1(Pdu::ResetQuery))).unwrap();
        let mut query = [0u8; 8];
        in_time(cache.read_exact(&mut query)).await.unwrap();
        assert_eq!(&query[..], &bytes(&v1(Pdu::ResetQuery))[..]);

        // Two PDUs and the first half of a third in one write: the two
        // are handed over, the third when its rest is there.
        let response = v1(Pdu::CacheResponse { session_id: 9 });
        let reset = v1(Pdu::CacheReset);
        let notify = v1(Pdu::SerialNotify {
            session_id: 9,
            serial: 4,
        });
        let mut out = bytes(&response);
        out.extend_from_slice(&bytes(&reset));
        let third = bytes(&notify);
        out.extend_from_slice(&third[..5]);
        cache.write_all(&out).await.unwrap();
        match next(&mut rx).await {
            (7, ConnEvent::Pdus(pdus)) => assert_eq!(pdus, [response, reset]),
            other => panic!("{other:?}"),
        }
        cache.write_all(&third[5..]).await.unwrap();
        match next(&mut rx).await {
            (7, ConnEvent::Pdus(pdus)) => assert_eq!(pdus, [notify]),
            other => panic!("{other:?}"),
        }

        drop(cache);
        match next(&mut rx).await {
            (7, ConnEvent::Lost(why)) => assert_eq!(why, "the cache closed the connection"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn what_is_not_a_pdu_is_reported_with_its_octets_and_ends_the_reading() {
        let (mut cache, tx, mut rx) = pair().await;

        // A good PDU, then one of a type there is none of.
        let good = v1(Pdu::CacheResponse { session_id: 1 });
        let bad = [1u8, 99, 0, 0, 0, 0, 0, 12, 1, 2, 3, 4];
        let mut out = bytes(&good);
        out.extend_from_slice(&bad);
        // And more behind it, which is not looked at.
        out.extend_from_slice(&bytes(&v1(Pdu::CacheReset)));
        cache.write_all(&out).await.unwrap();

        match next(&mut rx).await {
            (7, ConnEvent::Pdus(pdus)) => assert_eq!(pdus, [good]),
            other => panic!("{other:?}"),
        }
        match next(&mut rx).await {
            (7, ConnEvent::Garbled { error, front }) => {
                assert_eq!(error.error_code(), ErrorCode::UnsupportedPduType);
                assert_eq!(front, bad);
            }
            other => panic!("{other:?}"),
        }

        // What the cache sends from here on is not read: the bad PDU is
        // still at the front, and would be reported again.
        cache.write_all(&bytes(&v1(Pdu::CacheReset))).await.unwrap();
        let more = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
        assert!(more.is_err(), "{more:?}");

        // The last word goes out, and then the connection closes.
        let report = v1(Pdu::ErrorReport(ErrorReport::new(
            ErrorCode::UnsupportedPduType,
            &bad,
            "no such PDU",
        )));
        tx.send(ConnCmd::Close(report.clone())).unwrap();
        let mut got = Vec::new();
        in_time(cache.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, &bytes(&report)[..]);
        // Nothing was read after the bad PDU, and the task says nothing
        // of a close it was told to make.
        assert!(in_time(rx.recv()).await.is_none());
    }

    #[tokio::test]
    async fn a_dropped_handle_closes_the_connection() {
        let (mut cache, tx, mut rx) = pair().await;
        drop(tx);
        let mut got = Vec::new();
        in_time(cache.read_to_end(&mut got)).await.unwrap();
        assert!(got.is_empty());
        assert!(in_time(rx.recv()).await.is_none());
    }

    /// A connection that is given up before it is open is not opened.
    #[tokio::test]
    async fn a_handle_dropped_before_the_connection_is_open_opens_none() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        // The task has not had a turn yet when its handle goes.
        drop(tcp()(7, listener.local_addr().unwrap(), events));
        let accepted = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(accepted.is_err(), "connected all the same");
        assert!(in_time(rx.recv()).await.is_none());
    }

    #[tokio::test]
    async fn a_refused_connection_is_lost() {
        // A port nothing listens on: bind, note it, close.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        drop(listener);

        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let _tx = tcp()(3, remote, events);
        match next(&mut rx).await {
            (3, ConnEvent::Lost(why)) => assert!(why.starts_with("connect failed: "), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_front_of_a_bad_pdu_is_what_is_there_of_its_claimed_length() {
        // A header that claims 12 octets with 20 in the buffer: 12.
        let mut buf = BytesMut::from(&[1u8, 99, 0, 0, 0, 0, 0, 12][..]);
        buf.extend_from_slice(&[0u8; 12]);
        let error = Packet::decode(&mut buf.clone()).unwrap_err();
        assert_eq!(front(&buf, &error).len(), 12);

        // One that claims more than is there: what is there.
        let buf = BytesMut::from(&[1u8, 4, 0, 0, 0, 1, 0, 0][..]);
        let error = Packet::decode(&mut buf.clone()).unwrap_err();
        assert_eq!(front(&buf, &error), &buf[..]);
    }
}
