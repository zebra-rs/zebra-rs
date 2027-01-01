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
//!
//! A connection is opened as its [`Dial`] says: in a VRF, from a source
//! address, under a TCP-AO key (RFC 5925), each if there is one.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::time::Duration;

use bytes::BytesMut;
use rtr_packet::{Packet, ParseError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::bgp::auth::rollover::{AoKeys, Rollover};
use crate::bgp::auth::{self, ResolvedAoKey};
use crate::context::ProtoContext;
use crate::rib::api::VrfHold;
use crate::rib::client::RibClient;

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

/// A VRF as the kernel has it: the device a socket is bound to, to be
/// routed in the VRF's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfDevice {
    pub name: String,
    pub table_id: u32,
    pub ifindex: u32,
}

/// How a cache is reached: what a connection to it is opened with.
///
/// It holds the key of `tcp-ao`, and so has no `Debug`: it is not for a
/// log line.
#[derive(Clone, PartialEq, Eq)]
pub struct Dial {
    pub remote: SocketAddr,
    /// The VRF the connection is made in, when not in the global table.
    pub vrf: Option<VrfDevice>,
    /// The address it is made from, when not left to the kernel.
    pub source: Option<IpAddr>,
    /// The TCP-AO key it is made under.
    pub ao: Option<ResolvedAoKey>,
}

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
    /// The connection could not be attempted, and nothing went to the
    /// cache: the socket could not be made as the [`Dial`] says, the
    /// kernel refused the connect call itself, as it does with no route
    /// to the cache or no address to send from, or the only address it
    /// had to send from was a link-local one ([`link_local_alone`]).
    /// The task has ended.
    Undialed(String),
}

/// From the RPKI task to a connection. Dropping the sender closes the
/// connection.
#[derive(Debug)]
pub enum ConnCmd {
    Send(Packet),
    /// Send this, then close.
    Close(Packet),
    /// The TCP-AO keys the key chain has now, for an open connection that
    /// was made under one of it.
    Keys(AoKeys),
    /// Keep this until the socket is closed, and drop it then. The
    /// connection's VRF is about to be deleted, and its device stays
    /// while this is held: the close that follows still reaches the
    /// cache.
    Hold(VrfHold),
}

/// Where a connection's events go, each under the connection's number.
pub type Events = mpsc::Sender<(u64, ConnEvent)>;

/// Opens connection `id` to a cache and returns what to command it by.
/// A test puts its own in the place of [`tcp`].
pub type Connector = Box<dyn FnMut(u64, Dial, Events) -> UnboundedSender<ConnCmd> + Send + Sync>;

/// The connector of the daemon: TCP (RFC 8210 §9). `rib` is the RPKI
/// task's own handle on the RIB, which the socket factory of a VRF is
/// made with; nothing is sent through it here.
pub fn tcp(rib: RibClient) -> Connector {
    Box::new(move |id, dial, events| {
        let ctx = match &dial.vrf {
            Some(vrf) => ProtoContext::for_vrf(rib.clone(), vrf.table_id, vrf.name.clone()),
            None => ProtoContext::default_table(rib.clone()),
        };
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(id, ctx, dial, events, rx));
        tx
    })
}

/// For a test: a handle on a RIB that is not there.
#[cfg(test)]
pub fn parked_rib() -> RibClient {
    let (tx, _) = mpsc::unbounded_channel();
    RibClient::new(tx, crate::rib::client::ProtoId::from_raw(u32::MAX))
}

/// Why a connection was not opened.
#[derive(Debug, PartialEq, Eq)]
enum Unopened {
    /// Nothing went to the cache.
    Undialed(String),
    /// The cache did not take the connection, or did not answer.
    Refused(String),
}

/// A socket to dial with, as `dial` says: in its VRF, with its key, from
/// its source address. The key goes in before the connect, so that the
/// SYN already carries it.
fn socket(ctx: &ProtoContext, dial: &Dial) -> Result<TcpSocket, String> {
    if let Some(source) = dial.source
        && source.is_ipv4() != dial.remote.is_ipv4()
    {
        return Err("source-address is not of the address family of address".to_string());
    }
    let socket = match dial.remote {
        SocketAddr::V4(_) => ctx.tcp_socket_v4(),
        SocketAddr::V6(_) => ctx.tcp_socket_v6(),
    }
    .map_err(|e| match &dial.vrf {
        Some(vrf) => format!("vrf {}: {e}", vrf.name),
        None => e.to_string(),
    })?;
    if let Some(key) = &dial.ao {
        auth::set_tcp_ao_key(
            socket.as_raw_fd(),
            dial.remote.ip(),
            key.alg_name,
            &key.key_material,
            key.send_id,
            key.recv_id,
            key.include_tcp_options,
        )
        .map_err(|e| format!("tcp-ao: {e}"))?;
    }
    if let Some(source) = dial.source {
        socket
            .bind(SocketAddr::new(source, 0))
            .map_err(|e| format!("source-address {source}: {e}"))?;
    }
    Ok(socket)
}

/// The link-local address a connection to `dial` would be made from,
/// when `local`, the address the kernel chose for it, is one and the
/// cache is not on the link-local scope itself.
///
/// The kernel takes a link-local address for such a cache when the
/// interface has no other it can use, and that is so in the second or
/// two after an address is configured, while it is still being checked
/// for a duplicate: the route of its prefix is there, the address is
/// not ready, and the link-local one, older, is. A router that
/// configures an interface and a cache in one commit (at every start)
/// dials inside that time.
///
/// Such a connection is not one to make. A cache beyond a gateway is
/// never heard from, since nothing forwards a packet from a link-local
/// address or routes an answer to one, and the attempt would cost the
/// connect timeout and then the Retry interval, ten minutes at first. A
/// cache on the link itself answers, and the session then stays on an
/// address that is not the one the interface was given.
///
/// A `source-address` is the operator's choice and is left alone.
fn link_local_alone(dial: &Dial, local: SocketAddr) -> Option<Ipv6Addr> {
    let (SocketAddr::V6(remote), SocketAddr::V6(local)) = (dial.remote, local) else {
        return None;
    };
    (dial.source.is_none()
        && !remote.ip().is_unicast_link_local()
        && local.ip().is_unicast_link_local())
    .then_some(*local.ip())
}

/// The address the kernel would make a connection to `dial` from, found
/// without sending anything: a UDP socket of the same VRF is connected
/// to the cache, which is the route lookup and the choice of a source
/// address a TCP connect starts with, and nothing on the wire.
///
/// Only where [`link_local_alone`] has something to say: `None` for a
/// cache at an IPv4 address and with a `source-address`. `None` also
/// when the kernel has no answer (no route, no address at all); the
/// connect call that follows says so itself.
fn source_toward(ctx: &ProtoContext, dial: &Dial) -> Option<SocketAddr> {
    if dial.source.is_some() || dial.remote.is_ipv4() {
        return None;
    }
    let probe = ctx.udp_socket_unbound(socket2::Domain::IPV6).ok()?;
    probe.connect(&dial.remote.into()).ok()?;
    probe.local_addr().ok()?.as_socket()
}

/// What a cache is told of when the only address to reach it from is a
/// link-local one.
fn link_local_only(local: Ipv6Addr) -> String {
    format!("connect failed: no address to send from but the link-local {local}")
}

async fn connect(ctx: &ProtoContext, dial: &Dial) -> Result<TcpStream, Unopened> {
    let failed = |why: &dyn std::fmt::Display| format!("connect failed: {why}");
    // Asked before a SYN is sent: is there an address to make the
    // connection from?
    if let Some(local) = source_toward(ctx, dial).and_then(|local| link_local_alone(dial, local)) {
        return Err(Unopened::Undialed(link_local_only(local)));
    }
    let socket = socket(ctx, dial).map_err(|why| Unopened::Undialed(failed(&why)))?;
    // The connect call itself, which on this non-blocking socket starts
    // the connection and returns. What the kernel refuses here it
    // refuses before a SYN is sent: no route to the cache (in the VRF's
    // table, when there is one), no address to send from, the device the
    // socket is bound to gone.
    match socket2::SockRef::from(&socket).connect(&dial.remote.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(Unopened::Undialed(failed(&e))),
    }
    // The address the connection is made from is the socket's now. It
    // is the one that was asked for above unless the interface lost its
    // address in between, and then this connection is given up as well.
    // Its SYN has gone out: a cache on the link may see a connection
    // opened and closed with nothing in it.
    if let Ok(local) = socket.local_addr()
        && let Some(local) = link_local_alone(dial, local)
    {
        return Err(Unopened::Undialed(link_local_only(local)));
    }
    // From here on the attempt is made: what fails, fails on the way to
    // the cache or at it.
    let refused = |why: &dyn std::fmt::Display| Unopened::Refused(failed(why));
    // SAFETY: `into_raw_fd` gives up the socket, and with it the only
    // handle there is on the descriptor.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(socket.into_raw_fd()) };
    let stream = TcpStream::from_std(stream).map_err(|e| refused(&e))?;
    // The socket is writable when the connection is open or has failed,
    // and its pending error says which.
    let opened = tokio::time::timeout(CONNECT_TIMEOUT, async {
        stream.writable().await?;
        match stream.take_error()? {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
    .await;
    match opened {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(refused(&e)),
        Err(_) => return Err(refused(&"no answer from the cache")),
    }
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

async fn run(
    id: u64,
    ctx: ProtoContext,
    dial: Dial,
    events: Events,
    mut cmds: UnboundedReceiver<ConnCmd>,
) {
    // What was given to keep until the socket is closed. `serve` owns
    // the socket: when it has returned the socket is closed, and only
    // then is this let go.
    let mut held = Vec::new();
    serve(id, ctx, dial, events, &mut cmds, &mut held).await;
    drop(held);
}

/// The connection, from its opening to its end. It is over, and its
/// socket closed, when this returns.
async fn serve(
    id: u64,
    ctx: ProtoContext,
    dial: Dial,
    events: Events,
    cmds: &mut UnboundedReceiver<ConnCmd>,
    held: &mut Vec<VrfHold>,
) {
    let connected = {
        let connecting = connect(&ctx, &dial);
        tokio::pin!(connecting);
        loop {
            tokio::select! {
                biased;
                cmd = cmds.recv() => match cmd {
                    Some(ConnCmd::Hold(hold)) => held.push(hold),
                    // Given up before it opened. Nothing is sent to a
                    // connection that has not reported itself open.
                    _ => return,
                },
                connected = &mut connecting => break connected,
            }
        }
    };
    let stream = match connected {
        Ok(stream) => stream,
        Err(unopened) => {
            let event = match unopened {
                Unopened::Undialed(why) => ConnEvent::Undialed(why),
                Unopened::Refused(why) => ConnEvent::Lost(why),
            };
            let _ = events.send((id, event)).await;
            return;
        }
    };
    if events.send((id, ConnEvent::Open)).await.is_err() {
        return;
    }

    let (mut rd, mut wr) = stream.into_split();
    let fd = rd.as_ref().as_raw_fd();
    let mut ao = dial.ao.map(|key| {
        let name = dial.remote.to_string();
        Rollover::new(name, dial.remote.ip(), key, Default::default())
    });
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
                Some(ConnCmd::Hold(hold)) => held.push(hold),
                Some(ConnCmd::Keys(keys)) => {
                    if let Some(ao) = &mut ao
                        && let Err(why) = ao.want(fd, keys)
                    {
                        break why;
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
            polled = async {
                let ao = ao.as_mut().unwrap();
                ao.due().await;
                ao.poll(fd)
            }, if ao.is_some() => if let Err(why) = polled {
                break why;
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

    /// A connection to `remote` with nothing else said of it.
    fn to(remote: SocketAddr) -> Dial {
        Dial {
            remote,
            vrf: None,
            source: None,
            ao: None,
        }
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
        let tx = tcp(parked_rib())(7, to(listener.local_addr().unwrap()), events);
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

    /// A hold on the connection's VRF is kept for as long as the socket
    /// is open, and let go when it is closed: the cache has been told
    /// by the time the VRF's device may go.
    #[tokio::test]
    async fn a_hold_is_kept_until_the_socket_is_closed() {
        let (mut cache, tx, mut rx) = pair().await;
        let (hold, mut released) = crate::rib::api::vrf_hold();
        tx.send(ConnCmd::Hold(hold)).unwrap();
        // The connection goes on under it. What is sent after the hold
        // has arrived: the hold was taken before.
        let query = v1(Pdu::ResetQuery);
        tx.send(ConnCmd::Send(query.clone())).unwrap();
        let mut got = vec![0u8; bytes(&query).len()];
        in_time(cache.read_exact(&mut got)).await.unwrap();
        assert_eq!(got, bytes(&query));
        assert!(!released.is_released());

        drop(tx);
        assert!(in_time(released.wait(Duration::from_secs(5))).await);
        let mut rest = Vec::new();
        in_time(cache.read_to_end(&mut rest)).await.unwrap();
        assert!(rest.is_empty());
        assert!(in_time(rx.recv()).await.is_none());
    }

    /// A hold given to a connection that is not open yet is kept as
    /// well, and is not what gives the attempt up: it ends as it would
    /// have, and the hold is let go then. The cache that does not
    /// answer is one under a TCP-AO key the dial has not.
    #[tokio::test(start_paused = true)]
    async fn a_hold_does_not_give_up_an_attempt() {
        let Some(listener) = keyed_listener("secret", true) else {
            return;
        };
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let tx = tcp(parked_rib())(3, to(listener.local_addr().unwrap()), events);
        let (hold, mut released) = crate::rib::api::vrf_hold();
        tx.send(ConnCmd::Hold(hold)).unwrap();
        // A second into the attempt the hold is the connection's.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!released.is_released());
        match rx.recv().await {
            Some((3, ConnEvent::Lost(why))) => {
                assert_eq!(why, "connect failed: no answer from the cache")
            }
            other => panic!("{other:?}"),
        }
        assert!(released.wait(Duration::from_secs(5)).await);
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
        drop(tcp(parked_rib())(
            7,
            to(listener.local_addr().unwrap()),
            events,
        ));
        let accepted = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(accepted.is_err(), "connected all the same");
        assert!(in_time(rx.recv()).await.is_none());
    }

    #[tokio::test]
    async fn a_refused_connection_is_lost() {
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let _tx = tcp(parked_rib())(3, to(closed_port().await), events);
        match next(&mut rx).await {
            (3, ConnEvent::Lost(why)) => assert!(why.starts_with("connect failed: "), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// What became of an attempt that is not to open.
    async fn unopened(dial: Dial) -> ConnEvent {
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let _tx = tcp(parked_rib())(3, dial, events);
        let (id, event) = next(&mut rx).await;
        assert_eq!(id, 3);
        // The task is over with it.
        assert!(in_time(rx.recv()).await.is_none());
        event
    }

    /// A port of 127.0.0.1 that nothing listens on: bind, note it,
    /// close.
    async fn closed_port() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    /// The connection comes from `source-address`.
    #[tokio::test]
    async fn a_connection_is_made_from_its_source_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        // Every address of 127.0.0.0/8 is the host's own.
        let dial = Dial {
            source: Some("127.0.0.9".parse().unwrap()),
            ..to(listener.local_addr().unwrap())
        };
        let _tx = tcp(parked_rib())(7, dial, events);
        let (_cache, from) = in_time(listener.accept()).await.unwrap();
        assert_eq!(from.ip(), "127.0.0.9".parse::<IpAddr>().unwrap());
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));

        // Left to the kernel without.
        let (events, _rx) = mpsc::channel(EVENT_QUEUE);
        let _tx = tcp(parked_rib())(8, to(listener.local_addr().unwrap()), events);
        let (_cache, from) = in_time(listener.accept()).await.unwrap();
        assert_eq!(from.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    /// A socket that cannot be made as the dial says is an attempt that
    /// was not made: nothing went to the cache, and the reason names
    /// what was in the way.
    #[tokio::test]
    async fn a_socket_that_cannot_be_made_is_not_an_attempt() {
        let remote = closed_port().await;
        let undialed = |event| match event {
            ConnEvent::Undialed(why) => why,
            other => panic!("{other:?}"),
        };

        // An address that is not the host's.
        let dial = Dial {
            source: Some("192.0.2.77".parse().unwrap()),
            ..to(remote)
        };
        let why = undialed(unopened(dial).await);
        assert!(
            why.starts_with("connect failed: source-address 192.0.2.77: "),
            "{why}"
        );

        // One of the other family, which no socket of this one takes.
        let dial = Dial {
            source: Some("::1".parse().unwrap()),
            ..to(remote)
        };
        assert_eq!(
            undialed(unopened(dial).await),
            "connect failed: source-address is not of the address family of address"
        );
        let dial = Dial {
            source: Some("127.0.0.1".parse().unwrap()),
            ..to("[::1]:323".parse().unwrap())
        };
        assert_eq!(
            undialed(unopened(dial).await),
            "connect failed: source-address is not of the address family of address"
        );

        // A VRF device that is not there, in each family.
        for remote in [remote, "[::1]:323".parse().unwrap()] {
            let dial = Dial {
                vrf: Some(VrfDevice {
                    name: "rpki-novrf".to_string(),
                    table_id: 4242,
                    ifindex: 4242,
                }),
                ..to(remote)
            };
            let why = undialed(unopened(dial).await);
            assert!(why.starts_with("connect failed: vrf rpki-novrf: "), "{why}");
        }

        // A key the kernel does not take.
        let dial = Dial {
            ao: Some(ResolvedAoKey {
                alg_name: "hmac(sha1)",
                key_material: vec![7; 81],
                send_id: 1,
                recv_id: 1,
                include_tcp_options: true,
            }),
            ..to(remote)
        };
        let why = undialed(unopened(dial).await);
        assert!(why.starts_with("connect failed: tcp-ao: "), "{why}");

        // With none of that in the way the attempt is made, and refused.
        match unopened(to(remote)).await {
            ConnEvent::Lost(why) => assert!(why.starts_with("connect failed: "), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// A connect call the kernel refuses is not an attempt either: no
    /// SYN was sent. From a loopback address there is no way to an
    /// address that is not the host's, whatever routes the host has.
    #[tokio::test]
    async fn a_connect_the_kernel_refuses_is_not_an_attempt() {
        let dial = Dial {
            source: Some("127.0.0.1".parse().unwrap()),
            ..to("192.0.2.1:323".parse().unwrap())
        };
        match unopened(dial).await {
            ConnEvent::Undialed(why) => {
                assert!(why.starts_with("connect failed: "), "{why}");
                assert!(!why.contains("source-address"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A link-local address is no address to make a connection from,
    /// unless the cache is link-local too or the operator said so.
    #[test]
    fn a_link_local_address_is_not_one_to_reach_a_cache_from() {
        let at = |a: &str| -> SocketAddr { a.parse().unwrap() };
        let cache = to(at("[2001:db8:10::10]:323"));
        let link_local: Ipv6Addr = "fe80::78fc:87ff:feae:7f02".parse().unwrap();
        let chosen = at("[fe80::78fc:87ff:feae:7f02]:40000");

        // The address of the interface is not ready, and the kernel
        // took the link-local one.
        assert_eq!(link_local_alone(&cache, chosen), Some(link_local));
        // The interface's own address, and one that is not global.
        assert_eq!(link_local_alone(&cache, at("[2001:db8:10::1]:40000")), None);
        assert_eq!(link_local_alone(&cache, at("[fd00::1]:40000")), None);
        // The whole of fe80::/10 is link-local, and nothing next to it.
        assert!(link_local_alone(&cache, at("[febf::1]:40000")).is_some());
        assert_eq!(link_local_alone(&cache, at("[fec0::1]:40000")), None);

        // A cache that is link-local is reached from such an address.
        let neighbour = to(at("[fe80::10]:323"));
        assert_eq!(link_local_alone(&neighbour, chosen), None);
        // An address the operator configured is the operator's.
        let configured = Dial {
            source: Some(IpAddr::V6(link_local)),
            ..to(at("[2001:db8:10::10]:323"))
        };
        assert_eq!(link_local_alone(&configured, chosen), None);
        // IPv4 has no such address of its own.
        let v4 = to(at("192.0.2.1:323"));
        assert_eq!(link_local_alone(&v4, at("169.254.1.1:40000")), None);
    }

    /// The address a connection would be made from is asked for where
    /// a link-local one can be the answer, and asking sends nothing: no
    /// socket is listening at the port asked about, and a connection is
    /// made to that address all the same afterwards.
    #[tokio::test]
    async fn the_address_to_send_from_is_asked_for_without_sending() {
        let ctx = ProtoContext::default_table(parked_rib());
        let at = |a: &str| -> SocketAddr { a.parse().unwrap() };
        // Not for IPv4, and not where the operator chose the address.
        assert_eq!(source_toward(&ctx, &to(at("127.0.0.1:323"))), None);
        let configured = Dial {
            source: Some("::1".parse().unwrap()),
            ..to(at("[::1]:323"))
        };
        assert_eq!(source_toward(&ctx, &configured), None);

        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            eprintln!("no IPv6 on this host: not tested");
            return;
        };
        let remote = listener.local_addr().unwrap();
        let from = source_toward(&ctx, &to(remote)).expect("a way to ::1");
        assert_eq!(from.ip(), "::1".parse::<IpAddr>().unwrap());
        // The loopback address is not a link-local one.
        assert_eq!(link_local_alone(&to(remote), from), None);

        // Nothing has come to the listener, and the connection is made.
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let _tx = tcp(parked_rib())(7, to(remote), events);
        let (_cache, from) = in_time(listener.accept()).await.unwrap();
        assert_eq!(from.ip(), "::1".parse::<IpAddr>().unwrap());
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));
    }

    /// The socket is of the family of the cache's address.
    #[tokio::test]
    async fn a_cache_at_an_ipv6_address_is_dialed_over_ipv6() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            eprintln!("no IPv6 on this host: not tested");
            return;
        };
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let dial = Dial {
            source: Some("::1".parse().unwrap()),
            ..to(listener.local_addr().unwrap())
        };
        let _tx = tcp(parked_rib())(7, dial, events);
        let (_cache, from) = in_time(listener.accept()).await.unwrap();
        assert_eq!(from.ip(), "::1".parse::<IpAddr>().unwrap());
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));
    }

    /// A listener on 127.0.0.1 that takes connections from 127.0.0.1
    /// only under the TCP-AO key `secret`, the IDs as the far end of
    /// [`key`] has them. `None` where the kernel has no TCP-AO.
    fn keyed_listener(secret: &str, include_tcp_options: bool) -> Option<TcpListener> {
        let socket = TcpSocket::new_v4().unwrap();
        let added = auth::set_tcp_ao_key(
            socket.as_raw_fd(),
            "127.0.0.1".parse().unwrap(),
            "hmac(sha1)",
            secret.as_bytes(),
            6,
            5,
            include_tcp_options,
        );
        match added {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                eprintln!("no TCP-AO in this kernel: not tested");
                return None;
            }
            Err(e) => panic!("{e}"),
        }
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        Some(socket.listen(8).unwrap())
    }

    fn key(secret: &str) -> ResolvedAoKey {
        ResolvedAoKey {
            alg_name: "hmac(sha1)",
            key_material: secret.as_bytes().to_vec(),
            send_id: 5,
            recv_id: 6,
            include_tcp_options: true,
        }
    }

    /// It goes over to another key with the cache, and PDUs pass as before.
    /// One it cannot go over to ends it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_open_connection_changes_its_tcp_ao_key() {
        let Some(listener) = keyed_listener("secret", true) else {
            return;
        };
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let dial = Dial {
            ao: Some(key("secret")),
            ..to(listener.local_addr().unwrap())
        };
        let tx = tcp(parked_rib())(7, dial, events);
        let (mut cache, _) = in_time(listener.accept()).await.unwrap();
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));

        let next_key = ResolvedAoKey {
            send_id: 7,
            recv_id: 8,
            ..key("next")
        };
        let only = |key: &ResolvedAoKey| AoKeys {
            key: key.clone(),
            accept: vec![key.clone()],
        };
        // The cache has each key with the IDs the other way round.
        let of_cache = |key: &ResolvedAoKey| ResolvedAoKey {
            send_id: key.recv_id,
            recv_id: key.send_id,
            ..key.clone()
        };
        let fd = cache.as_raw_fd();
        let local = "127.0.0.1".parse().unwrap();
        let was = of_cache(&key("secret"));
        let mut rollover = Rollover::new("cache".into(), local, was, Default::default());
        tx.send(ConnCmd::Keys(only(&next_key))).unwrap();
        rollover.want(fd, only(&of_cache(&next_key))).unwrap();
        for _ in 0..30 {
            tx.send(ConnCmd::Send(v1(Pdu::ResetQuery))).unwrap();
            let mut query = [0u8; 8];
            in_time(cache.read_exact(&mut query)).await.unwrap();
            cache.write_all(&bytes(&v1(Pdu::CacheReset))).await.unwrap();
            assert!(matches!(next(&mut rx).await, (7, ConnEvent::Pdus(_))));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rollover.poll(fd).unwrap();
        // The cache has only the new key now, and is understood.
        auth::del_tcp_ao_key(fd, local, 6, 5).expect_err("the old key is off");
        tx.send(ConnCmd::Send(v1(Pdu::ResetQuery))).unwrap();
        in_time(cache.read_exact(&mut [0u8; 8])).await.unwrap();

        let same_ids = ResolvedAoKey {
            key_material: b"other".to_vec(),
            ..next_key
        };
        tx.send(ConnCmd::Keys(only(&same_ids))).unwrap();
        match next(&mut rx).await {
            (7, ConnEvent::Lost(why)) => assert!(why.contains("cannot be used"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// The connection is made under the key of the dial: a cache that
    /// asks for TCP-AO takes it, and PDUs pass both ways.
    #[tokio::test]
    async fn a_connection_is_made_under_its_tcp_ao_key() {
        let Some(listener) = keyed_listener("secret", true) else {
            return;
        };
        let remote = listener.local_addr().unwrap();
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let dial = Dial {
            ao: Some(key("secret")),
            ..to(remote)
        };
        let tx = tcp(parked_rib())(7, dial, events);
        let (mut cache, _) = in_time(listener.accept()).await.unwrap();
        assert!(matches!(next(&mut rx).await, (7, ConnEvent::Open)));
        tx.send(ConnCmd::Send(v1(Pdu::ResetQuery))).unwrap();
        let mut query = [0u8; 8];
        in_time(cache.read_exact(&mut query)).await.unwrap();
        assert_eq!(&query[..], &bytes(&v1(Pdu::ResetQuery))[..]);
        let reset = v1(Pdu::CacheReset);
        cache.write_all(&bytes(&reset)).await.unwrap();
        match next(&mut rx).await {
            (7, ConnEvent::Pdus(pdus)) => assert_eq!(pdus, [reset]),
            other => panic!("{other:?}"),
        }

        // The MAC over the TCP options or not, as the dial says: a cache
        // that leaves them out takes the connection that does too.
        let Some(listener) = keyed_listener("secret", false) else {
            return;
        };
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let dial = Dial {
            ao: Some(ResolvedAoKey {
                include_tcp_options: false,
                ..key("secret")
            }),
            ..to(listener.local_addr().unwrap())
        };
        let _tx = tcp(parked_rib())(8, dial, events);
        in_time(listener.accept()).await.unwrap();
        assert!(matches!(next(&mut rx).await, (8, ConnEvent::Open)));
    }

    /// A cache that asks for TCP-AO does not hear a connection that has
    /// none, another key, or the key over other octets: what the three
    /// tests above pass on is the key.
    #[tokio::test]
    async fn a_cache_under_tcp_ao_does_not_hear_another_key() {
        let Some(listener) = keyed_listener("secret", true) else {
            return;
        };
        let remote = listener.local_addr().unwrap();
        let other_ids = ResolvedAoKey {
            send_id: 9,
            ..key("secret")
        };
        let without_options = ResolvedAoKey {
            include_tcp_options: false,
            ..key("secret")
        };
        let dials = [
            to(remote),
            Dial {
                ao: Some(key("another")),
                ..to(remote)
            },
            Dial {
                ao: Some(other_ids),
                ..to(remote)
            },
            Dial {
                ao: Some(without_options),
                ..to(remote)
            },
        ];
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let mut connector = tcp(parked_rib());
        let _txs: Vec<_> = dials
            .into_iter()
            .zip(0u64..)
            .map(|(dial, id)| connector(id, dial, events.clone()))
            .collect();
        let heard = tokio::time::timeout(Duration::from_millis(1500), async {
            tokio::select! {
                accepted = listener.accept() => format!("{accepted:?}"),
                event = rx.recv() => format!("{event:?}"),
            }
        })
        .await;
        assert!(heard.is_err(), "{heard:?}");
    }

    /// A cache that does not answer the SYN is given thirty seconds,
    /// and the attempt was one: it is lost, not undialed. The cache
    /// that does not answer is one under a TCP-AO key the dial has not;
    /// the clock is the test's, which goes on when nothing else does.
    #[tokio::test(start_paused = true)]
    async fn a_cache_that_does_not_answer_is_given_up() {
        let Some(listener) = keyed_listener("secret", true) else {
            return;
        };
        let (events, mut rx) = mpsc::channel(EVENT_QUEUE);
        let started = tokio::time::Instant::now();
        let _tx = tcp(parked_rib())(3, to(listener.local_addr().unwrap()), events);
        match rx.recv().await {
            Some((3, ConnEvent::Lost(why))) => {
                assert_eq!(why, "connect failed: no answer from the cache")
            }
            other => panic!("{other:?}"),
        }
        // The thirty seconds are spelled out: the constant is what is
        // waited, and this is what it is.
        assert_eq!(started.elapsed(), Duration::from_secs(30));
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
