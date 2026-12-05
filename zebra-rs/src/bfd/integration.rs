//! Two-instance loopback integration test.
//!
//! Brings two BFD instances up on ephemeral loopback ports, subscribes
//! a fake client to a session on each pointing at the other, and
//! asserts that both sessions reach the `Up` state — the three-way
//! handshake from RFC 5880 §6.8.6.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bfd_packet::State;
use tokio::sync::mpsc;

use super::inst::{Bfd, BfdEvent, ClientReq, serve};
use super::session::{EchoMode, SessionKey, SessionParams};
use crate::context::ProtoContext;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn loopback_key() -> SessionKey {
    SessionKey {
        local: IpAddr::V4(LOOPBACK),
        remote: IpAddr::V4(LOOPBACK),
        ifindex: 0,
        multihop: false,
    }
}

async fn wait_for_up(rx: &mut mpsc::UnboundedReceiver<BfdEvent>, timeout: Duration, who: &str) {
    let started = std::time::Instant::now();
    while started.elapsed() < timeout {
        match tokio::time::timeout(timeout - started.elapsed(), rx.recv()).await {
            Ok(Some(BfdEvent::StateChange { change, .. })) if change.to == State::Up => return,
            Ok(Some(_)) => continue, // intermediate transitions (Down → Init)
            Ok(None) => panic!("{who}: notifier channel closed before Up"),
            Err(_) => break, // timed out
        }
    }
    panic!("{who}: did not reach Up within {timeout:?}");
}

/// Cross-subscribe sessions between two Bfd instances and assert both
/// reach `Up`. Uses 50 ms intervals so the handshake completes well
/// under a second.
#[tokio::test]
async fn two_instances_reach_up() {
    let (tx_a, mut rx_a) = mpsc::unbounded_channel();
    let (tx_b, mut rx_b) = mpsc::unbounded_channel();

    let mut bfd_a = Bfd::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(LOOPBACK, 0),
    )
    .expect("bind A");
    let mut bfd_b = Bfd::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(LOOPBACK, 0),
    )
    .expect("bind B");

    let port_a = bfd_a.local_addr.port();
    let port_b = bfd_b.local_addr.port();
    assert_ne!(
        port_a, port_b,
        "ephemeral allocator must give distinct ports"
    );

    let params = |dst_port| SessionParams {
        desired_min_tx_us: 50_000,
        required_min_rx_us: 50_000,
        detect_mult: 3,
        dst_port,
        // Loopback delivery preserves the egress TTL of 255, so the
        // single-hop GTSM floor is satisfied.
        min_ttl: 255,
        echo_mode: EchoMode::Off,
        required_min_echo_rx_us: 0,
        echo_transmit_us: 0,
        detect_offload: false,
    };

    bfd_a.subscribe("test".into(), loopback_key(), params(port_b), tx_a);
    bfd_b.subscribe("test".into(), loopback_key(), params(port_a), tx_b);

    let _ta = serve(bfd_a);
    let _tb = serve(bfd_b);

    let deadline = Duration::from_secs(5);
    wait_for_up(&mut rx_a, deadline, "A").await;
    wait_for_up(&mut rx_b, deadline, "B").await;
}

/// Two instances with their sessions Up, each served by its own event
/// loop. Returns A's client-request sender, both notifier receivers, the
/// params A subscribed with, and the two serve tasks to keep alive.
async fn two_instances_up() -> (
    mpsc::UnboundedSender<ClientReq>,
    mpsc::UnboundedSender<BfdEvent>,
    mpsc::UnboundedReceiver<BfdEvent>,
    mpsc::UnboundedReceiver<BfdEvent>,
    SessionParams,
    (crate::context::Task<()>, crate::context::Task<()>),
) {
    let (tx_a, mut rx_a) = mpsc::unbounded_channel();
    let (tx_b, mut rx_b) = mpsc::unbounded_channel();
    let mut bfd_a = Bfd::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(LOOPBACK, 0),
    )
    .expect("bind A");
    let mut bfd_b = Bfd::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(LOOPBACK, 0),
    )
    .expect("bind B");
    let params = |dst_port| SessionParams {
        desired_min_tx_us: 50_000,
        required_min_rx_us: 50_000,
        detect_mult: 3,
        dst_port,
        min_ttl: 255,
        echo_mode: EchoMode::Off,
        required_min_echo_rx_us: 0,
        echo_transmit_us: 0,
        detect_offload: false,
    };
    let params_a = params(bfd_b.local_addr.port());
    let params_b = params(bfd_a.local_addr.port());
    bfd_a.subscribe("test".into(), loopback_key(), params_a, tx_a.clone());
    bfd_b.subscribe("test".into(), loopback_key(), params_b, tx_b);
    let req_a = bfd_a.client_req_tx();
    let tasks = (serve(bfd_a), serve(bfd_b));
    let deadline = Duration::from_secs(5);
    wait_for_up(&mut rx_a, deadline, "A").await;
    wait_for_up(&mut rx_b, deadline, "B").await;
    (req_a, tx_a, rx_a, rx_b, params_a, tasks)
}

/// Every event that arrives within `window`.
async fn events_within(
    rx: &mut mpsc::UnboundedReceiver<BfdEvent>,
    window: Duration,
) -> Vec<BfdEvent> {
    let mut seen = Vec::new();
    let end = tokio::time::Instant::now() + window;
    while let Ok(Some(event)) = tokio::time::timeout_at(end, rx.recv()).await {
        seen.push(event);
    }
    seen
}

fn loopback_ifindex() -> u32 {
    let ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert_ne!(ifindex, 0, "no `lo` in this network namespace");
    ifindex
}

/// A's session moves from no interface to `lo` while both ends are Up.
/// B must see nothing: it stays Up through many detection times
/// (150 ms each). A is told its session is Up under the new key at once,
/// and no transition follows. The packets A sends after the move are
/// pinned to `lo` and carry the same discriminators, or B would time out.
#[tokio::test]
async fn a_session_moved_to_its_interface_stays_up_at_both_ends() {
    let (req_a, tx_a, mut rx_a, mut rx_b, params_a, _tasks) = two_instances_up().await;
    let old = loopback_key();
    let new = SessionKey {
        ifindex: loopback_ifindex(),
        ..old
    };
    // Whatever was queued while coming up is not what this test is about.
    let _ = events_within(&mut rx_a, Duration::from_millis(100)).await;
    let _ = events_within(&mut rx_b, Duration::from_millis(100)).await;

    req_a
        .send(ClientReq::Rekey {
            client: "test".into(),
            old,
            new,
            params: params_a,
            notifier: tx_a,
        })
        .unwrap();

    let at_a = events_within(&mut rx_a, Duration::from_secs(1)).await;
    let at_b = events_within(&mut rx_b, Duration::from_millis(100)).await;
    assert!(at_b.is_empty(), "B saw its session change: {at_b:?}");
    match at_a.as_slice() {
        [BfdEvent::StateChange { key, change }] => {
            assert_eq!(*key, new);
            assert_eq!((change.from, change.to), (State::Up, State::Up));
        }
        other => panic!("A: one mirror event under the new key, got {other:?}"),
    }
}

/// The control for the test above: the same change made the old way, as
/// an unsubscribe and a subscribe, starts a new session in Down, and B
/// sees BFD go down. This is what a client used to cause by re-keying.
#[tokio::test]
async fn a_session_replaced_goes_down_at_the_far_end() {
    let (req_a, tx_a, mut rx_a, mut rx_b, params_a, _tasks) = two_instances_up().await;
    let old = loopback_key();
    let new = SessionKey {
        ifindex: loopback_ifindex(),
        ..old
    };
    let _ = events_within(&mut rx_a, Duration::from_millis(100)).await;
    let _ = events_within(&mut rx_b, Duration::from_millis(100)).await;

    req_a
        .send(ClientReq::Unsubscribe {
            client: "test".into(),
            key: old,
        })
        .unwrap();
    req_a
        .send(ClientReq::Subscribe {
            client: "test".into(),
            key: new,
            params: params_a,
            notifier: tx_a,
        })
        .unwrap();

    let at_b = events_within(&mut rx_b, Duration::from_secs(1)).await;
    assert!(
        at_b.iter().any(|event| matches!(
            event,
            BfdEvent::StateChange { change, .. } if change.to == State::Down
        )),
        "B should have seen BFD go down: {at_b:?}",
    );
}
