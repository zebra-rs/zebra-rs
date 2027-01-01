//! A neighbor with `tcp-ao` has no connection without a key of its key
//! chain: none is made, and none is taken.

use super::*;
use crate::bgp::Bgp;
use crate::bgp::config::apply_ao_refresh_all;
use crate::bgp::neighbor_group::{
    config_neighbor_group_remote_as, config_neighbor_group_tcp_ao_key_chain,
};
use crate::bgp::peer::{Peer, State, fsm_start, handle_peer_connection, try_dynamic_accept};
use crate::config::{Args, ConfigOp};
use crate::policy::{CryptoAlgorithm, Key, KeyChain};
use std::collections::VecDeque;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const PEER: &str = "192.0.2.1";

fn bgp() -> Bgp {
    let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(inbound_rx));
    let (rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(rib_rx_tx));
    let client =
        crate::rib::client::RibClient::new(inbound_tx, crate::rib::client::ProtoId::from_raw(0));
    let ctx = crate::context::ProtoContext::default_table(client);
    let (rib_tx, rib_out_rx) = mpsc::unbounded_channel();
    let (rib_inbound_tx, sub_inbound_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new((rib_out_rx, sub_inbound_rx)));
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
    bgp.asn = 65001;
    bgp
}

/// A chain with one key, complete but for its material when that is "".
fn chain(material: &str) -> KeyChain {
    let mut chain = KeyChain::default();
    chain.keys.insert(
        1,
        Key {
            algo: Some(CryptoAlgorithm::HmacSha1),
            key_material: material.as_bytes().to_vec(),
            send_id: Some(1),
            recv_id: Some(2),
            ..Default::default()
        },
    );
    chain
}

fn ao() -> AoConfig {
    AoConfig {
        key_chain: "K".to_string(),
        ..Default::default()
    }
}

fn args(words: &[&str]) -> Args {
    Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>())
}

/// An iBGP neighbor with `tcp-ao key-chain K`, in `state`.
fn add_peer(bgp: &mut Bgp, state: State) -> IpAddr {
    let addr: IpAddr = PEER.parse().unwrap();
    let mut peer = Peer::new(
        0,
        bgp.asn,
        bgp.router_id,
        bgp.asn,
        addr,
        None,
        bgp.tx.clone(),
        bgp.ctx.clone(),
    );
    peer.active = true;
    peer.state = state;
    peer.config.transport.ao_config = Some(ao());
    bgp.peers.insert(addr, peer);
    addr
}

/// A connection with both ends under the one key of [`chain`], or `None`
/// on a kernel that has no TCP-AO.
async fn connection_under_ao(material: &str) -> Option<(TcpStream, TcpStream)> {
    let key = resolved(material);
    connection_with(&[("127.0.0.1/32", &key)], &key).await
}

/// A connection to a listener with the keys `held`, each for a prefix,
/// that is dialed under `key`.
async fn connection_with(
    held: &[(&str, &ResolvedAoKey)],
    key: &ResolvedAoKey,
) -> Option<(TcpStream, TcpStream)> {
    use std::os::fd::AsRawFd;
    let put = |fd, prefix: &str, key: &ResolvedAoKey, send_id, recv_id| {
        set_tcp_ao_key_prefix(
            fd,
            prefix.parse().unwrap(),
            key.alg_name,
            &key.key_material,
            send_id,
            recv_id,
            true,
        )
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (prefix, key) in held {
        let put = put(listener.as_raw_fd(), prefix, key, key.send_id, key.recv_id);
        if let Err(e) = put {
            assert_eq!(e.raw_os_error(), Some(libc::ENOPROTOOPT), "{e}");
            return None;
        }
    }
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    let fd = socket.as_raw_fd();
    put(fd, "127.0.0.1/32", key, key.recv_id, key.send_id).unwrap();
    let client = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    Some((client, listener.accept().await.unwrap().0))
}

fn resolved(material: &str) -> ResolvedAoKey {
    ao().resolve(
        &[("K".to_string(), chain(material))].into(),
        chrono::Utc::now(),
    )
    .unwrap()
}

async fn connection() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (client, listener.accept().await.unwrap().0)
}

#[tokio::test]
async fn a_neighbor_without_a_key_is_neither_dialed_nor_answered() {
    let mut bgp = bgp();
    let addr = add_peer(&mut bgp, State::Active);
    // No such chain, and one whose key has no material.
    for key_chain in [None, Some(chain(""))] {
        if let Some(key_chain) = key_chain {
            bgp.key_chains.insert("K".to_string(), key_chain);
        }
        apply_ao_refresh_all(&mut bgp);
        let peer = bgp.peers.get_mut(&addr).unwrap();
        assert!(peer.ao_key_pending());
        assert_eq!(fsm_start(peer), State::Active);
        assert!(peer.task.connect.is_none(), "not dialed");
        let (_client, server) = connection().await;
        assert!(handle_peer_connection(&mut bgp.peers, addr, None, server).is_none());
        assert_eq!(bgp.peers.get(&addr).unwrap().state, State::Active);
    }

    bgp.key_chains.insert("K".to_string(), chain("secret"));
    apply_ao_refresh_all(&mut bgp);
    let peer = bgp.peers.get_mut(&addr).unwrap();
    assert!(!peer.ao_key_pending());
    assert_eq!(fsm_start(peer), State::Connect);
    assert!(peer.task.connect.is_some(), "dialed under the key");
}

/// With a key to use as well, what counts is whether the connection is
/// under it: the listener may not have it for the address the neighbor
/// dials from.
#[tokio::test]
async fn a_connection_not_under_a_key_is_refused() {
    let mut bgp = bgp();
    bgp.key_chains.insert("K".to_string(), chain("secret"));
    let addr = add_peer(&mut bgp, State::Active);
    apply_ao_refresh_all(&mut bgp);
    assert!(!bgp.peers.get(&addr).unwrap().ao_key_pending());

    let (_client, server) = connection().await;
    assert!(handle_peer_connection(&mut bgp.peers, addr, None, server).is_none());
    assert_eq!(bgp.peers.get(&addr).unwrap().state, State::Active);

    let Some((_client, server)) = connection_under_ao("secret").await else {
        return;
    };
    assert!(handle_peer_connection(&mut bgp.peers, addr, None, server).is_none());
    assert_eq!(bgp.peers.get(&addr).unwrap().state, State::OpenSent);
}

/// `tcp-ao` with no key chain named is no `tcp-ao`: the schema wants the
/// name, so this is a neighbor on the way from or to one without it.
#[tokio::test]
async fn a_neighbor_with_no_chain_named_does_not_wait() {
    let mut bgp = bgp();
    let addr = add_peer(&mut bgp, State::Active);
    let peer = bgp.peers.get_mut(&addr).unwrap();
    assert!(peer.ao_key_pending());
    peer.config.transport.ao_config = Some(AoConfig::default());
    assert!(!peer.ao_key_pending());
    peer.config.transport.ao_config = None;
    assert!(!peer.ao_key_pending());
}

#[tokio::test]
async fn what_a_key_asks_of_a_session() {
    use AoAdopted::*;
    let key = |material| {
        ao().resolve(
            &[("K".to_string(), chain(material))].into(),
            chrono::Utc::now(),
        )
    };
    let had = |state, had: Option<ResolvedAoKey>, now: Option<ResolvedAoKey>| {
        let mut bgp = bgp();
        let addr = add_peer(&mut bgp, state);
        let peer = bgp.peers.get_mut(&addr).unwrap();
        peer.config.transport.resolved_ao_key = had;
        let keys = now.clone().map(|key| AoKeys {
            accept: vec![key.clone()],
            key,
        });
        let asked = adopt_key(peer, keys);
        assert_eq!(peer.config.transport.resolved_ao_key, now);
        asked
    };
    // A neighbor that waited starts; with no key it goes on waiting.
    assert_eq!(had(State::Active, None, key("a")), Start);
    assert_eq!(had(State::Active, None, None), Nothing);
    assert_eq!(had(State::Idle, None, key("a")), Nothing);
    // A session goes over to a key with IDs of its own. One that is not up
    // yet does not, and none does to a key with an ID of the old one,
    let other = key("b").map(|key| ResolvedAoKey {
        send_id: 7,
        recv_id: 8,
        ..key
    });
    assert_eq!(had(State::Established, key("a"), other.clone()), Nothing);
    assert_eq!(had(State::OpenConfirm, key("a"), other.clone()), Reset);
    assert_eq!(had(State::Connect, key("a"), other.clone()), Reset);
    let half = other.map(|key| ResolvedAoKey { recv_id: 2, ..key });
    assert_eq!(had(State::Established, key("a"), half), Reset);
    assert_eq!(had(State::Established, key("a"), key("b")), Reset);
    // nor outlives its last one,
    assert_eq!(had(State::Established, key("a"), None), Reset);
    assert_eq!(had(State::Connect, key("a"), None), Reset);
    // nor does one without a key go on once `tcp-ao` is there.
    assert_eq!(had(State::Established, None, None), Reset);
    assert_eq!(had(State::Established, None, key("a")), Reset);
    // The same key leaves it alone.
    assert_eq!(had(State::Established, key("a"), key("a")), Nothing);
}

/// A passive neighbor with a key waits for the connection; it is not told
/// to start.
#[tokio::test]
async fn a_passive_neighbor_is_not_started() {
    let mut bgp = bgp();
    let addr = add_peer(&mut bgp, State::Active);
    let peer = bgp.peers.get_mut(&addr).unwrap();
    peer.config.transport.passive = true;
    let keys = ao().keys(&[("K".to_string(), chain("a"))].into(), chrono::Utc::now());
    assert_eq!(adopt_key(peer, keys), AoAdopted::Nothing);
}

/// The same for a `listen-range`: a connection no key covers makes no
/// neighbor, and one that is taken has the key it was taken under.
#[tokio::test]
async fn a_listen_range_without_a_key_takes_no_connection() {
    let mut bgp = bgp();
    config_neighbor_group_remote_as(&mut bgp, args(&["G", "65002"]), ConfigOp::Set).unwrap();
    config_neighbor_group_tcp_ao_key_chain(&mut bgp, args(&["G", "K"]), ConfigOp::Set).unwrap();
    bgp.dynamic_neighbors.ranges.insert(
        "192.0.2.0/24".parse().unwrap(),
        crate::bgp::dynamic_neighbors::ListenRange {
            neighbor_group: Some("G".to_string()),
        },
    );
    let addr: IpAddr = PEER.parse().unwrap();
    let (_client, server) = connection().await;
    assert!(try_dynamic_accept(&mut bgp, addr, server).is_some());
    assert!(bgp.peers.get(&addr).is_none());
    assert_eq!(bgp.dynamic_peer_count, 0);

    // With a key, one that is not under it.
    bgp.key_chains.insert("K".to_string(), chain("secret"));
    let (_client, server) = connection().await;
    assert!(try_dynamic_accept(&mut bgp, addr, server).is_some());
    assert!(bgp.peers.get(&addr).is_none());

    let Some((_client, server)) = connection_under_ao("secret").await else {
        return;
    };
    assert!(try_dynamic_accept(&mut bgp, addr, server).is_none());
    let peer = bgp.peers.get(&addr).unwrap();
    assert!(peer.config.transport.resolved_ao_key.is_some());
    // The next word of the key chain, with the same key, leaves it alone.
    let state = peer.state;
    assert_ne!(state, State::Active);
    let peer = bgp.peers.get_mut(&addr).unwrap();
    let keys = ao().keys(&bgp.key_chains, chrono::Utc::now());
    assert_eq!(adopt_key(peer, keys), AoAdopted::Nothing);
}

/// The key on the listener is the one asked for, with the same IDs or
/// with others. What is on it is read back by removing it: the kernel has
/// ENOENT for a key that is not there.
#[cfg(target_os = "linux")]
#[test]
fn the_listener_has_the_key_asked_for() {
    use std::os::fd::AsRawFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fd = listener.as_raw_fd();
    let addr: IpAddr = PEER.parse().unwrap();
    let key = |material, send_id| ResolvedAoKey {
        send_id,
        ..ao()
            .resolve(
                &[("K".to_string(), chain(material))].into(),
                chrono::Utc::now(),
            )
            .unwrap()
    };
    let mut installed = None;
    for want in [key("a", 1), key("b", 1), key("b", 1), key("b", 3)] {
        sync_listener_ao(fd, addr, &mut installed, Some(&want));
        assert_eq!(installed.as_ref(), Some(&want));
    }
    del_tcp_ao_key(fd, addr, 1, 2).expect_err("the key with the old IDs is gone");
    sync_listener_ao(fd, addr, &mut installed, None);
    assert_eq!(installed, None);
    del_tcp_ao_key(fd, addr, 3, 2).expect_err("so is the last one");
}

/// An unnumbered neighbor takes `tcp-ao` from its group, and its key when
/// it is given an address: by a router advertisement that finds it
/// configured, or later than that.
#[tokio::test]
async fn an_unnumbered_neighbor_has_its_key_once_it_has_an_address() {
    use crate::bgp::interface_neighbor::{
        config_interface_neighbor, config_interface_neighbor_neighbor_group, materialize_peer,
    };
    for listed_before in [true, false] {
        let mut bgp = bgp();
        bgp.key_chains.insert("K".to_string(), chain("secret"));
        config_neighbor_group_remote_as(&mut bgp, args(&["G", "65002"]), ConfigOp::Set).unwrap();
        config_neighbor_group_tcp_ao_key_chain(&mut bgp, args(&["G", "K"]), ConfigOp::Set).unwrap();
        if listed_before {
            bgp.link_index_by_name.insert("i1".to_string(), 7);
            bgp.link_name_by_index.insert(7, "i1".to_string());
        }
        config_interface_neighbor(&mut bgp, args(&["i1"]), ConfigOp::Set).unwrap();
        config_interface_neighbor_neighbor_group(&mut bgp, args(&["i1", "G"]), ConfigOp::Set)
            .unwrap();
        assert_eq!(bgp.peers.idents().len(), usize::from(listed_before));

        let ident = materialize_peer(&mut bgp, "i1", 7, "fe80::2".parse().unwrap()).unwrap();
        let peer = bgp.peers.get_by_idx(ident).unwrap();
        assert!(peer.config.transport.ao_config.is_some());
        assert!(!peer.ao_key_pending());
    }
}

/// Its key is on the listener under the address it has now, not under the
/// one it had, and goes with the neighbor.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_key_of_an_unnumbered_neighbor_follows_its_address() {
    use crate::bgp::interface_neighbor::{
        config_interface_neighbor, config_interface_neighbor_neighbor_group, materialize_peer,
    };
    use std::os::fd::AsRawFd;
    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let fd = listener.as_raw_fd();
    let mut bgp = bgp();
    bgp.listen_fd_v6 = Some(fd);
    bgp.link_index_by_name.insert("i1".to_string(), 7);
    bgp.link_name_by_index.insert(7, "i1".to_string());
    bgp.key_chains.insert("K".to_string(), chain("secret"));
    config_neighbor_group_remote_as(&mut bgp, args(&["G", "65002"]), ConfigOp::Set).unwrap();
    config_neighbor_group_tcp_ao_key_chain(&mut bgp, args(&["G", "K"]), ConfigOp::Set).unwrap();
    config_interface_neighbor(&mut bgp, args(&["i1"]), ConfigOp::Set).unwrap();
    config_interface_neighbor_neighbor_group(&mut bgp, args(&["i1", "G"]), ConfigOp::Set).unwrap();
    for address in ["fe80::2", "fe80::3"] {
        materialize_peer(&mut bgp, "i1", 7, address.parse().unwrap()).unwrap();
    }
    del_tcp_ao_key(fd, "fe80::2".parse().unwrap(), 1, 2).expect_err("not the old one");
    assert_eq!(ao_keys(fd).unwrap().len(), 1, "the new one");
    config_interface_neighbor(&mut bgp, args(&["i1"]), ConfigOp::Delete).unwrap();
    del_tcp_ao_key(fd, "fe80::3".parse().unwrap(), 1, 2).expect_err("nor that one");
}

/// The listener also takes a connection under the key of a listen range
/// the neighbor's address is in. That is not the neighbor's key, and who
/// has it is not the neighbor.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_connection_under_another_key_is_refused() {
    use std::os::fd::AsRawFd;
    let own = resolved("secret");
    // With IDs of its own, and with those of the neighbor's key, which
    // the listener can only have one of.
    let range = ResolvedAoKey {
        send_id: 7,
        recv_id: 8,
        ..resolved("range")
    };
    let same_ids = resolved("range");
    let net = "127.0.0.0/8";
    let both = [("127.0.0.1/32", &own), (net, &range)];
    for (held, key, taken) in [
        (&both[..], &range, false),
        (&[(net, &same_ids)][..], &same_ids, false),
        (&both[..], &own, true),
    ] {
        let Some((_client, server)) = connection_with(held, key).await else {
            return;
        };
        let fd = server.as_raw_fd();
        assert_eq!(hold_to_key(fd, &own).is_ok(), taken, "{key:?}");
        if taken {
            // The key of the range cannot be used on it later either.
            assert_eq!(ao_keys(fd).unwrap().len(), 1);
        }
    }
}

/// The kernel has an algorithm under another name than it is given by, and
/// derives the key of AES-CMAC from one that is not of 16 octets. A
/// connection under such a key is taken.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_key_of_every_algorithm_is_known_again() {
    use std::os::fd::AsRawFd;
    for alg_name in ["hmac(sha1)", "hmac(sha256)", "cmac(aes128)"] {
        for material in ["sixteen-octets-k", "short", "longer-than-sixteen-octets"] {
            let key = ResolvedAoKey {
                alg_name,
                ..resolved(material)
            };
            let Some((_client, server)) = connection_with(&[("127.0.0.1/32", &key)], &key).await
            else {
                return;
            };
            let held = hold_to_key(server.as_raw_fd(), &key);
            assert!(held.is_ok(), "{alg_name} {material}: {held:?}");
            let other = ResolvedAoKey {
                key_material: b"another".to_vec(),
                ..key
            };
            hold_to_key(server.as_raw_fd(), &other).expect_err("another key");
        }
    }
}

/// A connection made under the neighbor's key on which something came in
/// under the key of the range is refused as well.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_segment_under_another_key_is_refused() {
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;
    let own = resolved("secret");
    let range = ResolvedAoKey {
        send_id: 7,
        recv_id: 8,
        ..resolved("range")
    };
    let held = [("127.0.0.1/32", &own), ("127.0.0.0/8", &range)];
    let Some((mut client, server)) = connection_with(&held, &own).await else {
        return;
    };
    // The other end goes over to the key of the range.
    let mut add: TcpAoAdd = unsafe { mem::zeroed() };
    fill_sockaddr(&mut add.addr, "127.0.0.1".parse().unwrap());
    add.alg_name[..range.alg_name.len()].copy_from_slice(range.alg_name.as_bytes());
    (add.prefix, add.sndid, add.rcvid, add.maclen) = (32, 8, 7, 12);
    add.keylen = range.key_material.len() as u8;
    add.key[..range.key_material.len()].copy_from_slice(&range.key_material);
    add.flags = 1; // set_current
    let ret = unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_AO_ADD_KEY,
            &add as *const TcpAoAdd as *const libc::c_void,
            mem::size_of::<TcpAoAdd>() as libc::socklen_t,
        )
    };
    assert_eq!(ret, 0, "{}", io::Error::last_os_error());
    client.write_all(b"not the neighbor").await.unwrap();
    server.readable().await.unwrap();
    hold_to_key(server.as_raw_fd(), &own).expect_err("under the key of the range");
}

/// An established session asks for the new key of its chain in what it
/// sends. Told of one it cannot go over to, it ends.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_session_goes_over_to_the_next_key() {
    use crate::bgp::{Message, peer::Event};
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    let mut bgp = bgp();
    bgp.key_chains.insert("K".to_string(), chain("secret"));
    let addr = add_peer(&mut bgp, State::Active);
    apply_ao_refresh_all(&mut bgp);
    // The neighbor is at the address its connection is from.
    let Some((client, server)) = connection_under_ao("secret").await else {
        return;
    };
    bgp.peers.get_mut(&addr).unwrap().address = "127.0.0.1".parse().unwrap();
    assert!(handle_peer_connection(&mut bgp.peers, addr, None, server).is_none());
    let peer = bgp.peers.get_mut(&addr).unwrap();
    assert_eq!(peer.state, State::OpenSent);
    peer.state = State::Established;

    let next = ResolvedAoKey {
        send_id: 7,
        recv_id: 8,
        ..resolved("next")
    };
    // The other end has it with the IDs the other way round.
    let fd = client.as_raw_fd();
    let local = "127.0.0.1".parse().unwrap();
    set_tcp_ao_key(fd, local, next.alg_name, b"next", 8, 7, true).unwrap();
    let only = |key: &ResolvedAoKey| AoKeys {
        key: key.clone(),
        accept: vec![key.clone()],
    };
    assert_eq!(adopt_key(peer, Some(only(&next))), AoAdopted::Nothing);
    let mut signs_with = 0;
    for _ in 0..50 {
        let keys = ao_keys(fd).unwrap();
        let current = keys.iter().find(|key| key.flags & TCP_AO_GET_CURRENT != 0);
        signs_with = current.unwrap().sndid;
        if signs_with == 8 {
            break;
        }
        // Rather than wait for a probe.
        tokio::time::sleep(Duration::from_millis(50)).await;
        crate::bgp::peer::peer_send_keepalive(peer);
    }
    assert_eq!(signs_with, 8);

    let same_ids = ResolvedAoKey {
        key_material: b"other".to_vec(),
        ..next
    };
    peer.ao_keys.send_replace(Some(only(&same_ids)));
    let failed = async {
        loop {
            if let Some(Message::Event(_, Event::ConnFail(_))) = bgp.rx.recv().await {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), failed)
        .await
        .expect("the connection is given up");
}

/// Nor does it matter that an earlier session of the neighbor went over to
/// the same key: this one is under the first again, and is told.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_later_session_goes_over_to_the_same_key() {
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    let next = ResolvedAoKey {
        send_id: 7,
        recv_id: 8,
        ..resolved("next")
    };
    let only = |key: &ResolvedAoKey| {
        Some(AoKeys {
            key: key.clone(),
            accept: vec![key.clone()],
        })
    };
    let first = resolved("secret");
    let mut bgp = bgp();
    bgp.key_chains.insert("K".to_string(), chain("secret"));
    let addr = add_peer(&mut bgp, State::Active);
    for session in 1..=2 {
        let peer = bgp.peers.get_mut(&addr).unwrap();
        peer.state = State::Active;
        peer.address = "127.0.0.1".parse().unwrap();
        adopt_key(peer, only(&first));
        let Some((client, server)) = connection_under_ao("secret").await else {
            return;
        };
        assert!(handle_peer_connection(&mut bgp.peers, addr, None, server).is_none());
        let peer = bgp.peers.get_mut(&addr).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        peer.state = State::Established;
        assert_eq!(peer.ao_still_under.get(), None);
        assert_eq!(adopt_key(peer, only(&next)), AoAdopted::Nothing);
        // The reader has asked the socket for it.
        let asked = async {
            while peer.ao_still_under.get() != Some((1, 2)) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), asked)
            .await
            .unwrap_or_else(|_| panic!("session {session} is not told"));
        assert!(ao_keys(client.as_raw_fd()).is_ok());
    }
}
