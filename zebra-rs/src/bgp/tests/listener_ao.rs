//! Which TCP-AO keys the listener has for which addresses, where a
//! listen-range is around configured neighbors.

use super::*;
use crate::bgp::auth::{AoConfig, ResolvedAoKey, set_tcp_ao_key};
use crate::bgp::config::{apply_ao_refresh_all, remove_peer_full};
use crate::bgp::neighbor_group::config_neighbor_group_tcp_ao_key_chain;
use crate::bgp::peer::Peer;
use crate::policy::{CryptoAlgorithm, Key, KeyChain};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn args(words: &[&str]) -> Args {
    Args(words.iter().map(|w| w.to_string()).collect())
}

fn pieces(range: &str, holes: &[&str]) -> Vec<String> {
    let holes: Vec<IpNet> = holes.iter().map(|hole| net(hole)).collect();
    let mut pieces = Vec::new();
    without(net(range), &holes, &mut |piece| {
        pieces.push(piece.to_string())
    });
    pieces
}

#[test]
fn a_range_without_its_holes() {
    assert_eq!(pieces("10.0.0.0/29", &[]), ["10.0.0.0/29"]);
    assert_eq!(
        pieces("10.0.0.0/29", &["10.0.0.5/32"]),
        ["10.0.0.0/30", "10.0.0.4/32", "10.0.0.6/31"]
    );
    // Neighbors side by side cost fewer, one inside another hole none.
    assert_eq!(
        pieces(
            "10.0.0.0/29",
            &["10.0.0.4/32", "10.0.0.5/32", "10.0.0.4/31"]
        ),
        ["10.0.0.0/30", "10.0.0.6/31"]
    );
    // What is not in it, of another family, or all of it.
    assert_eq!(
        pieces("10.0.0.0/29", &["10.0.0.8/32", "::/0"]),
        ["10.0.0.0/29"]
    );
    assert!(pieces("10.0.0.5/32", &["10.0.0.5/32"]).is_empty());
    assert!(pieces("10.0.0.0/30", &["10.0.0.0/31", "10.0.0.2/31"]).is_empty());
    assert_eq!(
        pieces("2001:db8::/64", &["2001:db8::1/128"]).len(),
        64,
        "one for each bit"
    );
}

/// A key chain with one key of `material`. All have the same IDs, of which
/// the kernel takes only one for an address.
fn seed(bgp: &mut Bgp, name: &str, material: &str) {
    let key = Key {
        algo: Some(CryptoAlgorithm::HmacSha1),
        key_material: material.as_bytes().to_vec(),
        send_id: Some(1),
        recv_id: Some(2),
        ..Default::default()
    };
    let chain = KeyChain {
        keys: [(1, key)].into(),
        ..Default::default()
    };
    bgp.key_chains.insert(name.to_string(), chain);
}

fn ao(chain: &str) -> AoConfig {
    AoConfig {
        key_chain: chain.to_string(),
        ..Default::default()
    }
}

/// A listener on a loopback address, and a BGP instance that has it.
async fn listening() -> (TcpListener, Bgp) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut bgp = super::sweep_tests::fresh_bgp();
    bgp.listen_fd_v4 = Some(listener.as_raw_fd());
    (listener, bgp)
}

fn add_range(bgp: &mut Bgp, prefix: &str, group: &str, chain: &str) {
    config_neighbor_group_tcp_ao_key_chain(bgp, args(&[group, chain]), ConfigOp::Set).unwrap();
    config_listen_range(bgp, args(&[prefix]), ConfigOp::Set).unwrap();
    config_listen_range_neighbor_group(bgp, args(&[prefix, group]), ConfigOp::Set).unwrap();
}

fn add_neighbor(bgp: &mut Bgp, addr: &str, chain: &str) {
    let addr: IpAddr = addr.parse().unwrap();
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
    peer.config.transport.ao_config = Some(ao(chain));
    bgp.peers.insert(addr, peer);
    apply_ao_refresh_all(bgp);
}

/// Whether the listener takes a connection from `source` under the key of
/// `chain`.
async fn takes(listener: &TcpListener, bgp: &Bgp, source: &str, chain: &str) -> bool {
    let to = listener.local_addr().unwrap();
    let ResolvedAoKey {
        alg_name,
        key_material,
        send_id,
        recv_id,
        ..
    } = ao(chain)
        .resolve(&bgp.key_chains, chrono::Utc::now())
        .unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    set_tcp_ao_key(
        socket.as_raw_fd(),
        to.ip(),
        alg_name,
        &key_material,
        recv_id,
        send_id,
        true,
    )
    .unwrap();
    // A SYN under another key is not answered.
    let connect = tokio::time::timeout(Duration::from_millis(300), socket.connect(to));
    match connect.await {
        Ok(connected) => {
            connected.unwrap();
            listener.accept().await.unwrap();
            true
        }
        Err(_) => false,
    }
}

/// Whether the kernel has TCP-AO.
fn has_ao(bgp: &Bgp) -> bool {
    !bgp.dynamic_neighbors.installed_ao.is_empty()
}

/// The listener has the key of a neighbor for its address, and that of the
/// range for the others, also where the two have the same IDs; and that of
/// the range for its address when there is no such neighbor any more.
#[tokio::test]
async fn the_key_of_a_range_is_not_for_a_neighbor_in_it() {
    let (listener, mut bgp) = listening().await;
    seed(&mut bgp, "RANGE", "range-secret");
    seed(&mut bgp, "OWN", "own-secret");
    add_range(&mut bgp, "127.0.0.0/8", "G", "RANGE");
    if !has_ao(&bgp) {
        return;
    }
    assert!(takes(&listener, &bgp, "127.0.0.2", "RANGE").await);

    add_neighbor(&mut bgp, "127.0.0.2", "OWN");
    assert!(!takes(&listener, &bgp, "127.0.0.2", "RANGE").await);
    assert!(takes(&listener, &bgp, "127.0.0.2", "OWN").await);
    assert!(takes(&listener, &bgp, "127.0.0.3", "RANGE").await);
    assert!(!takes(&listener, &bgp, "127.0.0.3", "OWN").await);

    // Both keys change, and keep their IDs.
    seed(&mut bgp, "RANGE", "range-next");
    seed(&mut bgp, "OWN", "own-next");
    apply_ao_refresh_all(&mut bgp);
    assert!(takes(&listener, &bgp, "127.0.0.2", "OWN").await);
    assert!(takes(&listener, &bgp, "127.0.0.3", "RANGE").await);

    remove_peer_full(&mut bgp, "127.0.0.2".parse().unwrap()).unwrap();
    assert!(takes(&listener, &bgp, "127.0.0.2", "RANGE").await);
    assert!(!takes(&listener, &bgp, "127.0.0.2", "OWN").await);
    assert_eq!(bgp.dynamic_neighbors.installed_ao.len(), 1);

    config_listen_range(&mut bgp, args(&["127.0.0.0/8"]), ConfigOp::Delete).unwrap();
    assert!(!takes(&listener, &bgp, "127.0.0.3", "RANGE").await);
}

/// A neighbor whose key chain has no key keeps the key of the range off
/// its address all the same.
#[tokio::test]
async fn nor_for_a_neighbor_that_has_no_key() {
    let (listener, mut bgp) = listening().await;
    seed(&mut bgp, "RANGE", "range-secret");
    add_range(&mut bgp, "127.0.0.0/8", "G", "RANGE");
    if !has_ao(&bgp) {
        return;
    }
    add_neighbor(&mut bgp, "127.0.0.2", "MISSING");
    assert!(!takes(&listener, &bgp, "127.0.0.2", "RANGE").await);
    assert!(takes(&listener, &bgp, "127.0.0.3", "RANGE").await);
}

/// A dynamic peer belongs to the narrowest range its address is in, and so
/// does the key.
#[tokio::test]
async fn nor_for_a_narrower_range() {
    let (listener, mut bgp) = listening().await;
    seed(&mut bgp, "WIDE", "wide-secret");
    seed(&mut bgp, "NARROW", "narrow-secret");
    add_range(&mut bgp, "127.0.0.0/8", "W", "WIDE");
    add_range(&mut bgp, "127.0.1.0/24", "N", "NARROW");
    if !has_ao(&bgp) {
        return;
    }
    assert!(takes(&listener, &bgp, "127.0.1.1", "NARROW").await);
    assert!(!takes(&listener, &bgp, "127.0.1.1", "WIDE").await);
    assert!(takes(&listener, &bgp, "127.0.2.1", "WIDE").await);
}
