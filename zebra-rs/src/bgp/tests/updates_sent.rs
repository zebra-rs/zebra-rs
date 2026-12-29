//! The UPDATEs a neighbor is sent are counted where they reach its
//! socket, in the writer task: they are built by update groups and shard
//! workers that have no `&mut Peer` to count them on.

use super::*;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

/// A bare BGP message of `typ`: the header, and for an UPDATE empty
/// withdrawn-routes and path-attribute lengths.
fn frame(typ: BgpType) -> BytesMut {
    let body: &[u8] = if typ == BgpType::Update {
        &[0, 0, 0, 0]
    } else {
        &[]
    };
    let mut buf = BytesMut::from(&[0xffu8; 16][..]);
    buf.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    buf.extend_from_slice(&[typ as u8]);
    buf.extend_from_slice(body);
    buf
}

#[tokio::test]
async fn the_writer_counts_the_updates_it_writes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let (_read_half, write_half) = client.into_split();

    let mut peer = test_peer(false);
    let (tx, rx) = mpsc::unbounded_channel::<BytesMut>();
    let writer = peer_start_writer(
        write_half,
        rx,
        peer.egress_depth.clone(),
        Default::default(),
        peer.updates_sent.clone(),
    );
    for typ in [BgpType::Update, BgpType::Keepalive, BgpType::Update] {
        tx.send(frame(typ)).unwrap();
    }
    drop(tx);
    writer.detach();
    let mut buf = Vec::new();
    server.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf.len(), 23 + 19 + 23);

    let counts = peer.message_counts();
    assert_eq!(counts[BgpType::Update as usize].sent, 2);
    // KEEPALIVEs are counted where they are sent, as before.
    assert_eq!(counts[BgpType::Keepalive as usize].sent, 0);

    peer.count_clear();
    assert_eq!(peer.message_counts()[BgpType::Update as usize].sent, 0);
}
