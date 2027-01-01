//! The read loops go with the instance. Each holds its socket, so one
//! left behind kept the port open for as long as the daemon ran.

use std::net::UdpSocket;
use std::time::Duration;

use super::*;

#[tokio::test]
async fn a_dropped_instance_closes_its_socket() {
    let bfd = Bfd::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    )
    .expect("bind loopback");
    let addr = bfd.local_addr;
    // The loops run, and wait for a packet.
    tokio::task::yield_now().await;
    // A plain bind (no SO_REUSEADDR) fails while another socket has the port.
    assert!(UdpSocket::bind(addr).is_err());

    drop(bfd);
    tokio::time::timeout(Duration::from_secs(5), async {
        while UdpSocket::bind(addr).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the socket is closed with the instance");
}
