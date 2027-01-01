//! The reflectors' read loops go with the instance. Each holds its socket,
//! so one left behind kept the port open for as long as the daemon ran.

use std::net::UdpSocket;

use super::*;

#[tokio::test]
async fn a_dropped_instance_closes_its_reflector_sockets() {
    let stamp = Stamp::new_with(
        ProtoContext::default_table_no_rib(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
    )
    .expect("bind loopback");
    // A host without IPv6 has the IPv4 reflector only.
    let addrs: Vec<SocketAddr> = [
        Some(SocketAddr::V4(stamp.local_addr)),
        stamp.local_addr_v6.map(SocketAddr::V6),
    ]
    .into_iter()
    .flatten()
    .collect();
    // The loops run, and wait for a packet.
    tokio::task::yield_now().await;
    // A plain bind (no SO_REUSEADDR) fails while another socket has the port.
    for addr in &addrs {
        assert!(UdpSocket::bind(addr).is_err(), "{addr}");
    }

    drop(stamp);
    for addr in &addrs {
        tokio::time::timeout(Duration::from_secs(5), async {
            while UdpSocket::bind(addr).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{addr} is closed with the instance"));
    }
}
