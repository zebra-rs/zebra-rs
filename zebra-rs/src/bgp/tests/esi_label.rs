//! The ESI label a peer of an Ethernet Segment advertises, as it is read
//! for the split horizon (RFC 7432 §8.3): the high-order 20 bits of the
//! ESI Label extended community's field.

use super::*;

const ESI: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

fn pe(n: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, n).into()
}

/// The per-ES A-D route of PE `n`, with `field` in its ESI Label EC.
fn add_peer(local_rib: &mut LocalRib, n: u8, field: [u8; 3]) {
    let mut val = [0; 6];
    val[3..].copy_from_slice(&field);
    let attr = BgpAttr {
        nexthop: Some(BgpNexthop::Evpn(pe(n))),
        ecom: Some(ExtCommunity::from([ExtCommunityValue {
            high_type: 0x06,
            low_type: 0x01,
            val,
        }])),
        ..Default::default()
    };
    let rib = BgpRib::new(
        n as usize,
        Ipv4Addr::new(10, 0, 0, n),
        BgpRibType::IBGP,
        0,
        0,
        &attr,
        None,
        None,
        false,
    );
    let prefix = EvpnPrefix::EthernetAd {
        esi: ESI,
        eth_tag: MAX_ET,
    };
    let rd = format!("65000:{n}").parse().unwrap();
    local_rib.update_evpn(rd, prefix, rib);
}

#[test]
fn a_peers_esi_label_is_the_high_20_bits() {
    let mut local_rib = LocalRib::default();
    add_peer(&mut local_rib, 1, [0x05, 0xdc, 0x10]);
    // No label (VXLAN), and an SRv6 PE's Implicit NULL.
    add_peer(&mut local_rib, 2, [0, 0, 0]);
    add_peer(&mut local_rib, 3, [0, 0, 0x30]);
    assert_eq!(
        es_peer_esi_labels(&local_rib, &ESI),
        BTreeMap::from([(pe(1), 24001)])
    );
}
