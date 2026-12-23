// Exercise the full UPDATE: a standalone EVPN NLRI cannot distinguish
// a 20-bit downstream label from a 24-bit VNI.
use bgp_packet::*;
use std::net::IpAddr;

fn update(kind: u8, label: u32, encap: &[u8], srv6: bool, budget: usize) -> UpdatePacket {
    let nhop: IpAddr = "192.0.2.1".parse().unwrap();
    let rd = "65000:100".parse().unwrap();
    let mut attr = BgpAttr::new();
    attr.nexthop = Some(BgpNexthop::Evpn(nhop));
    if !encap.is_empty() {
        attr.ecom = Some(
            encap
                .iter()
                .map(|&t| ExtCommunityValue {
                    high_type: 3,
                    low_type: 12,
                    val: [0, 0, 0, 0, 0, t],
                })
                .collect(),
        );
    }
    if srv6 {
        let svc = Srv6ServiceTlv {
            sids: vec![Srv6SidInfo::new(
                "2001:db8::1".parse().unwrap(),
                0,
                match kind {
                    3 => 24,
                    5 => 19,
                    _ => 23,
                },
                None,
            )],
            ..Default::default()
        };
        attr.prefix_sid = Some(PrefixSid {
            tlvs: vec![if kind == 5 {
                PrefixSidTlv::Srv6L3Service(svc)
            } else {
                PrefixSidTlv::Srv6L2Service(svc)
            }],
        });
    }
    let route = match kind {
        1 => EvpnRoute::EthernetAd(EvpnEthernetAd {
            id: 0,
            rd,
            esi: [0; 10],
            ether_tag: 0,
            label,
        }),
        2 => EvpnRoute::Mac(EvpnMac {
            id: 0,
            rd,
            esi: [0; 10],
            ether_tag: 0,
            mac: [2, 1, 2, 3, 4, 5],
            ip: None,
            vni: label,
            label2: None,
        }),
        3 => {
            attr.pmsi_tunnel = Some(PmsiTunnel {
                flags: 0,
                tunnel_type: 6,
                vni: label,
                endpoint: nhop,
                tree_id: None,
            });
            EvpnRoute::Multicast(EvpnMulticast {
                id: 0,
                rd,
                ether_tag: 0,
                addr: nhop,
            })
        }
        5 => EvpnRoute::Prefix(EvpnIpPrefix {
            id: 0,
            rd,
            esi: [0; 10],
            ether_tag: 0,
            prefix: "198.51.100.0/24".parse().unwrap(),
            gw: "0.0.0.0".parse().unwrap(),
            label,
        }),
        _ => unreachable!(),
    };
    let mut u = UpdatePacket::with_max_packet_size(budget);
    u.bgp_attr = Some(attr);
    u.mp_update = Some(MpReachAttr::Evpn {
        snpa: 0,
        nhop,
        updates: vec![route],
    });
    u
}

fn check(kind: u8, label: u32, encap: &[u8], srv6: bool, expected: [u8; 3]) {
    let make = || update(kind, label, encap, srv6, 4096);
    for bytes in [make().try_emit().unwrap(), make().pop_evpn().unwrap()] {
        if kind == 3 {
            let [a, b, c] = expected;
            assert!(
                bytes.windows(9).any(|w| w == [0, 6, a, b, c, 192, 0, 2, 1]),
                "{bytes:x?}"
            );
        } else {
            assert!(bytes.ends_with(&expected), "{bytes:x?}");
        }
        let (rest, parsed) = UpdatePacket::parse_packet(&bytes, true, None).unwrap();
        assert!(rest.is_empty());
        assert!(!parsed.treat_as_withdraw);
        let Some(MpReachAttr::Evpn { updates, .. }) = parsed.mp_update else {
            panic!()
        };
        let got = match &updates[0] {
            EvpnRoute::EthernetAd(ad) => ad.label,
            EvpnRoute::Mac(mac) => mac.vni,
            EvpnRoute::Multicast(_) => parsed.bgp_attr.unwrap().pmsi_tunnel.unwrap().vni,
            EvpnRoute::Prefix(p) => p.label,
            _ => unreachable!(),
        };
        assert_eq!(got, label);
    }
}

#[test]
fn evpn_service_field_wire_bytes() {
    for kind in [1, 2, 3, 5] {
        check(kind, 4100, &[], false, [1, 0, 0x40]);
        check(kind, 24000, &[], false, [5, 0xdc, 0]);
        check(kind, 24001, &[10], false, [5, 0xdc, 0x10]);
        check(kind, 0xfffff, &[], false, [0xff, 0xff, 0xf0]);
        check(kind, 0xabcdef, &[8], false, [0xab, 0xcd, 0xef]);
        check(kind, 0xe0040, &[], true, [0x0e, 0, 0x40]);
    }
}

#[test]
fn several_encapsulations() {
    for kind in [1, 2, 3, 5] {
        // RFC 8365 §6: MPLS and MPLS over GRE (11) or UDP (13) share one
        // label. Each of them alone has a label too.
        for encap in [&[10, 11][..], &[10, 13], &[11], &[13]] {
            check(kind, 24000, encap, false, [5, 0xdc, 0]);
        }
        // VXLAN and NVGRE (9) share one VNI.
        check(kind, 0xabcdef, &[8, 9], false, [0xab, 0xcd, 0xef]);
        // VXLAN beside MPLS is forbidden: the field is left alone.
        check(kind, 0xabcdef, &[8, 10], false, [0xab, 0xcd, 0xef]);
    }
}

/// The PMSI Tunnel attribute goes out again with every page.
#[test]
fn pmsi_label_is_the_same_on_every_page() {
    let mut u = update(3, 24001, &[], false, 90);
    let Some(MpReachAttr::Evpn { updates, .. }) = &mut u.mp_update else {
        panic!()
    };
    updates.push(updates[0].clone());
    for _ in 0..2 {
        let bytes = u.pop_evpn().unwrap();
        let (_, p) = UpdatePacket::parse_packet(&bytes, true, None).unwrap();
        assert_eq!(p.bgp_attr.unwrap().pmsi_tunnel.unwrap().vni, 24001);
        let Some(MpReachAttr::Evpn { updates, .. }) = p.mp_update else {
            panic!()
        };
        assert_eq!(updates.len(), 1);
    }
    assert!(u.pop_evpn().is_none());
}

#[test]
fn both_mac_labels_survive_pagination() {
    let mut u = update(2, 4100, &[], false, 110);
    let Some(MpReachAttr::Evpn { updates, .. }) = &mut u.mp_update else {
        panic!()
    };
    let EvpnRoute::Mac(m) = &mut updates[0] else {
        panic!()
    };
    m.label2 = Some(24001);
    updates.push(updates[0].clone());
    for _ in 0..2 {
        let bytes = u.pop_evpn().unwrap();
        assert!(bytes.ends_with(&[1, 0, 0x40, 5, 0xdc, 0x10]));
        let (_, p) = UpdatePacket::parse_packet(&bytes, true, None).unwrap();
        let Some(MpReachAttr::Evpn { updates, .. }) = p.mp_update else {
            panic!()
        };
        assert!(matches!(
            updates.as_slice(),
            [EvpnRoute::Mac(EvpnMac {
                vni: 4100,
                label2: Some(24001),
                ..
            })]
        ));
    }
    assert!(u.pop_evpn().is_none());
}

#[test]
fn decode_mac_with_trailing_encapsulation_ec() {
    // MP_REACH before the Encapsulation EC. Identical bytes are a label
    // with a nonzero low nibble for MPLS, but all 24 bits count for VXLAN.
    let mut wire = hex_literal::hex!(
        "
        ffffffff ffffffff ffffffff ffffffff 0059 02
        0000 0042
        40010100 400200
        900e002c 00194604 0aff0001 00
        0221 0000fde80000044c 00000000000000000000 00000000
        30 52540020f599 00 01004f
        c01008 030c00000000000a
    "
    );
    for (tunnel, expected) in [(10, 4100), (8, 0x01004f)] {
        *wire.last_mut().unwrap() = tunnel;
        let (rest, p) = UpdatePacket::parse_packet(&wire, true, None).unwrap();
        assert!(rest.is_empty());
        let Some(MpReachAttr::Evpn { updates, .. }) = p.mp_update else {
            panic!()
        };
        assert!(matches!(&updates[..], [EvpnRoute::Mac(m)] if m.vni == expected));
    }
}
