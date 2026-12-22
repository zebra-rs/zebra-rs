//! The flags of the OSPFv2 Router-LSA as they go out: the octets, since
//! two zebra-rs that agree on a wrong place for them hide it.

use super::super::area::RedistEntry;
use super::link_scope_tests::v2_top;
use super::*;
use crate::rib::RibType;

const AREA1: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);

/// The first two octets of the Router-LSA `top` has for the backbone.
fn flag_octets(top: &Ospf) -> [u8; 2] {
    let mut buf = bytes::BytesMut::new();
    top.router_lsa_build(AREA0).emit(&mut buf);
    [buf[0], buf[1]]
}

#[tokio::test]
async fn an_abr_and_asbr_says_so_in_the_first_octet() {
    let mut top = v2_top();
    assert_eq!(flag_octets(&top), [0x00, 0x00], "neither");
    top.redist.insert(RibType::Static, RedistEntry::default());
    assert_eq!(flag_octets(&top), [0x02, 0x00], "an ASBR");
    top.areas.fetch(AREA1).links.insert(9);
    assert_eq!(flag_octets(&top), [0x03, 0x00], "an ABR as well");
    top.redist.clear();
    assert_eq!(flag_octets(&top), [0x01, 0x00], "an ABR");
}
