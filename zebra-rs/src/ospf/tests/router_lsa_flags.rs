//! The flags of the Router-LSA as they go out: the octets, since two
//! zebra-rs that agree on a wrong place for them hide it.

use super::super::area::{AreaTypeKind, RedistEntry};
use super::link_scope_tests::{v2_top, v3_top};
use super::*;
use crate::rib::RibType;

const AREA1: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
const AREA2: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 2);
/// Another router.
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 1);

/// The first two octets of the body of `top`'s Router-LSA for `area_id`.
fn flag_octets(top: &Ospf, area_id: Ipv4Addr) -> [u8; 2] {
    let mut buf = bytes::BytesMut::new();
    top.router_lsa_build(area_id).emit(&mut buf);
    [buf[0], buf[1]]
}

fn flags6(top: &Ospf<Ospfv3>, area_id: Ipv4Addr) -> u8 {
    match top.build_router_lsa(area_id).body {
        ospf_packet::Ospfv3LsBody::Router(body) => body.flags,
        _ => panic!("a Router-LSA"),
    }
}

#[tokio::test]
async fn an_abr_and_asbr_says_so_in_the_first_octet() {
    let mut top = v2_top();
    assert_eq!(flag_octets(&top, AREA0), [0x00, 0x00], "neither");
    top.redist.insert(RibType::Static, RedistEntry::default());
    assert_eq!(flag_octets(&top, AREA0), [0x02, 0x00], "an ASBR");
    top.areas.fetch(AREA1).links.insert(9);
    assert_eq!(flag_octets(&top, AREA0), [0x03, 0x00], "an ABR as well");
    top.redist.clear();
    assert_eq!(flag_octets(&top, AREA0), [0x01, 0x00], "an ABR");
}

/// What an area is, whether this router redistributes connected routes
/// into it, and whether it originates the default route there.
type Case = (AreaTypeKind, bool, bool);

fn set_area<V: OspfVersion>(top: &mut Ospf<V>, area_id: Ipv4Addr, (kind, redist, default): Case) {
    let area = top.areas.fetch(area_id);
    area.links.insert(9);
    area.area_type.kind = kind;
    area.area_type.nssa_default_originate = default;
    area.redistribute.connected = redist.then(RedistEntry::default);
}

/// RFC 3101 §3.1: the border router of an NSSA sets the E-bit in the areas
/// that carry Type-5 LSAs; in the NSSA a router that originates Type-7
/// LSAs does.
#[tokio::test]
async fn an_nssa_border_router_is_an_asbr_outside_the_nssa() {
    use AreaTypeKind::{Normal, Nssa, Stub};
    // The flags for the backbone, for AREA1 and for AREA2, a stub area.
    for (area1, want) in [
        ((Normal, false, false), [0x01, 0x01, 0x01]),
        ((Nssa, false, false), [0x03, 0x01, 0x01]),
        ((Nssa, true, false), [0x03, 0x03, 0x01]),
        ((Nssa, false, true), [0x03, 0x03, 0x01]),
    ] {
        let areas = [AREA0, AREA1, AREA2];

        let mut top = v2_top();
        set_area(&mut top, AREA1, area1);
        set_area(&mut top, AREA2, (Stub, false, false));
        let flags = areas.map(|id| flag_octets(&top, id)[0]);
        assert_eq!(flags, want, "v2: {area1:?}");

        let mut top = v3_top();
        set_area(&mut top, AREA1, area1);
        set_area(&mut top, AREA2, (Stub, false, false));
        let flags = areas.map(|id| flags6(&top, id));
        assert_eq!(flags, want, "v3: {area1:?}");
    }

    // In the NSSA only: no border router.
    let mut top = v2_top();
    top.areas.fetch(AREA0).links.clear();
    set_area(&mut top, AREA1, (Nssa, true, false));
    assert_eq!(flag_octets(&top, AREA1)[0], 0x02, "v2: an NSSA ASBR");
    let mut top = v3_top();
    top.areas.fetch(AREA0).links.clear();
    set_area(&mut top, AREA1, (Nssa, true, false));
    assert_eq!(flags6(&top, AREA1), 0x02, "v3: an NSSA ASBR");
}

/// RFC 3101 §2.2: a border router originates no Type-4 for the ASBR of an
/// NSSA, and none into an NSSA (nor a stub area).
#[tokio::test]
async fn no_type4_for_or_into_an_nssa() {
    use AreaTypeKind::{Normal, Nssa, Stub};
    // The type of the ASBR's area, and of the one the Type-4 is for.
    for (from, into, want) in [
        (Normal, Normal, true),
        (Nssa, Normal, false),
        (Normal, Nssa, false),
        (Normal, Stub, false),
    ] {
        let attached = [AREA1, AREA2];

        let mut top = v2_top();
        set_area(&mut top, AREA1, (from, false, false));
        set_area(&mut top, AREA2, (into, false, false));
        let body = RouterLsa {
            flags: ospf_packet::ROUTER_LSA_FLAG_E,
            links: vec![],
        };
        let header = OspfLsaHeader::new(OspfLsType::Router, OTHER, OTHER);
        let mut lsa = OspfLsa::from(header, OspfLsp::Router(body));
        lsa.update();
        let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
        let lsdb = &mut top.areas.fetch(AREA1).lsdb;
        lsdb.install_lsa(lsa, &tx, Some(AREA1), &tracing);
        let vertex = top.lsp_map.get(OTHER);
        let paths = BTreeMap::from([(vertex, spf::Path::new(vertex))]);
        top.spf_results.insert(AREA1, paths);
        let desired = top.abr_summary_asbr_desired(AREA2, &attached);
        assert_eq!(desired.contains_key(&OTHER), want, "v2: {from:?}, {into:?}");

        let mut top = v3_top();
        set_area(&mut top, AREA1, (from, false, false));
        set_area(&mut top, AREA2, (into, false, false));
        let mut lsa = top.build_router_lsa(AREA1);
        lsa.h.advertising_router = OTHER;
        if let ospf_packet::Ospfv3LsBody::Router(ref mut body) = lsa.body {
            body.flags = ospf_packet::OSPFV3_ROUTER_LSA_FLAG_E;
        }
        lsa.update();
        let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
        let lsdb = &mut top.areas.fetch(AREA1).lsdb;
        lsdb.install_lsa(lsa, &tx, Some(AREA1), &tracing);
        let vertex = top.lsp_map.get(OTHER);
        let paths = BTreeMap::from([(vertex, spf::Path::new(vertex))]);
        top.spf_results.insert(AREA1, paths);
        let desired = top.abr_summary_asbr_desired_v3(AREA2, &attached);
        assert_eq!(desired.contains_key(&OTHER), want, "v3: {from:?}, {into:?}");
    }
}
