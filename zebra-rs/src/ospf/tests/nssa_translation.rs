//! Which Type-7 LSAs of an NSSA become which Type-5 LSAs (RFC 3101 §3.2),
//! in OSPFv2 and in OSPFv3.

use super::super::area::{AreaType, AreaTypeKind, NssaTranslatorRole, RedistEntry};
use super::super::lsdb::{OSPF_MAX_AGE, OspfLsaKey, v2_lsa_key};
use super::link_scope_tests::{ME, v2_top, v3_top};
use super::*;
use crate::rib::{RibSubType, RibType, RouteBatch, RouteEntryV4, RouteEntryV6};
use ospf_packet::{
    OSPFV3_AS_EXTERNAL_FLAG_E, OSPFV3_AS_EXTERNAL_LSA_TYPE, OSPFV3_NSSA_LSA_TYPE,
    Ospfv3AsExternalLsa, Ospfv3LsBody, Ospfv3Lsa, Ospfv3LsaHeader, Ospfv3PrefixOptions,
};

const AREA1: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
const AREA2: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 2);
/// Two routers of the NSSA.
const LOW: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 1);
const HIGH: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 2);
/// The sequence number of an LSA's first instance.
const FIRST: u32 = 0x8000_0001;

fn nssa() -> AreaType {
    AreaType {
        kind: AreaTypeKind::Nssa,
        nssa_translator_role: NssaTranslatorRole::Always,
        ..Default::default()
    }
}

/// `top`, translating for AREA1 and AREA2.
fn translator<V: OspfVersion>(mut top: Ospf<V>) -> Ospf<V> {
    for (ifindex, area_id) in [(8, AREA1), (9, AREA2)] {
        let area = top.areas.fetch(area_id);
        area.links.insert(ifindex);
        area.area_type = nssa();
    }
    top
}

fn v4(prefix: &str) -> Ipv4Net {
    prefix.parse().unwrap()
}

fn v6(prefix: &str) -> ipnet::Ipv6Net {
    prefix.parse().unwrap()
}

fn age(gone: bool) -> u16 {
    if gone { OSPF_MAX_AGE } else { 0 }
}

/// `from`'s Type-7 for `prefix` arrives in `area_id`, or its flush.
fn type7(
    top: &mut Ospf,
    area_id: Ipv4Addr,
    from: Ipv4Addr,
    prefix: Ipv4Net,
    e2: bool,
    metric: u32,
    gone: bool,
) {
    let mut header = OspfLsaHeader::new(OspfLsType::NssaAsExternal, prefix.network(), from);
    header.options = 0x08;
    header.ls_age = age(gone);
    let body = NssaAsExternalLsa {
        netmask: prefix.netmask(),
        ext_and_tos: if e2 { 0x80 } else { 0 },
        metric,
        forwarding_address: Ipv4Addr::UNSPECIFIED,
        external_route_tag: 0,
        tos_list: vec![],
    };
    let mut lsa = OspfLsa::from(header, OspfLsp::NssaAsExternal(body));
    lsa.update();
    let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
    let lsdb = &mut top.areas.fetch(area_id).lsdb;
    lsdb.install_lsa(lsa, &tx, Some(area_id), &tracing);
    top.nssa_translate_resync(area_id);
}

/// The OSPFv3 twin, under the Link State ID `id`.
#[allow(clippy::too_many_arguments)]
fn nssa_lsa(
    top: &mut Ospf<Ospfv3>,
    area_id: Ipv4Addr,
    from: Ipv4Addr,
    id: u32,
    prefix: ipnet::Ipv6Net,
    e2: bool,
    metric: u32,
    gone: bool,
) {
    let octets = usize::from(prefix.prefix_len().div_ceil(32)) * 4;
    let mut lsa = Ospfv3Lsa {
        h: Ospfv3LsaHeader {
            ls_age: age(gone),
            ls_type: OSPFV3_NSSA_LSA_TYPE,
            link_state_id: id,
            advertising_router: from,
            ls_seq_number: FIRST,
            ls_checksum: 0,
            length: 0,
        },
        body: Ospfv3LsBody::Nssa(Ospfv3AsExternalLsa {
            flags: if e2 { OSPFV3_AS_EXTERNAL_FLAG_E } else { 0 },
            metric,
            prefix_length: prefix.prefix_len(),
            prefix_options: Ospfv3PrefixOptions::new().with_p(true),
            referenced_ls_type: 0,
            address_prefix: prefix.network().octets()[..octets].to_vec(),
            forwarding_address: None,
            external_route_tag: None,
            referenced_link_state_id: None,
        }),
        raw: None,
    };
    lsa.update();
    let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
    let lsdb = &mut top.areas.fetch(area_id).lsdb;
    lsdb.install_lsa(lsa, &tx, Some(area_id), &tracing);
    top.nssa_translate_resync(area_id);
}

/// Metric and sequence number of the Type-5 this router has for `prefix`.
fn type5(top: &Ospf, prefix: Ipv4Net) -> Option<(u32, u32)> {
    let key: OspfLsaKey = v2_lsa_key(OspfLsType::AsExternal, prefix.network(), ME);
    let lsa = top.lsdb_as.tables.get(&key)?;
    let OspfLsp::AsExternal(ref body) = lsa.data.lsp else {
        return None;
    };
    (lsa.current_age() < OSPF_MAX_AGE && body.netmask == prefix.netmask())
        .then_some((body.metric, lsa.data.h.ls_seq_number))
}

/// The prefixes this router has an AS-External-LSA for, each with the
/// metric and sequence number.
fn externals(top: &Ospf<Ospfv3>) -> BTreeMap<ipnet::Ipv6Net, (u32, u32)> {
    let mut out = BTreeMap::new();
    for (_, lsa) in top.lsdb_as.iter_by_raw_type(OSPFV3_AS_EXTERNAL_LSA_TYPE) {
        let Ospfv3LsBody::AsExternal(ref body) = lsa.data.body else {
            continue;
        };
        if lsa.current_age() < OSPF_MAX_AGE {
            let prefix = ospfv3_prefix_to_ipv6net(body.prefix_length, &body.address_prefix);
            let held = out.insert(prefix.unwrap(), (body.metric, lsa.data.h.ls_seq_number));
            assert!(held.is_none(), "two LSAs for {prefix:?}");
        }
    }
    out
}

/// Two FRRs in an NSSA: each numbers its NSSA-LSAs 1, 2. Every prefix is
/// translated, once, and goes with its own NSSA-LSA. The prefixes of one
/// took the AS-External-LSAs of the other's, back and forth.
#[tokio::test(start_paused = true)]
async fn routers_that_number_alike_do_not_share_an_lsa() {
    let mut top = translator(v3_top());
    let all = [
        (LOW, 1, "2001:a1::/32"),
        (LOW, 2, "2001:b1::/32"),
        (HIGH, 1, "2001:a2::/32"),
        (HIGH, 2, "2001:b2::/32"),
    ];
    for (from, id, prefix) in all {
        nssa_lsa(&mut top, AREA1, from, id, v6(prefix), true, 20, false);
    }
    for _ in 0..3 {
        top.nssa_translate_resync(AREA1);
    }
    let want = all.map(|(_, _, prefix)| (v6(prefix), (20, FIRST)));
    assert_eq!(externals(&top), BTreeMap::from(want));

    nssa_lsa(&mut top, AREA1, LOW, 1, v6(all[0].2), true, 20, true);
    assert_eq!(
        externals(&top),
        BTreeMap::from_iter(want.into_iter().skip(1))
    );
}

/// Two routers of the NSSA with one prefix: the Type-5 is the preferred
/// one's, whichever came first; it stays as it is while nothing changes;
/// and the other's takes over when that one goes.
#[tokio::test(start_paused = true)]
async fn the_preferred_type7_is_translated() {
    // (type 2, metric) of LOW's and of HIGH's; HIGH's preferred?
    let cases = [
        ((true, 20), (true, 30), false),
        ((true, 30), (true, 20), true),
        ((true, 10), (false, 30), true),
        ((false, 30), (true, 10), false),
    ];
    let (p4, p6) = (v4("203.0.113.0/24"), v6("2001:db8:7::/64"));
    for (low, high, high_wins) in cases {
        let (best, other) = if high_wins { (high, low) } else { (low, high) };
        let winner = if high_wins { HIGH } else { LOW };
        for order in [[(LOW, low), (HIGH, high)], [(HIGH, high), (LOW, low)]] {
            let case = format!("{order:?}");

            let mut top = translator(v2_top());
            for (from, (e2, metric)) in order {
                type7(&mut top, AREA1, from, p4, e2, metric, false);
            }
            let held = type5(&top, p4);
            assert_eq!(held.map(|(m, _)| m), Some(best.1), "v2: {case}");
            top.nssa_translate_resync(AREA1);
            assert_eq!(type5(&top, p4), held, "v2: {case}, unchanged");
            type7(&mut top, AREA1, winner, p4, best.0, best.1, true);
            let left = type5(&top, p4).map(|(m, _)| m);
            assert_eq!(left, Some(other.1), "v2: {case}, the other's");

            let mut top = translator(v3_top());
            for (from, (e2, metric)) in order {
                // Not the same ID in both.
                let id = u32::from(from);
                nssa_lsa(&mut top, AREA1, from, id, p6, e2, metric, false);
            }
            let held = externals(&top);
            assert_eq!(held.get(&p6).map(|e| e.0), Some(best.1), "v3: {case}");
            top.nssa_translate_resync(AREA1);
            assert_eq!(externals(&top), held, "v3: {case}, unchanged");
            let id = u32::from(winner);
            nssa_lsa(&mut top, AREA1, winner, id, p6, best.0, best.1, true);
            let left = externals(&top).get(&p6).map(|e| e.0);
            assert_eq!(left, Some(other.1), "v3: {case}, the other's");
        }
    }
}

/// Equal in type and metric: the higher Router ID's.
#[test]
fn the_higher_router_id_breaks_a_tie() {
    assert!(nssa_preference(true, 20, HIGH) < nssa_preference(true, 20, LOW));
}

/// A prefix this router redistributes and an NSSA has too: the LSA says
/// what the `redistribute` row says, whatever the order, and is the
/// translation when the row is done with it.
#[tokio::test(start_paused = true)]
async fn a_redistributed_prefix_is_not_overwritten() {
    let (p4, p6) = (v4("203.0.113.0/24"), v6("2001:db8:7::/64"));
    let route4 = || {
        RouteBatch::V4(vec![RouteEntryV4 {
            prefix: p4,
            nexthop: Ipv4Addr::UNSPECIFIED,
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }])
    };
    let route6 = || {
        RouteBatch::V6(vec![RouteEntryV6 {
            prefix: p6,
            nexthop: Ipv6Addr::UNSPECIFIED,
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }])
    };
    let row = RedistEntry {
        metric: 70,
        ..Default::default()
    };
    for route_first in [true, false] {
        let mut top = translator(v2_top());
        top.redist.insert(RibType::Static, row);
        if route_first {
            top.route_redist_add(RibType::Static, route4());
        }
        type7(&mut top, AREA1, LOW, p4, true, 20, false);
        if !route_first {
            top.route_redist_add(RibType::Static, route4());
        }
        top.nssa_translate_resync(AREA1);
        let held = type5(&top, p4).map(|(m, _)| m);
        assert_eq!(held, Some(70), "v2: route first: {route_first}");
        top.route_redist_del(RibType::Static, route4());
        let held = type5(&top, p4).map(|(m, _)| m);
        assert_eq!(held, Some(20), "v2: the translation");

        let mut top = translator(v3_top());
        top.redist.insert(RibType::Static, row);
        if route_first {
            top.route_redist_add(RibType::Static, route6());
        }
        nssa_lsa(&mut top, AREA1, LOW, 1, p6, true, 20, false);
        if !route_first {
            top.route_redist_add(RibType::Static, route6());
        }
        top.nssa_translate_resync(AREA1);
        let held = externals(&top).get(&p6).map(|e| e.0);
        assert_eq!(held, Some(70), "v3: route first: {route_first}");
        top.route_redist_del(RibType::Static, route6());
        let held = externals(&top).get(&p6).map(|e| e.0);
        assert_eq!(held, Some(20), "v3: the translation");
    }
}

/// Two NSSAs with one prefix: it is announced until both are done.
#[tokio::test(start_paused = true)]
async fn another_nssa_keeps_the_translation() {
    let (p4, p6) = (v4("203.0.113.0/24"), v6("2001:db8:7::/64"));
    for (first, second) in [(AREA1, AREA2), (AREA2, AREA1)] {
        let mut top = translator(v2_top());
        type7(&mut top, first, LOW, p4, true, 20, false);
        type7(&mut top, second, HIGH, p4, true, 30, false);
        let held = type5(&top, p4);
        top.nssa_translate_resync_all();
        assert_eq!(type5(&top, p4), held, "v2: one of them has it");
        type7(&mut top, first, LOW, p4, true, 20, true);
        assert_eq!(type5(&top, p4).map(|(m, _)| m), Some(30), "v2");
        type7(&mut top, second, HIGH, p4, true, 30, true);
        assert_eq!(type5(&top, p4), None, "v2: gone");

        let mut top = translator(v3_top());
        nssa_lsa(&mut top, first, LOW, 1, p6, true, 20, false);
        nssa_lsa(&mut top, second, HIGH, 1, p6, true, 30, false);
        let held = externals(&top);
        top.nssa_translate_resync_all();
        assert_eq!(externals(&top), held, "v3: one of them has it");
        nssa_lsa(&mut top, first, LOW, 1, p6, true, 20, true);
        let left = externals(&top).get(&p6).map(|e| e.0);
        assert_eq!(left, Some(30), "v3");
        nssa_lsa(&mut top, second, HIGH, 1, p6, true, 30, true);
        assert_eq!(externals(&top), BTreeMap::new(), "v3: gone");
    }
}

/// Two NSSAs done with the same prefixes at once, as when this router is
/// no translator any more: each area is looked at a few times, not once
/// inside the other for each prefix, which ran out of stack.
#[tokio::test(start_paused = true)]
async fn nssas_done_with_many_prefixes_do_not_nest() {
    fn done_with_all<V: OspfVersion>(top: &mut Ospf<V>) {
        for area_id in [AREA1, AREA2] {
            let area = top.areas.get_mut(area_id).unwrap();
            let ids = (1..=50_000).map(Ipv4Addr::from);
            area.nssa_translated = ids.clone().map(Ipv4Net::from).collect();
            area.nssa_translated_v6 = ids.collect();
        }
    }
    let mut top = translator(v2_top());
    done_with_all(&mut top);
    top.nssa_translate_resync(AREA1);
    let left = [AREA1, AREA2].map(|id| top.areas.get(id).unwrap().nssa_translated.len());
    assert_eq!(left, [0, 0], "v2");

    let mut top = translator(v3_top());
    done_with_all(&mut top);
    top.nssa_translate_resync(AREA1);
    let left = [AREA1, AREA2].map(|id| top.areas.get(id).unwrap().nssa_translated_v6.len());
    assert_eq!(left, [0, 0], "v3");
}
