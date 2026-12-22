//! OSPFv2 LSAs for prefixes with one network address, 10.0.0.0/8 and
//! 10.0.0.0/16: each has its own (RFC 2328 Appendix E). They used to share
//! the one with that address as the Link State ID.

use super::super::area::{AreaType, AreaTypeKind, NssaTranslatorRole, RedistEntry};
use super::super::lsdb::{OSPF_MAX_AGE, v2_lsa_key};
use super::super::neigh::RestartingState;
use super::link_scope_tests::{ME, v2_top};
use super::*;
use crate::rib::{RibSubType, RibType, RouteBatch, RouteEntryV4};

const AREA1: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 1);
/// The sequence number of an LSA's first instance, and the second.
const FIRST: u32 = 0x8000_0001;
const SECOND: u32 = 0x8000_0002;

fn net(prefix: &str) -> Ipv4Net {
    prefix.parse().unwrap()
}

fn route(prefix: &str) -> RouteBatch {
    RouteBatch::V4(vec![RouteEntryV4 {
        prefix: net(prefix),
        nexthop: Ipv4Addr::UNSPECIFIED,
        subtype: RibSubType::Default,
        metric: 0,
        tag: 0,
        ifindex: 0,
    }])
}

/// An LSA of this router: the ID, the prefix, the metric and the sequence
/// number.
type Own<'a> = (&'a str, &'a str, u32, u32);

/// Our LSAs of `ls_type` in `lsdb` are `want`, by ID.
#[track_caller]
fn assert_own(lsdb: &super::super::lsdb::Lsdb<Ospfv2>, ls_type: OspfLsType, want: &[Own]) {
    let have: Vec<(String, String, u32, u32)> = lsdb
        .iter_by_type(ls_type)
        .filter(|((_, adv), lsa)| *adv == ME && lsa.current_age() < OSPF_MAX_AGE)
        .map(|((id, _), lsa)| {
            let metric = match lsa.data.lsp {
                OspfLsp::Summary(ref body) => body.metric,
                OspfLsp::AsExternal(ref body) => body.metric,
                OspfLsp::NssaAsExternal(ref body) => body.metric,
                _ => panic!("not one of a prefix"),
            };
            let prefix = described_prefix(&lsa.data).unwrap();
            let seq = lsa.data.h.ls_seq_number;
            (id.to_string(), prefix.to_string(), metric, seq)
        })
        .collect();
    let want: Vec<_> = want
        .iter()
        .map(|(id, prefix, metric, seq)| (id.to_string(), prefix.to_string(), *metric, *seq))
        .collect();
    assert_eq!(have, want);
}

#[track_caller]
fn assert_type5(top: &Ospf, want: &[Own]) {
    assert_own(&top.lsdb_as, OspfLsType::AsExternal, want);
}

fn row(metric: u32) -> RedistEntry {
    RedistEntry {
        metric,
        ..Default::default()
    }
}

/// A router that redistributes static routes.
fn redistributing(prefixes: &[&str]) -> Ospf {
    let mut top = v2_top();
    top.redist.insert(RibType::Static, row(30));
    for prefix in prefixes {
        top.route_redist_add(RibType::Static, route(prefix));
    }
    top
}

#[tokio::test(start_paused = true)]
async fn redistributed_prefixes_do_not_share_an_lsa() {
    let mut top = redistributing(&["10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24"]);
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, FIRST),
            ("10.0.0.255", "10.0.0.0/24", 30, FIRST),
            ("10.0.255.255", "10.0.0.0/16", 30, FIRST),
        ],
    );
    // One goes, the others stay as they are.
    top.route_redist_del(RibType::Static, route("10.0.0.0/16"));
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, FIRST),
            ("10.0.0.255", "10.0.0.0/24", 30, FIRST),
        ],
    );
    // Also with the network address free: FRR would keep the route to the
    // /8 if the LSA that had it became the one of the /24.
    top.route_redist_del(RibType::Static, route("10.0.0.0/8"));
    assert_type5(&top, &[("10.0.0.255", "10.0.0.0/24", 30, FIRST)]);
    top.route_redist_del(RibType::Static, route("10.0.0.0/24"));
    assert_type5(&top, &[]);
}

/// The less specific prefix comes second: the first gives up the ID, and
/// keeps an LSA.
#[tokio::test(start_paused = true)]
async fn a_less_specific_prefix_takes_the_id_over() {
    let mut top = redistributing(&["10.0.0.0/16"]);
    assert_type5(&top, &[("10.0.0.0", "10.0.0.0/16", 30, FIRST)]);
    top.route_redist_add(RibType::Static, route("10.0.0.0/8"));
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, SECOND),
            ("10.0.255.255", "10.0.0.0/16", 30, FIRST),
        ],
    );
}

/// A host route at the broadcast address of another prefix, and one that
/// leaves no ID for a prefix, until it goes.
#[tokio::test(start_paused = true)]
async fn a_host_route_keeps_its_address() {
    let mut top = redistributing(&["10.0.0.0/8", "10.0.0.0/16", "10.0.255.255/32"]);
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, FIRST),
            ("10.0.255.254", "10.0.0.0/16", 30, FIRST),
            ("10.0.255.255", "10.0.255.255/32", 30, SECOND),
        ],
    );
    top.route_redist_del(RibType::Static, route("10.0.255.255/32"));
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, FIRST),
            ("10.0.255.254", "10.0.0.0/16", 30, FIRST),
        ],
    );

    let mut top = redistributing(&["10.0.0.0/32", "10.0.0.1/32", "10.0.0.0/31"]);
    let hosts = [
        ("10.0.0.0", "10.0.0.0/32", 30, FIRST),
        ("10.0.0.1", "10.0.0.1/32", 30, FIRST),
    ];
    assert_type5(&top, &hosts);
    top.route_redist_del(RibType::Static, route("10.0.0.1/32"));
    let last = ("10.0.0.1", "10.0.0.0/31", 30, SECOND);
    assert_type5(&top, &[hosts[0], last]);
}

/// `top` as the border router of an NSSA, AREA1.
fn with_nssa(mut top: Ospf) -> Ospf {
    let area = top.areas.fetch(AREA1);
    area.links.insert(9);
    area.area_type = AreaType {
        kind: AreaTypeKind::Nssa,
        nssa_translator_role: NssaTranslatorRole::Always,
        ..Default::default()
    };
    top
}

/// OTHER's Type-7 for `prefix` under `id` arrives, or its flush.
fn type7(top: &mut Ospf, id: &str, prefix: &str, gone: bool) {
    let id = id.parse().unwrap();
    let mut header = OspfLsaHeader::new(OspfLsType::NssaAsExternal, id, OTHER);
    header.options = 0x08;
    header.ls_age = if gone { OSPF_MAX_AGE } else { 0 };
    let body = NssaAsExternalLsa {
        netmask: net(prefix).netmask(),
        ext_and_tos: 0x80,
        metric: 20,
        forwarding_address: Ipv4Addr::UNSPECIFIED,
        external_route_tag: 0,
        tos_list: vec![],
    };
    let mut lsa = OspfLsa::from(header, OspfLsp::NssaAsExternal(body));
    lsa.update();
    let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
    let lsdb = &mut top.areas.fetch(AREA1).lsdb;
    lsdb.install_lsa(lsa, &tx, Some(AREA1), &tracing);
    top.nssa_translate_resync(AREA1);
}

/// The translated prefixes and the redistributed ones share the IDs, and
/// the ID of the Type-7 is not that of the Type-5.
#[tokio::test(start_paused = true)]
async fn translated_and_redistributed_prefixes_do_not_share_an_lsa() {
    let mut top = with_nssa(redistributing(&["10.0.0.0/16"]));
    type7(&mut top, "10.255.255.255", "10.0.0.0/8", false);
    type7(&mut top, "10.0.0.0", "10.0.0.0/24", false);
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 20, SECOND),
            ("10.0.0.255", "10.0.0.0/24", 20, FIRST),
            ("10.0.255.255", "10.0.0.0/16", 30, FIRST),
        ],
    );
    type7(&mut top, "10.255.255.255", "10.0.0.0/8", true);
    assert_type5(
        &top,
        &[
            ("10.0.0.255", "10.0.0.0/24", 20, FIRST),
            ("10.0.255.255", "10.0.0.0/16", 30, FIRST),
        ],
    );
}

#[tokio::test(start_paused = true)]
async fn type7s_do_not_share_an_lsa() {
    let mut top = with_nssa(v2_top());
    top.areas.fetch(AREA1).redistribute.connected = Some(row(20));
    let assert_type7 = |top: &Ospf, want: &[Own]| {
        let lsdb = &top.areas.get(AREA1).unwrap().lsdb;
        assert_own(lsdb, OspfLsType::NssaAsExternal, want);
    };
    top.route_redist_add(RibType::Connected, route("10.0.0.0/16"));
    assert_type7(&top, &[("10.0.0.0", "10.0.0.0/16", 20, FIRST)]);
    top.route_redist_add(RibType::Connected, route("10.0.0.0/8"));
    let both = [
        ("10.0.0.0", "10.0.0.0/8", 20, SECOND),
        ("10.0.255.255", "10.0.0.0/16", 20, FIRST),
    ];
    assert_type7(&top, &both);
    // One of ours comes back from a neighbour, and one of long ago.
    for id in ["10.0.255.255", "10.0.0.255"] {
        let id: Ipv4Addr = id.parse().unwrap();
        let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
        let lsdb = &mut top.areas.fetch(AREA1).lsdb;
        let from = lsdb.lookup_by_id(OspfLsType::NssaAsExternal, Ipv4Addr::new(10, 0, 0, 0), ME);
        let mut lsa = from.unwrap().clone();
        lsa.h.ls_id = id;
        lsa.h.ls_seq_number = 0x8000_0010;
        lsa.update();
        lsdb.install_lsa(lsa, &tx, Some(AREA1), &tracing);
        top.process_self_originated_lsa(Some(AREA1), OspfLsType::NssaAsExternal, id, ME);
    }
    let again = ("10.0.255.255", "10.0.0.0/16", 20, 0x8000_0011);
    assert_type7(&top, &[both[0], again]);
    top.route_redist_del(RibType::Connected, route("10.0.0.0/8"));
    assert_type7(&top, &[again]);
}

/// The border router's summaries, over several SPF runs. The two prefixes
/// used to overwrite each other in every one of them.
#[tokio::test(start_paused = true)]
async fn summaries_do_not_share_an_lsa() {
    let mut top = v2_top();
    let sync = |top: &mut Ospf, prefixes: &[(&str, u32)]| {
        let desired = prefixes.iter().map(|(p, metric)| (net(p), *metric));
        top.abr_summary_sync_area(AREA0, &desired.collect());
    };
    let assert_type3 = |top: &Ospf, want: &[Own]| {
        let lsdb = &top.areas.get(AREA0).unwrap().lsdb;
        assert_own(lsdb, OspfLsType::Summary, want);
    };
    sync(&mut top, &[("10.0.0.0/16", 10)]);
    for _ in 0..3 {
        sync(&mut top, &[("10.0.0.0/8", 20), ("10.0.0.0/16", 10)]);
        assert_type3(
            &top,
            &[
                ("10.0.0.0", "10.0.0.0/8", 20, SECOND),
                ("10.0.255.255", "10.0.0.0/16", 10, FIRST),
            ],
        );
    }
    sync(&mut top, &[("10.0.0.0/16", 10)]);
    assert_type3(&top, &[("10.0.255.255", "10.0.0.0/16", 10, FIRST)]);
}

/// Our AS-External LSA `id` for `prefix`, from before a restart, comes from
/// a neighbour.
fn from_before(top: &mut Ospf, id: &str, prefix: &str, seq: u32) -> Ipv4Addr {
    let id = id.parse().unwrap();
    let body = AsExternalLsa {
        netmask: net(prefix).netmask(),
        ext_and_resvd: 0x80,
        metric: 30,
        forwarding_address: Ipv4Addr::UNSPECIFIED,
        external_route_tag: 0,
        tos_list: vec![],
    };
    let mut lsa = top.as_external_lsa(id, body);
    lsa.h.ls_seq_number = seq;
    lsa.update();
    let (tx, tracing) = (top.tx.clone(), top.tracing.clone());
    top.lsdb_as.install_lsa(lsa, &tx, None, &tracing);
    id
}

/// RFC 2328 §13.4: one of ours comes back. The ID says which it is, the
/// mask may be that of a prefix that had the ID before.
#[tokio::test(start_paused = true)]
async fn an_lsa_received_back_is_the_one_with_its_id() {
    let mut top = redistributing(&["10.0.0.0/8", "10.0.0.0/16"]);
    for (id, prefix) in [("10.0.0.0", "10.0.0.0/16"), ("10.0.0.255", "10.0.0.0/24")] {
        let id = from_before(&mut top, id, prefix, 0x8000_0010);
        top.process_self_originated_lsa(None, OspfLsType::AsExternal, id, ME);
    }
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, 0x8000_0011),
            ("10.0.255.255", "10.0.0.0/16", 30, FIRST),
        ],
    );
}

/// A graceful restart (RFC 3623): each prefix has the ID it had, also when
/// the sources come back in another order, and one that is not
/// redistributed any more is flushed.
#[tokio::test(start_paused = true)]
async fn a_restart_changes_no_id() {
    let mut top = v2_top();
    top.redist.insert(RibType::Connected, row(30));
    top.redist.insert(RibType::Static, row(30));
    for (id, prefix) in [
        ("10.0.0.0", "10.0.0.0/8"),
        ("10.0.255.255", "10.0.0.0/16"),
        ("10.0.0.255", "10.0.0.0/24"),
    ] {
        let id = from_before(&mut top, id, prefix, 0x8000_0010);
        top.hold_relearned(None, v2_lsa_key(OspfLsType::AsExternal, id, ME));
    }
    top.restarting = Some(RestartingState {
        grace_period: 120,
        reason: ospf_packet::GraceRestartReason::SoftwareRestart,
        entered_at: tokio::time::Instant::now(),
        abort_timer: None,
        expected_full_count: 0,
        current_full_count: 0,
        adjacencies: Default::default(),
    });
    // The /16 first: connected routes come before static ones.
    top.route_redist_add(RibType::Connected, route("10.0.0.0/16"));
    top.route_redist_add(RibType::Static, route("10.0.0.0/8"));
    top.gr_restart_abort();
    assert_type5(
        &top,
        &[
            ("10.0.0.0", "10.0.0.0/8", 30, 0x8000_0011),
            ("10.0.255.255", "10.0.0.0/16", 30, 0x8000_0011),
        ],
    );
}
