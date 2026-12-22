//! `redistribute dhcp`: a source like the others, whose routes another
//! source takes over in an ordinary case. A leased default route has
//! distance 210, so any other default wins.

use super::super::area::RedistEntry;
use super::super::lsdb::{OSPF_MAX_AGE, v2_lsa_key};
use super::link_scope_tests::{ME, v2_top, v3_top};
use super::*;
use crate::rib::{RibSubType, RibType, RouteBatch, RouteEntryV4, RouteEntryV6};
use std::net::Ipv6Addr;

const DHCP: u32 = 20;
const STATIC: u32 = 40;

fn rows() -> [(RibType, RedistEntry); 2] {
    [(RibType::Dhcp, DHCP), (RibType::Static, STATIC)].map(|(rtype, metric)| {
        let entry = RedistEntry {
            metric,
            ..Default::default()
        };
        (rtype, entry)
    })
}

/// The sources that can have a route-map, each watched under an ident of
/// its own. 0 is that of a source left out of `redist_rtype_ident`.
#[test]
fn every_source_has_an_ident_of_its_own() {
    let idents: BTreeSet<usize> = [
        RibType::Connected,
        RibType::Static,
        RibType::Kernel,
        RibType::Dhcp,
        RibType::Isis,
        RibType::Bgp,
    ]
    .map(redist_rtype_ident)
    .into();
    assert_eq!(idents.len(), 6);
    assert!(!idents.contains(&0));
}

/// The RIB adds the new source's route, then takes the old one's back. The
/// LSA stays, with the metric of the source that has the route.
#[tokio::test(start_paused = true)]
async fn a_leased_default_gives_way_and_comes_back_v2() {
    let default = Ipv4Net::default();
    let route = || {
        RouteBatch::V4(vec![RouteEntryV4 {
            prefix: default,
            nexthop: Ipv4Addr::UNSPECIFIED,
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }])
    };
    let mut top = v2_top();
    top.redist.extend(rows());
    let metric = |top: &Ospf| {
        let key = v2_lsa_key(OspfLsType::AsExternal, default.network(), ME);
        let lsa = top.lsdb_as.tables.get(&key)?;
        let OspfLsp::AsExternal(ref body) = lsa.data.lsp else {
            panic!("not a Type-5");
        };
        (lsa.current_age() < OSPF_MAX_AGE).then_some(body.metric)
    };

    top.route_redist_add(RibType::Dhcp, route());
    assert_eq!(metric(&top), Some(DHCP));
    top.route_redist_add(RibType::Static, route());
    top.route_redist_del(RibType::Dhcp, route());
    assert_eq!(metric(&top), Some(STATIC));
    top.route_redist_add(RibType::Dhcp, route());
    top.route_redist_del(RibType::Static, route());
    assert_eq!(metric(&top), Some(DHCP));
    top.route_redist_del(RibType::Dhcp, route());
    assert_eq!(metric(&top), None);
}

/// OSPFv3 the same, with a delegated prefix.
#[tokio::test(start_paused = true)]
async fn a_delegated_prefix_gives_way_and_comes_back_v3() {
    let prefix: ipnet::Ipv6Net = "2001:db8:100::/56".parse().unwrap();
    let route = || {
        RouteBatch::V6(vec![RouteEntryV6 {
            prefix,
            nexthop: Ipv6Addr::UNSPECIFIED,
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }])
    };
    let mut top = v3_top();
    top.redist.extend(rows());
    let metric = |top: &Ospf<Ospfv3>| {
        let ls_type = ospf_packet::OSPFV3_AS_EXTERNAL_LSA_TYPE;
        let lsa = top
            .lsdb_as
            .tables
            .get(&(ls_type, nssa_v3_ls_id(&prefix), ME))?;
        let ospf_packet::Ospfv3LsBody::AsExternal(ref body) = lsa.data.body else {
            panic!("not an AS-External");
        };
        (lsa.current_age() < OSPF_MAX_AGE).then_some(body.metric)
    };

    top.route_redist_add(RibType::Dhcp, route());
    assert_eq!(metric(&top), Some(DHCP));
    top.route_redist_add(RibType::Static, route());
    top.route_redist_del(RibType::Dhcp, route());
    assert_eq!(metric(&top), Some(STATIC));
    top.route_redist_add(RibType::Dhcp, route());
    top.route_redist_del(RibType::Static, route());
    assert_eq!(metric(&top), Some(DHCP));
    top.route_redist_del(RibType::Dhcp, route());
    assert_eq!(metric(&top), None);
}
