//! `redistribute dhcp`: a source like the others, whose routes another
//! source takes over in an ordinary case. A leased default route has
//! distance 210, so any other default wins.

use std::collections::VecDeque;

use isis_packet::IsisTlv;

use super::*;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::lsp::lsp_generate;
use crate::rib::{RibSubType, RibType, RouteBatch, RouteEntryV4, RouteEntryV6};

const DEFAULT: &str = "0.0.0.0/0";
const DELEGATED: &str = "2001:db8:100::/56";

/// The default route of a lease and a delegated prefix.
fn routes() -> [RouteBatch; 2] {
    [
        RouteBatch::V4(vec![RouteEntryV4 {
            prefix: DEFAULT.parse().unwrap(),
            nexthop: "192.0.2.1".parse().unwrap(),
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }]),
        RouteBatch::V6(vec![RouteEntryV6 {
            prefix: DELEGATED.parse().unwrap(),
            nexthop: std::net::Ipv6Addr::UNSPECIFIED,
            subtype: RibSubType::Default,
            metric: 0,
            tag: 0,
            ifindex: 0,
        }]),
    ]
}

fn args(words: &[&str]) -> Args {
    Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>())
}

/// The prefixes in our level-2 LSP, with their metrics.
fn listed(isis: &mut Isis) -> Vec<(String, u32)> {
    let mut listed = vec![];
    for lsp in lsp_generate(&mut isis.top(), Level::L2, None).iter() {
        for tlv in lsp.tlvs.iter() {
            match tlv {
                IsisTlv::ExtIpReach(t) => {
                    listed.extend(t.entries.iter().map(|e| (e.prefix.to_string(), e.metric)))
                }
                IsisTlv::Ipv6Reach(t) => {
                    listed.extend(t.entries.iter().map(|e| (e.prefix.to_string(), e.metric)))
                }
                _ => {}
            }
        }
    }
    listed
}

fn add(isis: &mut Isis, rtype: RibType) {
    for batch in routes() {
        isis.route_redist_add(rtype, batch);
    }
}

fn del(isis: &mut Isis, rtype: RibType) {
    for batch in routes() {
        isis.route_redist_del(rtype, batch);
    }
}

/// The RIB adds the new source's route, then takes the old one's back. The
/// prefix stays, with the metric of the source that has it.
#[tokio::test]
async fn a_leased_route_gives_way_and_comes_back() {
    let mut isis = fresh_isis();
    for afi in ["ipv4", "ipv6"] {
        config_redistribute_dhcp(&mut isis, args(&[afi]), ConfigOp::Set).unwrap();
        config_redistribute_dhcp_metric(&mut isis, args(&[afi, "20"]), ConfigOp::Set).unwrap();
        config_redistribute_static(&mut isis, args(&[afi]), ConfigOp::Set).unwrap();
        config_redistribute_static_metric(&mut isis, args(&[afi, "40"]), ConfigOp::Set).unwrap();
    }
    let both = |metric| {
        vec![
            (DEFAULT.to_string(), metric),
            (DELEGATED.to_string(), metric),
        ]
    };

    add(&mut isis, RibType::Dhcp);
    assert_eq!(listed(&mut isis), both(20));
    add(&mut isis, RibType::Static);
    del(&mut isis, RibType::Dhcp);
    assert_eq!(listed(&mut isis), both(40));
    add(&mut isis, RibType::Dhcp);
    del(&mut isis, RibType::Static);
    assert_eq!(listed(&mut isis), both(20));

    // Without the source its routes are gone, and forgotten.
    for afi in ["ipv4", "ipv6"] {
        config_redistribute_dhcp(&mut isis, args(&[afi]), ConfigOp::Delete).unwrap();
    }
    assert_eq!(listed(&mut isis), []);
    assert!(isis.redist_v4.is_empty() && isis.redist_v6.is_empty());
}
