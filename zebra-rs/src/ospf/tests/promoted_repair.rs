//! `fast-reroute backup-as-primary` as the RIB is told of it: the repair
//! takes the primary slot of the `NexthopProtect`, and the shortest path
//! can still be told from it.

use super::*;
use crate::ospf::tilfa::{RepairBackupV3, RepairPathMplsV3};
use crate::rib::Label;

const LABELS: [Label; 2] = [Label::Explicit(16500), Label::Explicit(15003)];

/// The interfaces of the primary slot and of the shortest path. The route
/// has its shortest path over 7 and the repair over 8.
fn slots(entry: rib::entry::RibEntry) -> (Vec<u32>, Vec<u32>) {
    let rib::Nexthop::Protect(p) = entry.nexthop else {
        panic!("not protected: {:?}", entry.nexthop);
    };
    let links = |m: &rib::NexthopMember| m.iter_unis().filter_map(|u| u.ifindex()).collect();
    (links(&p.primary), links(p.shortest_path()))
}

#[test]
fn v2_marks_a_promoted_repair() {
    for (promoted, primary) in [(false, 7), (true, 8)] {
        let nhop = SpfNexthop {
            ifindex: 7,
            adjacency: false,
            router_id: None,
            backup: Some(RepairPathMpls {
                ifindex: 8,
                addr: "10.1.2.1".parse().unwrap(),
                labels: LABELS.to_vec(),
            }),
        };
        let route = SpfRoute {
            metric: 20,
            path_type: RouteType::IntraArea,
            nhops: BTreeMap::from([("10.1.1.1".parse().unwrap(), nhop)]),
            sid: Some(16101),
            prefix_sid: None,
            dest_vertex: None,
            backup_as_primary: promoted,
            no_php: false,
        };
        assert_eq!(slots(make_rib_entry(&route)), (vec![primary], vec![7]));
    }
}

#[test]
fn v3_marks_a_promoted_repair() {
    for (promoted, primary) in [(false, 7), (true, 8)] {
        let nhop = SpfNexthopV3 {
            ifindex: 7,
            adjacency: false,
            backup: Some(RepairBackupV3::Mpls(RepairPathMplsV3 {
                ifindex: 8,
                addr: "fe80::2".parse().unwrap(),
                labels: LABELS.to_vec(),
            })),
        };
        let route = SpfRouteV3 {
            metric: 20,
            path_type: RouteType::IntraArea,
            nhops: BTreeMap::from([("fe80::1".parse().unwrap(), nhop)]),
            sid: Some(16101),
            prefix_sid: None,
            dest_vertex: None,
            backup_as_primary: promoted,
            no_php: false,
        };
        assert_eq!(slots(make_rib6_entry(&route)), (vec![primary], vec![7]));
    }
}
