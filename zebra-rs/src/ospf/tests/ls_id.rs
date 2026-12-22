//! RFC 2328 Appendix E: one Link State ID for each prefix.

use std::collections::BTreeSet;

use super::*;

fn net(prefix: &str) -> Ipv4Net {
    prefix.parse().unwrap()
}

fn set(prefixes: &[&str]) -> LsIds {
    LsIds::assign([], prefixes.iter().map(|p| net(p)))
}

/// The ID of each of `prefixes`, `-` for one left out.
fn ids(prefixes: &[&str]) -> Vec<String> {
    let set = set(prefixes);
    let id = |p: &&str| set.get(net(p)).map_or("-".into(), |id| id.to_string());
    prefixes.iter().map(id).collect()
}

#[test]
fn the_least_specific_has_the_network_address() {
    // The example of Appendix E.
    assert_eq!(
        ids(&["10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24"]),
        ["10.0.0.0", "10.0.255.255", "10.0.0.255"]
    );
    assert_eq!(
        ids(&["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"]),
        ["0.0.0.0", "127.255.255.255", "128.0.0.0"]
    );
    // Not the same network address: nothing to tell apart.
    assert_eq!(
        ids(&["10.0.0.0/8", "10.1.0.0/16", "10.255.0.0/16"]),
        ["10.0.0.0", "10.1.0.0", "10.255.0.0"]
    );
}

#[test]
fn a_host_route_has_its_own_address() {
    assert_eq!(
        ids(&["10.0.0.0/8", "10.0.0.0/32"]),
        ["10.255.255.255", "10.0.0.0"]
    );
    // FRR gives the /16 the ID of the host route here.
    assert_eq!(
        ids(&["10.5.0.0/16", "10.5.255.255/32"]),
        ["10.5.0.0", "10.5.255.255"]
    );
    assert_eq!(
        ids(&["10.0.0.0/8", "10.0.0.0/16", "10.0.255.255/32"]),
        ["10.0.0.0", "10.0.255.254", "10.0.255.255"]
    );
    // Two addresses, three prefixes.
    assert_eq!(
        ids(&["10.0.0.0/31", "10.0.0.0/32", "10.0.0.1/32"]),
        ["-", "10.0.0.0", "10.0.0.1"]
    );
}

/// The rules for any set: an ID is an address of its prefix and nobody
/// else's, a host route has its own, and a prefix left out is covered by
/// the others.
#[track_caller]
fn check(set: &LsIds) {
    let mut seen = BTreeSet::new();
    for (prefix, id) in &set.ids {
        let Some(id) = *id else {
            let others = || set.ids.keys().filter(|p| *p != prefix);
            for host in prefix.subnets(32).unwrap() {
                assert!(others().any(|p| p.contains(&host)), "{set:?}: {prefix}");
            }
            continue;
        };
        assert!(prefix.contains(&id), "{set:?}");
        assert!(seen.insert(id), "{set:?}: {id} twice");
        assert_eq!(set.holder(id), Some(*prefix), "{set:?}");
    }
    let held = set.iter().map(|(prefix, id)| (id, prefix)).collect();
    assert_eq!(set.holders, held);
    let mut hosts = set.ids.iter().filter(|(p, _)| p.prefix_len() == 32);
    assert!(hosts.all(|(p, id)| *id == Some(p.network())), "{set:?}");
}

/// Every set of the 15 prefixes in a /29.
#[test]
fn no_two_prefixes_share_an_id() {
    let block = net("10.0.0.0/29");
    let all: Vec<Ipv4Net> = (29..=32).flat_map(|l| block.subnets(l).unwrap()).collect();
    assert_eq!(all.len(), 15);
    for bits in 0u32..1 << all.len() {
        let has = |i: &usize| bits & (1 << i) != 0;
        let set = LsIds::assign([], (0..all.len()).filter(has).map(|i| all[i]));
        check(&set);
        // The network address is used where there is one to use it.
        for prefix in set.ids.keys() {
            assert!(set.holder(prefix.network()).is_some(), "{set:?}: {prefix}");
        }
    }
}

/// Prefixes come and go: the rules hold all the time, and no ID changes
/// but the one that `insert` or `remove` says.
#[test]
fn prefixes_come_and_go() {
    let mut seed = 1u32;
    let mut random = |below: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) % below
    };
    let (mut taken_over, mut let_in) = (0, 0);
    let mut live = LsIds::default();
    for _ in 0..20_000 {
        let len = 27 + random(6) as u8;
        let prefix = around(Ipv4Addr::from(0x0a00_0000 | random(32)), len);
        let mut expect = live.ids.clone();
        if live.ids.contains_key(&prefix) {
            let (id, left_out) = live.remove(prefix);
            assert_eq!(expect.remove(&prefix), Some(id));
            if let Some(other) = left_out {
                assert_eq!(expect.insert(other, id), Some(None), "{other}");
                let_in += 1;
            }
        } else {
            let moved = live.insert(prefix);
            expect.insert(prefix, live.ids[&prefix]);
            if let Some((other, id)) = moved {
                let had = expect.insert(other, id);
                assert_eq!(
                    had,
                    Some(live.get(prefix)),
                    "{prefix} has the ID of {other}"
                );
                taken_over += 1;
            }
        }
        assert_eq!(live.ids, expect);
        check(&live);
        // From a database with these LSAs. A prefix left out may get an ID
        // that way, which settles at once: the third time changes nothing.
        let assign = |from: &LsIds| {
            let current = from.iter().map(|(prefix, id)| (id, prefix));
            LsIds::assign(current, from.ids.keys().copied())
        };
        let again = assign(&live);
        check(&again);
        assert_eq!(assign(&again).ids, again.ids);
        if live.ids.values().all(Option::is_some) {
            assert_eq!(again.ids, live.ids);
        }
    }
    assert!(taken_over > 100 && let_in > 100, "{taken_over}, {let_in}");
}

/// Any number of host routes at the end of a prefix, from the top down or
/// up to it: it has an ID as long as one address is free.
#[test]
fn host_routes_do_not_crowd_a_prefix_out() {
    let wide = net("10.0.0.0/16");
    let hosts = || wide.subnets(32).unwrap().skip(1);
    let first = hosts().next().unwrap();
    for down in [true, false] {
        let mut set = set(&["10.0.0.0/8", "10.0.0.0/16"]);
        let mut hosts: Vec<Ipv4Net> = hosts().skip(1).collect();
        if down {
            hosts.reverse();
        }
        for host in hosts {
            set.insert(host);
            assert!(set.get(wide).is_some(), "{host}");
        }
        assert_eq!(set.get(wide), Some(first.network()));
        // The last address: all of the prefix is in host routes and the /8.
        assert_eq!(set.insert(first), Some((wide, None)));
        assert_eq!(set.remove(first), (Some(first.network()), Some(wide)));
    }
}

#[test]
fn a_prefix_keeps_its_id_when_another_goes() {
    let mut set = set(&["10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24"]);
    let id = |last: [u8; 4]| Some(Ipv4Addr::from(last));
    assert_eq!(set.remove(net("10.0.0.0/8")), (id([10, 0, 0, 0]), None));
    assert_eq!(set.get(net("10.0.0.0/16")), id([10, 0, 255, 255]));
    // The network address is for the next that comes.
    assert_eq!(set.insert(net("10.0.0.0/12")), None);
    assert_eq!(set.get(net("10.0.0.0/12")), id([10, 0, 0, 0]));
    // And taken over by a less specific one.
    let moved = Some((net("10.0.0.0/12"), id([10, 15, 255, 255])));
    assert_eq!(set.insert(net("10.0.0.0/8")), moved);
}

#[test]
fn the_prefix_of_an_lsa_has_no_host_bits() {
    let header = ospf_packet::OspfLsaHeader::new(
        ospf_packet::OspfLsType::Summary,
        Ipv4Addr::new(10, 0, 255, 255),
        Ipv4Addr::new(1, 1, 1, 1),
    );
    let body = ospf_packet::SummaryLsa {
        netmask: Ipv4Addr::new(255, 255, 0, 0),
        tos: 0,
        metric: 1,
        tos_routes: vec![],
    };
    let lsa = OspfLsa::from(header, OspfLsp::Summary(body));
    assert_eq!(described_prefix(&lsa), Some(net("10.0.0.0/16")));
}
