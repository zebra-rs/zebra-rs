//! RFC 10039 §6.1, rule 1: in a VRF, right after LOCAL_PREF, the route that
//! crossed the fewest domains is the best one.
use super::*;
use bgp_packet::{DPath, ParseBe};

type Table = LocalRibTable<Ipv4Net>;

/// A path a VRF imported, that crossed `domains` domains. Without any it has
/// no D-PATH.
fn imported(domains: u8, aspath: &str) -> BgpRib {
    let d_path = (domains > 0).then(|| {
        let mut value = vec![domains];
        value.extend([0, 0, 0x19, 0x64, 0, 1, 70].repeat(domains.into()));
        DPath::parse_be(&value).unwrap().1
    });
    let attr = BgpAttr {
        aspath: Some(aspath.parse().unwrap()),
        d_path,
        ..BgpAttr::new()
    };
    let mut rib = BgpRib::new(
        ORIGINATED_PEER,
        Ipv4Addr::new(10, 0, 0, 1),
        BgpRibType::Originated,
        0,
        0,
        &attr,
        None,
        None,
        false,
    );
    rib.vrf_imported = true;
    rib
}

/// A path of a CE of the VRF.
fn from_ce(aspath: &str) -> BgpRib {
    let mut rib = imported(0, aspath);
    rib.ident = 1;
    rib.typ = BgpRibType::EBGP;
    rib.vrf_imported = false;
    rib
}

/// `best` is, whatever the order they are compared in, and for `reason`.
fn prefers(best: &BgpRib, other: &BgpRib, reason: &str) {
    for (cand, incb, wins) in [(best, other, true), (other, best, false)] {
        let (better, why) = Table::is_better(cand, incb);
        assert_eq!((better, why.to_string().as_str()), (wins, reason));
    }
}

/// Example 2 of §6.2, and a route without a D-PATH, which has crossed none.
#[test]
fn the_fewest_domains_win_whatever_the_as_path() {
    let one = imported(1, "65536 65537");
    let two = imported(2, "65537");
    prefers(&one, &two, "D-PATH length");
    prefers(&imported(0, "65536 65537 65538"), &one, "D-PATH length");
    // With as many domains, the next steps decide.
    prefers(
        &imported(2, "65537"),
        &imported(2, "65536 65537"),
        "AS Path length",
    );
}

#[test]
fn weight_and_local_pref_come_first() {
    let near = imported(1, "65001");
    let mut far = imported(2, "65001");
    Arc::make_mut(&mut far.attr).local_pref = Some(LocalPref::new(200));
    prefers(&far, &near, "Local preference");
    let mut far = imported(2, "65001");
    far.weight = 1;
    prefers(&far, &near, "weight");
}

/// A CE's route has crossed no domain, and neither has one of the VRF's own.
#[test]
fn a_ce_route_counts_as_none() {
    let ce = from_ce("65101 65102 65103");
    prefers(&ce, &imported(1, "65001"), "D-PATH length");
    // Without a D-PATH on either side nothing changed.
    prefers(&imported(0, "65001"), &ce, "AS Path length");
    let mut own = imported(0, "");
    own.vrf_imported = false;
    prefers(&own, &imported(1, ""), "D-PATH length");
    prefers(&own, &ce, "self originated route");
}

/// The same paths in the VPN or EVPN table, where the length must not count.
#[test]
fn the_vpn_tables_do_not_compare_it() {
    let mut long_as_path = imported(1, "65536 65537");
    let mut long_d_path = imported(2, "65537");
    for rib in [&mut long_as_path, &mut long_d_path] {
        rib.vrf_imported = false;
        rib.typ = BgpRibType::EBGP;
    }
    prefers(&long_d_path, &long_as_path, "AS Path length");
}

#[test]
fn ecmp_needs_as_many_domains() {
    let eligible = |cand: &BgpRib, best: &BgpRib| {
        Table::multipath_eligible(cand, best, false, MedPolicy::default())
    };
    let best = imported(1, "65001");
    assert!(eligible(&imported(1, "65001"), &best));
    assert!(!eligible(&imported(2, "65001"), &best));
    assert!(!eligible(&best, &imported(0, "65001")));
}
