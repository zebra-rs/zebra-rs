use super::*;
use crate::bgp::route::{BgpRibType, LocalRib};
use crate::bgp::shard::BgpShard;

fn path(id: u32) -> BgpRib {
    BgpRib::new(
        1,
        "192.0.2.1".parse().unwrap(),
        BgpRibType::EBGP,
        id,
        0,
        &BgpAttr::default(),
        None,
        None,
        false,
    )
}

fn imet(tag: u32) -> EvpnPrefix {
    EvpnPrefix::InclusiveMulticast {
        eth_tag: tag,
        orig: "192.0.2.2".parse().unwrap(),
    }
}

#[test]
fn rd_churn_leaves_no_empty_tables() {
    let mut adj = ShardAdjIn::default();
    let mut main = MainAdjIn::default();
    let mut local = LocalRib::default();
    let mut shard = BgpShard::default();
    let v4 = "10.0.0.0/24".parse().unwrap();
    let v6 = "2001:db8::/48".parse().unwrap();
    let evpn = imet(0);
    let mup = MupPrefix::Isd {
        prefix: "10.0.0.0/8".parse().unwrap(),
    };
    for i in 1..=256 {
        let rd = format!("65000:{i}").parse().unwrap();
        // Alternate unknown withdrawals and withdrawals of the last route.
        let known = i % 2 == 0;
        if known {
            adj.add(Some(rd), v4, path(0));
            adj.add_v6vpn(rd, v6, path(0));
            main.add_evpn(rd, evpn.clone(), path(0));
            main.add_mup(rd, mup.clone(), path(0));
            shard.update(Some(rd), v4, path(0));
            shard.update_v6vpn(rd, v6, path(0));
            local.update_evpn(rd, evpn.clone(), path(0));
            local.update_mup(rd, mup.clone(), path(0));
        }
        assert_eq!(adj.remove(Some(rd), v4, 0).is_some(), known);
        assert_eq!(adj.remove_v6vpn(rd, v6, 0).is_some(), known);
        assert_eq!(main.remove_evpn(rd, &evpn, 0).is_some(), known);
        assert_eq!(main.remove_mup(rd, &mup, 0).is_some(), known);
        assert_eq!(shard.remove(Some(rd), v4, 0, 1).len(), usize::from(known));
        assert_eq!(shard.remove_v6vpn(rd, v6, 0, 1).len(), usize::from(known));
        assert_eq!(local.remove_evpn(rd, &evpn, 0, 1).len(), usize::from(known));
        assert_eq!(local.remove_mup(rd, &mup, 0, 1).len(), usize::from(known));
        shard.select_best_path_vpn(&rd, v4);
        shard.select_best_path_vpn_v6(&rd, v6);
        local.select_best_path_evpn(&rd, &evpn);
        local.select_best_path_mup(&rd, &mup);
    }
    assert!(adj.v4vpn.is_empty() && adj.v6vpn.is_empty());
    assert!(main.evpn.is_empty() && main.mup.is_empty());
    assert!(shard.v4vpn.is_empty() && shard.v6vpn.is_empty());
    assert!(local.evpn.is_empty() && local.mup.is_empty());
}

#[test]
fn withdraw_preserves_other_paths_and_prefixes() {
    let rd = "65000:1".parse().unwrap();
    let mut main = MainAdjIn::default();
    let mut local = LocalRib::default();
    for (tag, id) in [(0, 1), (0, 2), (1, 1)] {
        main.add_evpn(rd, imet(tag), path(id));
        local.update_evpn(rd, imet(tag), path(id));
    }
    assert!(local.remove_evpn(rd, &imet(9), 1, 1).is_empty());
    assert_eq!(local.evpn[&rd].cands.len(), 2);
    for id in [1, 2] {
        assert!(main.remove_evpn(rd, &imet(0), id).is_some());
        assert_eq!(local.remove_evpn(rd, &imet(0), id, 1).len(), 1);
        local.select_best_path_evpn(&rd, &imet(0));
        assert_eq!(main.evpn[&rd].0.len(), 3 - id as usize);
        assert_eq!(local.evpn[&rd].selected.len(), 3 - id as usize);
    }
    assert!(local.evpn[&rd].selected.contains_key(&imet(1)));
}

#[test]
fn final_vpn_withdrawal_reaches_both_bmp_journals_before_cleanup() {
    use crate::bgp::bmp::BmpFamily::VpnV4;
    use crate::bgp::bmp::tables::{candidate_changes, selected_changes, watch};

    let mut shard = BgpShard::default();
    let rd = "65000:1".parse().unwrap();
    let prefix = "10.0.0.0/24".parse().unwrap();
    watch(&mut shard, VpnV4, true, true);
    shard.update(Some(rd), prefix, path(0));
    selected_changes(&mut shard, VpnV4, false, |_, _| {});
    candidate_changes(&mut shard, VpnV4, false, |_, _, _, _| {});

    shard.remove(Some(rd), prefix, 0, 1);
    shard.select_best_path_vpn(&rd, prefix);
    let mut withdrawals = Vec::new();
    selected_changes(&mut shard, VpnV4, true, |key, row| {
        assert!(row.is_none());
        withdrawals.push(key);
    });
    assert!(shard.v4vpn.contains_key(&rd));
    candidate_changes(&mut shard, VpnV4, true, |key, ident, id, row| {
        assert_eq!((ident, id), (1, 0));
        assert!(row.is_none());
        withdrawals.push(key);
    });
    assert_eq!(withdrawals.len(), 2);
    assert_eq!(withdrawals[0], withdrawals[1]);
    assert!(shard.v4vpn.is_empty());
}
