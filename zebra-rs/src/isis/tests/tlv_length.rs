use std::collections::{BTreeSet, VecDeque};
use std::net::Ipv6Addr;

use super::*;
use crate::config::{Args, ConfigOp};
use crate::isis::Isis;
use crate::isis::egress_protection::MirrorProtect;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::link::{DisStatus, IsisLink, LinkConfig, LinkState, LinkTimer, NetworkType};
use crate::isis::neigh::Neighbor;

fn router(n: u8) -> IsisSysId {
    IsisSysId {
        id: [0, 0, 0, 0, 1, n],
    }
}

fn locator(prefix: &str) -> Locator {
    Locator {
        prefix: Some(prefix.parse().unwrap()),
        ..Default::default()
    }
}

/// This router on SRv6 and in MT 2, as the DIS of a LAN with `neighbors`
/// more routers, with an End.X SID for each of them.
fn on_a_lan(neighbors: u8) -> (Isis, IsisNeighborId) {
    let mut isis = fresh_isis();
    let base = locator("2001:db8:1::/48");
    isis.config.sr_srv6_enabled = true;
    isis.sr_end_sid = base.node_sid_addr();
    isis.sr_locator = Some(base);
    isis.config.mt_enabled = true;
    isis.config.mt_topologies.insert(MtId::Ipv6Unicast);

    let lan = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 1);
    let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
    Box::leak(Box::new(prx));
    let mut link = IsisLink {
        ifindex: 7,
        ptx,
        _read_task: crate::context::Task::spawn(async {}),
        flags: netlink_packet_route::link::LinkFlags::empty(),
        circuit_id: 1,
        config: LinkConfig::default(),
        state: LinkState::default(),
        timer: LinkTimer::default(),
    };
    link.state.set_level(IsLevel::L1L2);
    link.config.enable.v6 = true;
    *link.state.adj.get_mut(&Level::L2) = Some((lan, None));
    *link.state.dis_status.get_mut(&Level::L2) = DisStatus::Myself;
    for n in 1..=neighbors {
        let mut nbr = Neighbor::new(isis.tx.clone(), 7, NetworkType::Lan, router(n), None);
        nbr.state = NfsmState::Up;
        nbr.endx_sid = Some((n.into(), end_x(n)));
        link.state.nbrs.get_mut(&Level::L2).insert(router(n), nbr);
    }
    isis.links.insert(7, link);
    (isis, lan)
}

fn end_x(n: u8) -> Ipv6Addr {
    format!("2001:db8:1:{n:x}::").parse().unwrap()
}

/// The TLVs of `lsps` as a router that receives them reads them.
fn as_received(lsps: Vec<IsisLsp>) -> Vec<IsisTlv> {
    let mut sent = BytesMut::new();
    for tlv in lsps.iter().flat_map(|lsp| &lsp.tlvs) {
        assert!(tlv.wire_len() <= TLV_WIRE_MAX, "{tlv}");
        tlv.emit(&mut sent);
    }
    let (rest, received) = IsisTlv::parse_tlvs(&sent).expect("a list of TLVs");
    assert!(rest.is_empty());
    let mut again = BytesMut::new();
    received.iter().for_each(|tlv| tlv.emit(&mut again));
    assert_eq!(again, sent);
    received
}

/// On a LAN the one IS Reach entry of the link has an End.X SID for every
/// router there. Those of seven are more than a TLV holds: the entry was
/// cut off, and the routers that received it read no link to the LAN.
#[tokio::test]
async fn every_end_x_sid_of_a_large_lan_is_received() {
    for neighbors in [1, 6, 7, 8, 40] {
        let (mut isis, lan) = on_a_lan(neighbors);
        let tlvs = as_received(lsp_generate(&mut isis.top(), Level::L2, None));
        for mtid in [0, 2] {
            let entries: Vec<&IsisTlvExtIsReachEntry> = tlvs
                .iter()
                .flat_map(|tlv| match tlv {
                    IsisTlv::ExtIsReach(t) if mtid == 0 => t.entries.iter(),
                    IsisTlv::MtIsReach(t) if mtid == 2 => t.entries.iter(),
                    _ => [].iter(),
                })
                .collect();
            assert!(entries.iter().all(|e| e.neighbor_id == lan));
            assert!(entries.iter().all(|e| e.metric == entries[0].metric));
            assert_eq!(entries.len(), usize::from(neighbors).div_ceil(6));
            let sids: BTreeSet<(IsisSysId, Ipv6Addr)> = entries
                .iter()
                .flat_map(|e| &e.subs)
                .filter_map(|sub| match sub {
                    neigh::IsisSubTlv::Srv6LanEndXSid(x) => Some((x.system_id, x.sid)),
                    _ => None,
                })
                .collect();
            let want = (1..=neighbors).map(|n| (router(n), end_x(n))).collect();
            assert_eq!(sids, want, "MT {mtid}");
        }
    }
}

/// The DIS lists every router of the LAN in the pseudonode LSP. A TLV
/// holds 23.
#[tokio::test]
async fn every_member_of_a_large_lan_is_received() {
    let (mut isis, _) = on_a_lan(40);
    let lsps = dis_generate(&mut isis.top(), Level::L2, 7, None);
    let members: Vec<IsisNeighborId> = as_received(lsps)
        .iter()
        .flat_map(|tlv| match tlv {
            IsisTlv::ExtIsReach(t) => t.entries.iter(),
            _ => [].iter(),
        })
        .map(|entry| entry.neighbor_id)
        .collect();
    let mut want = vec![IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 0)];
    want.extend((1..=40).map(|n| IsisNeighborId::from_sys_id(&router(n), 0)));
    assert_eq!(members, want);
}

/// A router reads each entry as a link. One without the link's attributes
/// would be a link that a Flexible Algorithm excluding them still takes.
#[test]
fn every_entry_of_a_split_link_has_the_attributes_of_the_link() {
    let group = neigh::IsisSubTlv::AdminGroup(neigh::IsisSubAdminGroup { group: 4 });
    let sid = |n| {
        neigh::IsisSubTlv::Srv6LanEndXSid(IsisSubSrv6LanEndXSid {
            system_id: router(n),
            flags: 0,
            algo: Algo::Spf,
            weight: 0,
            behavior: Behavior::EndX,
            sid: end_x(n),
            sub2s: Vec::new(),
        })
    };
    let mut subs = vec![group.clone()];
    subs.extend((1..=20).map(sid));
    let entry = IsisTlvExtIsReachEntry {
        neighbor_id: IsisNeighborId::from_sys_id(&router(1), 1),
        metric: 10,
        subs,
    };
    let entries = split_is_reach_entry(entry);
    assert!(entries.len() > 1);
    for entry in &entries {
        assert_eq!(entry.subs[0], group);
        assert!(!entry.subs[1..].contains(&group));
    }
}

/// The router of [`on_a_lan`] in the Flexible Algorithms from 128 on, with
/// a locator for each of `algos`, protecting `mirrors` egress routers.
fn with_many_sids(algos: u8, mirrors: u16) -> Isis {
    let (mut isis, _) = on_a_lan(1);
    for algo in 128..128 + algos {
        let args = Args(VecDeque::from([algo.to_string(), "true".to_string()]));
        isis.flex_algo
            .exec(
                "/router/isis/flex-algo/advertise-definition".to_string(),
                args,
                ConfigOp::Set,
            )
            .unwrap();
        let locator = locator(&format!("2001:db8:{algo:x}::/48"));
        isis.sr_flex_algo_end_sid
            .insert(algo, locator.node_sid_addr().unwrap());
        isis.sr_flex_algo_locators.insert(algo, locator);
    }
    isis.flex_algo.commit();
    for n in 1..=mirrors {
        let egress = format!("2001:db8:a{n:03x}::/48").parse().unwrap();
        let mut entry = MirrorProtect::new(egress);
        entry.mirror_sid = Some(mirror_sid(n));
        isis.config.egress_protections.insert(egress, entry);
    }
    isis
}

fn mirror_sid(n: u16) -> Ipv6Addr {
    format!("2001:db8:1:f{n:03x}::").parse().unwrap()
}

/// The locators go in one SRv6 Locator TLV for each topology. Seven of
/// them, or the Mirror SIDs of a few egress routers, are more than it
/// holds: the TLV was cut off, and a router that received it read the rest
/// of the last locator as TLVs, and none of those that came after it.
#[tokio::test]
async fn every_locator_and_every_sid_of_one_is_received() {
    for (algos, mirrors) in [(1, 0), (5, 0), (6, 0), (20, 0), (0, 10), (20, 30)] {
        let mut isis = with_many_sids(algos, mirrors);
        let tlvs = as_received(lsp_generate(&mut isis.top(), Level::L2, None));
        let topologies: BTreeSet<u16> = tlvs
            .iter()
            .filter_map(|tlv| match tlv {
                IsisTlv::Srv6(t) => Some(t.flags.mtid()),
                _ => None,
            })
            .collect();
        assert!(topologies.contains(&0));
        for mtid in topologies {
            let locators: Vec<&Srv6Locator> = tlvs
                .iter()
                .filter_map(|tlv| match tlv {
                    IsisTlv::Srv6(t) if t.flags.mtid() == mtid => Some(&t.locators),
                    _ => None,
                })
                .flatten()
                .collect();
            let node_sids: BTreeSet<(u8, Ipv6Net)> = locators
                .iter()
                .flat_map(|l| l.subs.iter().map(move |sub| (l, sub)))
                .filter(|(_, sub)| matches!(sub, prefix::IsisSubTlv::Srv6EndSid(_)))
                .map(|(l, _)| (l.algo.into(), l.locator))
                .collect();
            let mirror_sids: BTreeSet<Ipv6Addr> = locators
                .iter()
                .flat_map(|l| &l.subs)
                .filter_map(|sub| match sub {
                    prefix::IsisSubTlv::Srv6MirrorSid(m) => Some(m.sid),
                    _ => None,
                })
                .collect();
            let mut want = BTreeSet::from([(0, "2001:db8:1::/48".parse().unwrap())]);
            want.extend((128..128 + algos).map(|algo| {
                let locator = format!("2001:db8:{algo:x}::/48").parse().unwrap();
                (algo, locator)
            }));
            assert_eq!(node_sids, want, "{algos} {mirrors}");
            let want = (1..=mirrors).map(mirror_sid).collect();
            assert_eq!(mirror_sids, want, "{algos} {mirrors}");
        }
    }
}
