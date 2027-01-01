use isis_packet::neigh::IsisSubTlv;

use super::*;
use crate::config::{Args, ConfigOp};
use crate::isis::inst::Isis;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, NetworkType};
use crate::isis::neigh::{AlgoEndxSid, Neighbor};

fn sys(n: u8) -> IsisSysId {
    IsisSysId {
        id: [0, 0, 0, 0, 0, n],
    }
}

fn locator(prefix: &str) -> Locator {
    Locator {
        prefix: Some(prefix.parse().unwrap()),
        ..Default::default()
    }
}

/// Our router with an algorithm 0 and an algorithm 128 locator, and one
/// point-to-point neighbor with an End.X SID in each.
fn router(mt2: bool) -> Isis {
    let mut isis = fresh_isis();
    isis.config.sr_srv6_enabled = true;
    isis.sr_locator = Some(locator("2001:db8:9::/48"));
    isis.sr_end_sid = Some("2001:db8:9::".parse().unwrap());
    // Algorithm 128 is advertised only by a router that takes part in it,
    // which takes a definition to select: our own.
    isis.flex_algo
        .exec(
            "/router/isis/flex-algo/advertise-definition".to_string(),
            Args(["128", "true"].map(String::from).into()),
            ConfigOp::Set,
        )
        .unwrap();
    isis.flex_algo.commit();
    isis.sr_flex_algo_locators_active
        .insert(128, locator("2001:db8:a::/48"));
    isis.sr_flex_algo_locators
        .insert(128, locator("2001:db8:a::/48"));
    isis.sr_flex_algo_end_sid
        .insert(128, "2001:db8:a::".parse().unwrap());
    if mt2 {
        isis.config.mt_enabled = true;
        isis.config.mt_topologies.insert(MtId::Ipv6Unicast);
    }

    let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
    Box::leak(Box::new(prx));
    let mut link = IsisLink {
        ifindex: 7,
        ptx,
        _read_task: crate::context::Task::spawn(async {}),
        flags: netlink_packet_route::link::LinkFlags::empty(),
        circuit_id: 0,
        config: LinkConfig::default(),
        state: LinkState::default(),
        timer: LinkTimer::default(),
    };
    link.state.set_level(IsLevel::L1L2);
    link.config.enable.v6 = true;
    *link.state.adj.get_mut(&Level::L2) = Some((IsisNeighborId::from_sys_id(&sys(8), 0), None));
    let mut nbr = Neighbor::new(isis.tx.clone(), 7, NetworkType::P2p, sys(8), None);
    nbr.state = NfsmState::Up;
    nbr.endx_sid = Some((0xe000, "2001:db8:9:e000::".parse().unwrap()));
    nbr.algo_endx_sids.insert(
        128,
        AlgoEndxSid {
            addr: "2001:db8:a:e000::".parse().unwrap(),
            lib_addr: None,
        },
    );
    link.state.nbrs.get_mut(&Level::L2).insert(sys(8), nbr);
    isis.links.insert(7, link);
    isis
}

type Locators = Vec<(u16, Algo, Ipv6Net)>;
type EndXs = Vec<(u16, Algo, std::net::Ipv6Addr)>;

/// The locators and the End.X SIDs our LSP advertises, each with the MTID
/// of the TLV it is in.
fn advertised(isis: &mut Isis) -> (Locators, EndXs) {
    let lsps = lsp_generate(&mut isis.top(), Level::L2, None);
    let (mut locators, mut end_xs) = (vec![], vec![]);
    for tlv in lsps.iter().flat_map(|lsp| lsp.tlvs.iter()) {
        let (mtid, entries) = match tlv {
            IsisTlv::Srv6(t) => {
                let mtid = t.flags.mtid();
                locators.extend(t.locators.iter().map(|l| (mtid, l.algo, l.locator)));
                continue;
            }
            IsisTlv::ExtIsReach(t) => (0, &t.entries),
            IsisTlv::MtIsReach(t) => (t.mt.id(), &t.entries),
            _ => continue,
        };
        for sub in entries.iter().flat_map(|e| e.subs.iter()) {
            if let IsisSubTlv::Srv6EndXSid(s) = sub {
                end_xs.push((mtid, s.algo, s.sid));
            }
        }
    }
    (locators, end_xs)
}

/// RFC 9352 §8: "All SIDs advertised in SRv6 End.X SID and SRv6 LAN End.X
/// SID sub-TLVs MUST be a subnet of a Locator with matching topology and
/// algorithm that are advertised by the same node in an SRv6 Locator
/// TLV." With MT 2 our End.X SIDs are in TLV 22 and in TLV 222, so each
/// locator is advertised with MTID 0 and with MTID 2.
#[tokio::test]
async fn rfc9352_8_every_endx_sid_we_advertise_has_a_locator_of_its_topology() {
    let (locators, end_xs) = advertised(&mut router(true));
    let mtids = |of: Vec<u16>| of.into_iter().collect::<BTreeSet<u16>>();
    assert_eq!(end_xs.len(), 4);
    assert_eq!(
        mtids(end_xs.iter().map(|e| e.0).collect()),
        BTreeSet::from([0, 2])
    );
    for (mtid, algo, sid) in end_xs {
        assert!(
            locators
                .iter()
                .any(|(m, a, l)| *m == mtid && *a == algo && l.contains(&sid)),
            "MTID {mtid} {algo:?} {sid} is in none of {locators:?}"
        );
    }
}

/// Without multi-topology there is one topology to advertise them in.
#[tokio::test]
async fn without_mt2_the_locators_are_advertised_with_mtid_0_only() {
    let (locators, _) = advertised(&mut router(false));
    assert_eq!(
        locators,
        vec![
            (0, Algo::Spf, "2001:db8:9::/48".parse().unwrap()),
            (0, Algo::FlexAlgo(128), "2001:db8:a::/48".parse().unwrap()),
        ]
    );
}
