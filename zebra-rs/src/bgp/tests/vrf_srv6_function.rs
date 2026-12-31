//! `router bgp vrf <name> segment-routing srv6 function <n>`: the End.DT46
//! SID of a VRF has the function it is configured with, and a change of it
//! reaches the running VRF.
use super::vrf_rt_change_review_tests::{
    export, fresh_bgp_and_rib, instance, locator, vrf_created,
};
use super::*;
use crate::bgp::vrf::msg::BgpVrfMsg;
use crate::rib::SidAllocationType::{self, Dynamic, Explicit};
use tokio::sync::mpsc::UnboundedReceiver;

const PREFIXES: [&str; 2] = ["10.2.0.0/24", "2001:db8:2::/64"];

struct Lab {
    bgp: Bgp,
    rib: UnboundedReceiver<crate::rib::Message>,
}

impl Lab {
    /// The VRFs `names`, in SRv6 mode, committed one after the other.
    fn new(names: &[&str]) -> Self {
        let (bgp, rib) = fresh_bgp_and_rib();
        let mut lab = Self { bgp, rib };
        locator(&mut lab.bgp, "fd00:1::/48");
        for (i, name) in names.iter().enumerate() {
            let i = i as u32;
            vrf_created(&mut lab.bgp, name, 10 + i, 7 + i);
            instance(&mut lab.bgp, name, &format!("65000:{}", i + 1), true);
        }
        lab.asked();
        lab
    }

    /// One commit that gives the VRFs these functions.
    fn commit(&mut self, functions: &[(&str, Option<u16>)]) {
        self.bgp.vrf_commit_baseline = self.bgp.vrfs.clone();
        for (name, function) in functions {
            self.bgp.vrfs.get_mut(*name).unwrap().srv6_function = *function;
        }
        self.bgp.apply_vrf_commit_diff();
        self.bgp.vrf_commit_baseline.clear();
    }

    /// The functions released so far are over their hold.
    fn hold_over(&mut self) {
        let now = std::time::Instant::now();
        self.bgp
            .srv6_sid_hold_tick(now + crate::bgp::vrf::BGP_SID_HOLD);
    }

    /// The SID of VRF `name`, or an empty string.
    fn sid(&self, name: &str) -> String {
        self.bgp.vrf_registry[name]
            .srv6_sid
            .map(|(addr, _)| addr.to_string())
            .unwrap_or_default()
    }

    /// The SIDs the RIB was asked to install and to delete since the last
    /// look, in order.
    fn asked(&mut self) -> Vec<(char, String, Option<SidAllocationType>)> {
        let mut asked = Vec::new();
        while let Ok(msg) = self.rib.try_recv() {
            match msg {
                crate::rib::Message::SidAdd { sid } => {
                    asked.push(('+', sid.addr.to_string(), Some(sid.allocation_type)))
                }
                crate::rib::Message::SidDel { addr } => asked.push(('-', addr.to_string(), None)),
                _ => {}
            }
        }
        asked
    }

    /// The function in the label of each VPN route under `rd`, which
    /// carries it transposed.
    fn exported_functions(&self, rd: &str) -> Vec<u32> {
        let rd = rd.parse().unwrap();
        let v4 = self.bgp.shard.v4vpn.get(&rd);
        let v6 = self.bgp.shard.v6vpn.get(&rd);
        let v4 = v4.iter().flat_map(|t| t.0.iter().map(|(_, r)| r));
        let v6 = v6.iter().flat_map(|t| t.0.iter().map(|(_, r)| r));
        v4.chain(v6)
            .flatten()
            .map(|rib| rib.label.unwrap().label >> 4)
            .collect()
    }

    fn task(&self, name: &str) -> tokio::sync::mpsc::UnboundedSender<BgpVrfMsg> {
        self.bgp.vrf_registry[name].inbox.clone()
    }
}

/// A VRF that is started with a function has the SID with it, whichever
/// other VRFs there are, and again after a change of the locator. The
/// others are allocated theirs around it.
#[tokio::test]
async fn a_vrf_has_the_function_it_is_configured_with() {
    let mut lab = Lab::new(&["blue"]);
    vrf_created(&mut lab.bgp, "red", 20, 20);
    let mut red = lab.bgp.vrfs["blue"].clone();
    red.rd = Some("65000:20".parse().unwrap());
    red.srv6_function = Some(4011);
    lab.bgp.vrfs.insert("red".to_string(), red);
    lab.commit(&[]);
    assert_eq!(lab.sid("red"), "fd00:1:0:fab::");
    assert_eq!(
        lab.asked(),
        [('+', "fd00:1:0:fab::".to_string(), Some(Explicit))]
    );

    locator(&mut lab.bgp, "fd00:2::/48");
    assert_eq!(lab.sid("red"), "fd00:2:0:fab::");
    assert_eq!(lab.sid("blue"), "fd00:2:0:40::");
}

/// The function of a running VRF changes: its routes have the new SID, the
/// old one goes, and its task is not started again.
#[tokio::test]
async fn a_change_reaches_a_running_vrf_and_leaves_its_sessions() {
    let mut lab = Lab::new(&["red"]);
    for prefix in PREFIXES {
        export(&mut lab.bgp, "red", prefix);
    }
    let task = lab.task("red");
    assert_eq!(lab.exported_functions("65000:1"), [0x40, 0x40]);

    for (function, was, sid, value, kind) in [
        (Some(4011), "40", "fab", 0xfab, Explicit),
        (Some(7), "fab", "7", 7, Explicit),
        (None, "7", "40", 0x40, Dynamic),
    ] {
        lab.commit(&[("red", function)]);
        assert_eq!(lab.sid("red"), format!("fd00:1:0:{sid}::"));
        assert_eq!(
            lab.asked(),
            [
                ('-', format!("fd00:1:0:{was}::"), None),
                ('+', format!("fd00:1:0:{sid}::"), Some(kind)),
            ]
        );
        assert_eq!(lab.exported_functions("65000:1"), [value, value]);
        assert!(lab.task("red").same_channel(&task), "the same task");
    }
    assert!(!lab.bgp.srv6_sid_pool.is_used(7), "the function is free");

    lab.commit(&[]);
    assert_eq!(lab.asked(), [], "a commit that changes nothing of it");
}

/// The function a VRF was allocated is configured for it: the SID stays,
/// and the RIB is told what it is now.
#[tokio::test]
async fn the_function_a_vrf_has_already_can_be_fixed() {
    let mut lab = Lab::new(&["red"]);
    lab.commit(&[("red", Some(0x40))]);
    assert_eq!(
        lab.asked(),
        [('+', "fd00:1:0:40::".to_string(), Some(Explicit))]
    );
    lab.commit(&[]);
    assert_eq!(lab.asked(), [], "once");
}

/// Two VRFs exchange their functions in one commit. Remote PEs still send
/// to the old SIDs, so neither gets the other's until the hold is over: it
/// has an allocated one meanwhile. Both SIDs go before either comes, or the
/// second delete would take a new one away.
#[tokio::test]
async fn two_vrfs_exchange_their_functions() {
    let mut lab = Lab::new(&["blue", "red"]);
    lab.commit(&[("blue", Some(1)), ("red", Some(2))]);
    lab.asked();
    let ops = |lab: &mut Lab| -> String { lab.asked().iter().map(|(op, ..)| *op).collect() };
    lab.commit(&[("blue", Some(2)), ("red", Some(1))]);
    assert_eq!(lab.sid("blue"), "fd00:1:0:40::");
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    assert_eq!(ops(&mut lab), "--++");
    lab.commit(&[]);
    lab.bgp.srv6_sid_hold_tick(std::time::Instant::now());
    assert_eq!(ops(&mut lab), "", "held");

    lab.hold_over();
    assert_eq!(lab.sid("blue"), "fd00:1:0:2::");
    assert_eq!(lab.sid("red"), "fd00:1:0:1::");
    assert_eq!(ops(&mut lab), "--++");
}

/// The function a VRF is configured with is one that another VRF was
/// allocated: that one moves, and its routes with it. The first stays on
/// the SID it has until the hold is over, and moves with its routes then.
#[tokio::test]
async fn an_allocated_function_is_given_up_for_a_configured_one() {
    let mut lab = Lab::new(&["blue", "red"]);
    for prefix in PREFIXES {
        export(&mut lab.bgp, "blue", prefix);
    }
    for prefix in PREFIXES {
        export(&mut lab.bgp, "red", prefix);
    }
    let tasks = ["blue", "red"].map(|name| lab.task(name));
    assert_eq!(lab.sid("blue"), "fd00:1:0:40::");
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");

    lab.asked();
    lab.commit(&[("red", Some(0x40))]);
    assert_eq!(lab.sid("blue"), "fd00:1:0:42::");
    assert_eq!(lab.exported_functions("65000:1"), [0x42, 0x42]);
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    assert_eq!(lab.exported_functions("65000:2"), [0x41, 0x41]);
    lab.asked();

    lab.hold_over();
    assert_eq!(
        lab.asked(),
        [
            ('-', "fd00:1:0:41::".to_string(), None),
            ('+', "fd00:1:0:40::".to_string(), Some(Explicit)),
        ]
    );
    assert_eq!(lab.exported_functions("65000:2"), [0x40, 0x40]);
    assert_eq!(lab.sid("blue"), "fd00:1:0:42::", "and stays there");
    for (name, task) in ["blue", "red"].iter().zip(&tasks) {
        assert!(lab.task(name).same_channel(task), "the same task");
    }
}

/// A commit is being applied: a hold that is over waits for the end of it.
#[tokio::test]
async fn a_hold_does_not_end_in_the_middle_of_a_commit() {
    let mut lab = Lab::new(&["blue", "red"]);
    lab.commit(&[("red", Some(0x40))]);
    lab.bgp.commit_open = true;
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    lab.bgp.commit_open = false;
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:40::");
}

/// The VRF is gone, and another comes that wants its function: that one
/// has another SID until the hold is over. A VRF of the same name has the
/// function back at once.
#[tokio::test]
async fn the_function_of_a_deleted_vrf_is_held() {
    let mut lab = Lab::new(&["blue", "red"]);
    lab.commit(&[("blue", Some(9))]);
    let blue = lab.bgp.vrfs["blue"].clone();
    let without_blue = |lab: &mut Lab, red: Option<u16>| {
        lab.bgp.vrf_commit_baseline = lab.bgp.vrfs.clone();
        lab.bgp.vrfs.remove("blue");
        lab.bgp.vrfs.get_mut("red").unwrap().srv6_function = red;
        lab.bgp.apply_vrf_commit_diff();
        lab.bgp.vrf_commit_baseline.clear();
    };
    without_blue(&mut lab, None);
    lab.bgp.vrf_commit_baseline = lab.bgp.vrfs.clone();
    lab.bgp.vrfs.insert("blue".to_string(), blue);
    lab.bgp.apply_vrf_commit_diff();
    lab.bgp.vrf_commit_baseline.clear();
    assert_eq!(lab.sid("blue"), "fd00:1:0:9::");

    without_blue(&mut lab, Some(9));
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:9::");
}

/// So does a SID that is not a VRF's: the End.DT2U and End.DT2M of a VNI,
/// and the End.DT6 of the global table.
#[tokio::test]
async fn the_other_service_sids_give_up_a_configured_function_too() {
    let mut lab = Lab::new(&["red"]);
    lab.bgp.set_srv6_ipv6_unicast(true);
    lab.bgp.vni_dt2u_prefix_sid(100).unwrap();
    lab.bgp.vni_dt2m_prefix_sid(100, true).unwrap();
    assert_eq!(lab.bgp.srv6_ipv6_sid.unwrap().1, 0x41);
    assert_eq!(lab.bgp.evpn_dt2u_sids[&100].1, 0x42);
    assert_eq!(lab.bgp.evpn_dt2m_sids[&100].1, 0x43);
    lab.asked();

    lab.commit(&[("red", Some(0x41))]);
    assert_eq!(lab.sid("red"), "fd00:1:0:40::");
    assert_eq!(lab.bgp.srv6_ipv6_sid.unwrap().1, 0x44);
    assert!(lab.bgp.srv6_ipv6_export.is_some());
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");

    // A VNI is allocated a SID again when its routes are originated, which
    // here it has none of.
    lab.commit(&[("red", Some(0x42))]);
    assert!(lab.bgp.evpn_dt2u_sids.is_empty());
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:42::");
    lab.commit(&[("red", Some(0x43))]);
    assert!(lab.bgp.evpn_dt2m_sids.is_empty());
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:43::");
    lab.bgp.vni_dt2u_prefix_sid(100).unwrap();
    assert_eq!(lab.bgp.evpn_dt2u_sids[&100].1, 0x40);
}

/// Two VRFs with one function, which a commit refuses and a startup config
/// is only warned about: one has the SID, the other an allocated one. It
/// gets it when the first gives the function up and the hold is over.
#[tokio::test]
async fn a_function_two_vrfs_have_is_given_to_one() {
    let mut lab = Lab::new(&["blue", "red"]);
    lab.commit(&[("blue", Some(9)), ("red", Some(9))]);
    assert_eq!(lab.sid("blue"), "fd00:1:0:9::");
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    let task = lab.task("red");
    lab.asked();
    lab.commit(&[]);
    lab.hold_over();
    assert_eq!(lab.asked(), [], "left alone");

    lab.commit(&[("blue", None)]);
    assert_eq!(lab.sid("blue"), "fd00:1:0:40::");
    assert_eq!(lab.sid("red"), "fd00:1:0:41::");
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:9::");
    assert!(lab.task("red").same_channel(&task), "the same task");
}

/// A VRF that is not in SRv6 mode has no SID, and its function is kept for
/// it: it has it when the mode changes.
#[tokio::test]
async fn an_mpls_vrf_keeps_its_function_reserved() {
    let mut lab = Lab::new(&["blue"]);
    vrf_created(&mut lab.bgp, "red", 20, 20);
    instance(&mut lab.bgp, "red", "65000:20", false);
    lab.commit(&[("red", Some(0x40))]);
    assert_eq!(lab.sid("red"), "");
    assert_eq!(lab.sid("blue"), "fd00:1:0:41::");

    lab.bgp.vrf_commit_baseline = lab.bgp.vrfs.clone();
    lab.bgp.vrfs.get_mut("red").unwrap().encapsulation =
        crate::bgp::vrf_config::BgpVrfEncapsulation::Srv6;
    lab.bgp.apply_vrf_commit_diff();
    assert_eq!(lab.sid("red"), "fd00:1:0:42::", "it was blue's just now");
    lab.hold_over();
    assert_eq!(lab.sid("red"), "fd00:1:0:40::");
}

/// A locator that is too long for a function gives no SID. The VRF has
/// none, and a commit does not start its task again to look for one.
#[tokio::test]
async fn a_locator_with_no_room_for_a_function_restarts_nothing() {
    let mut lab = Lab::new(&["red"]);
    locator(&mut lab.bgp, "fd00:1::/120");
    assert_eq!(lab.sid("red"), "");
    let task = lab.task("red");
    lab.commit(&[("red", Some(4011))]);
    lab.commit(&[]);
    assert_eq!(lab.sid("red"), "");
    assert!(lab.task("red").same_channel(&task), "the same task");

    locator(&mut lab.bgp, "fd00:1::/112");
    assert_eq!(lab.sid("red"), "fd00:1::fab");
}
