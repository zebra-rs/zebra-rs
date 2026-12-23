//! The NEXT-CSID (micro-SID) service behaviors, as uSID PEs advertise them:
//! IANA "SRv6 Endpoint Behaviors" 60-68.
use std::net::Ipv6Addr;

use bgp_packet::*;

const UDT6: u16 = 62;
const UDT4: u16 = 63;
const UDT46: u16 = 64;

fn sid(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// The IANA codepoints, each with its base (RFC 8986).
#[test]
fn usid_behaviors_map_to_their_base() {
    for (usid, base, codepoint) in [
        (60, SRV6_BEHAVIOR_END_DX6, 16),
        (61, SRV6_BEHAVIOR_END_DX4, 17),
        (UDT6, SRV6_BEHAVIOR_END_DT6, 18),
        (UDT4, SRV6_BEHAVIOR_END_DT4, 19),
        (UDT46, SRV6_BEHAVIOR_END_DT46, 20),
        (65, SRV6_BEHAVIOR_END_DX2, 21),
        (66, SRV6_BEHAVIOR_END_DX2V, 22),
        (67, SRV6_BEHAVIOR_END_DT2U, 23),
        (68, SRV6_BEHAVIOR_END_DT2M, 24),
    ] {
        assert_eq!(base, codepoint);
        assert_eq!(srv6_behavior_base(usid), base);
        assert_eq!(srv6_behavior_base(base), base);
    }
    // End.X with NEXT-CSID, End.M.GTP6.D, the opaque behavior.
    for other in [59, 69, 0xffff] {
        assert_eq!(srv6_behavior_base(other), other);
    }
}

/// A split uDT4 + uDT6 pair serves each family by its own SID, in either
/// wire order, as an End.DT4 + End.DT6 pair does.
#[test]
fn usid_split_pair_serves_each_family() {
    let v4 = (sid("fccc:cc05:1:e004::"), UDT4);
    let v6 = (sid("fccc:cc05:1:e006::"), UDT6);
    for sids in [[v4, v6], [v6, v4]] {
        assert_eq!(srv6_l3_sid_for_dest(&sids, true), Some(v4));
        assert_eq!(srv6_l3_sid_for_dest(&sids, false), Some(v6));
    }
}

/// uDT46 serves both families, and a uDT4 alone serves no IPv6 destination.
#[test]
fn usid_dt46_serves_both_and_dt4_no_ipv6() {
    let v46 = (sid("fccc:cc05:1:e046::"), UDT46);
    let v4 = (sid("fccc:cc05:1:e004::"), UDT4);
    assert_eq!(srv6_l3_sid_for_dest(&[v4, v46], false), Some(v46));
    assert_eq!(srv6_l3_sid_for_dest(&[v46], true), Some(v46));
    assert_eq!(srv6_l3_sid_for_dest(&[v4], false), None);
}
