//! D-PATH (RFC 10039): which neighbors a route is sent to with it, and where
//! it is shown.
use super::*;
use bgp_packet::{BgpNexthop, DPath, ParseBe, Vpnv4Nexthop, Vpnv6Nexthop};

const SHOWN: &str = "6500:2:IPVPN 6500:1:EVPN";

fn d_path() -> Option<DPath> {
    let value = [2, 0, 0, 0x19, 0x64, 0, 2, 128, 0, 0, 0x19, 0x64, 0, 1, 70];
    Some(DPath::parse_be(&value).unwrap().1)
}

/// A route with a D-PATH: one of the VPN table, or, without `nexthop`, one a
/// VRF imported.
fn row(nexthop: Option<VpnNexthop>) -> BgpRib {
    let attr = BgpAttr {
        d_path: d_path(),
        nexthop: match &nexthop {
            Some(VpnNexthop::V4(nh)) => Some(BgpNexthop::Vpnv4(nh.clone())),
            Some(VpnNexthop::V6(nh)) => Some(BgpNexthop::Vpnv6(nh.clone())),
            _ => None,
        },
        ..BgpAttr::new()
    };
    let mut rib = BgpRib::new(
        99,
        Ipv4Addr::UNSPECIFIED,
        BgpRibType::Originated,
        0,
        0,
        &attr,
        None,
        nexthop,
        false,
    );
    rib.vrf_imported = rib.nexthop.is_none();
    rib
}

#[tokio::test]
async fn a_ce_is_sent_the_route_without_it_and_a_pe_with_it() {
    let rd: RouteDistinguisher = "65000:1".parse().unwrap();
    let mut ctx = SyncCtx::for_test();
    ctx.local_addr_v4 = Some(Ipv4Addr::new(192, 0, 2, 1));
    let sent_v4 = |rib: &BgpRib| {
        let prefix = "10.1.0.0/24".parse().unwrap();
        route_update_ipv4(&ctx, &prefix, rib, false).unwrap().1
    };
    assert_eq!(sent_v4(&row(None)).d_path, None, "IPv4 to a CE");
    let vpnv4 = VpnNexthop::V4(Vpnv4Nexthop {
        rd,
        nhop: "192.0.2.9".parse().unwrap(),
    });
    assert_eq!(sent_v4(&row(Some(vpnv4))).d_path, d_path(), "VPNv4");

    let mut peer = crate::bgp::peer::test_peer(false);
    peer.address = "2001:db8::2".parse().unwrap();
    peer.param.local_addr = Some("[2001:db8::1]:179".parse().unwrap());
    let bgp_ctx = crate::context::ProtoContext::default_table_no_rib();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let mut top = BgpTop {
        router_id: &Ipv4Addr::LOCALHOST,
        srv6_ipv6_export: None,
        local_rib: &mut LocalRib::default(),
        shard: &mut crate::bgp::shard::BgpShard::default(),
        tx: &tx,
        rib_client: &bgp_ctx.rib,
        attr_store: &mut crate::bgp::BgpAttrStore::default(),
        update_groups: &mut crate::bgp::update_group::empty_map(),
        interface_addrs: &crate::bgp::interface_addrs::InterfaceAddrs::default(),
        vrf_export: None,
        color_policy: None,
        flex_algo_routes: None,
        flex_algo_srv6_routes: None,
        vrf_import: None,
        nexthop_cache: None,
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: false,
    };
    let mut sent_v6 = |rib: &BgpRib| {
        let prefix = "2001:db8:1::/64".parse().unwrap();
        let sent = route_update_ipv6(&mut peer, &prefix, rib, &mut top, false);
        sent.unwrap().1
    };
    assert_eq!(sent_v6(&row(None)).d_path, None, "IPv6 to a CE");
    let vpnv6 = VpnNexthop::V6(Vpnv6Nexthop {
        rd,
        nhop: "2001:db8::9".parse().unwrap(),
    });
    assert_eq!(sent_v6(&row(Some(vpnv6))).d_path, d_path(), "VPNv6");

    let prefix = EvpnPrefix::IpPrefix {
        eth_tag: 0,
        prefix: "10.1.0.0/24".parse().unwrap(),
    };
    let mut rib = row(None);
    Arc::make_mut(&mut rib.attr).nexthop = Some(BgpNexthop::Evpn("192.0.2.9".parse().unwrap()));
    let sent = route_update_evpn(&mut peer, &rd, &prefix, &rib, &mut top, false);
    assert_eq!(sent.unwrap().1.d_path, d_path(), "EVPN");
}

#[test]
fn it_is_shown_as_the_rfc_writes_it() {
    assert_eq!(d_path().unwrap().to_string(), SHOWN);
    assert_eq!(
        crate::bgp::show::show_d_path(&row(None).attr).unwrap(),
        SHOWN
    );
    assert_eq!(crate::bgp::show::show_d_path(&BgpAttr::new()), None);
}
