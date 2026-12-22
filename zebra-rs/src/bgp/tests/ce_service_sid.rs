use super::*;

fn imported() -> BgpRib {
    let attr = BgpAttr {
        prefix_sid: Some(crate::bgp::inst::srv6_l3_service_prefix_sid(
            "2001:db8:1:40::".parse().unwrap(),
            None,
            bgp_packet::SRV6_BEHAVIOR_END_DT46,
        )),
        ..Default::default()
    };
    let mut rib = BgpRib::new(
        2,
        Ipv4Addr::UNSPECIFIED,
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

#[test]
fn ipv4_ce_gets_the_pe_next_hop_without_the_provider_sid() {
    let mut ctx = SyncCtx::for_test();
    let local = Ipv4Addr::new(192, 0, 2, 1);
    ctx.local_addr_v4 = Some(local);
    let rib = imported();
    let prefix = "198.51.100.0/24".parse().unwrap();
    let (_, out) = route_update_ipv4(&ctx, &prefix, &rib, false).unwrap();
    assert_eq!(out.nexthop, Some(BgpNexthop::Ipv4(local)));
    assert!(out.prefix_sid.is_none());
    assert!(rib.attr.srv6_l3_sid().is_some());
}

#[tokio::test]
async fn ipv6_ce_gets_the_pe_next_hop_without_the_provider_sid() {
    let mut peer = crate::bgp::peer::test_peer(false);
    peer.address = "2001:db8::2".parse().unwrap();
    peer.param.local_addr = Some("[2001:db8::1]:179".parse().unwrap());
    let ctx = crate::context::ProtoContext::default_table_no_rib();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let mut top = BgpTop {
        router_id: &Ipv4Addr::LOCALHOST,
        srv6_ipv6_export: None,
        local_rib: &mut LocalRib::default(),
        shard: &mut crate::bgp::shard::BgpShard::default(),
        tx: &tx,
        rib_client: &ctx.rib,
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
    let rib = imported();
    let prefix = "2001:db8:2::/64".parse().unwrap();
    let (_, out) = route_update_ipv6(&mut peer, &prefix, &rib, &mut top, false).unwrap();
    assert_eq!(
        out.nexthop,
        Some(BgpNexthop::Ipv6("2001:db8::1".parse().unwrap()))
    );
    assert!(out.prefix_sid.is_none());
    assert!(rib.attr.srv6_l3_sid().is_some());
}

#[test]
fn ipv4_import_preserves_other_prefix_sid_tlvs() {
    let mut rib = imported();
    let other = bgp_packet::PrefixSidTlv::Unknown {
        typ: 250,
        value: vec![1, 2],
    };
    std::sync::Arc::make_mut(&mut rib.attr)
        .prefix_sid
        .as_mut()
        .unwrap()
        .tlvs
        .push(other.clone());
    let prefix = "198.51.100.0/24".parse().unwrap();
    let (_, out) = route_update_ipv4(&SyncCtx::for_test(), &prefix, &rib, false).unwrap();
    assert_eq!(out.prefix_sid.unwrap().tlvs, [other]);
}

#[test]
fn vpnv4_advertisement_keeps_the_service_sid() {
    let mut rib = imported();
    rib.vrf_imported = false;
    rib.nexthop = Some(VpnNexthop::V4(bgp_packet::Vpnv4Nexthop {
        rd: "65000:10".parse().unwrap(),
        nhop: "2001:db8:1::".parse().unwrap(),
    }));
    let mut ctx = SyncCtx::for_test();
    ctx.vpnv4_enhe = true;
    let prefix = "198.51.100.0/24".parse().unwrap();
    let (_, out) = route_update_ipv4(&ctx, &prefix, &rib, false).unwrap();
    assert_eq!(out.prefix_sid, rib.attr.prefix_sid);
}
