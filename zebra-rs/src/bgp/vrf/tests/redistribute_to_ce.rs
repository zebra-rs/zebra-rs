//! A route the VRF redistributes must reach its CEs when it comes, changes
//! or goes, not only the VPN tables. It was exported and nothing more: a CE
//! had the routes there were when its session came up.
use super::rpki_tests::Vrf;
use super::*;
use crate::rib::RibType;
use bgp_packet::{Afi, AfiSafi, Safi};
use ipnet::IpNet;
use std::net::IpAddr;

/// The path identifier and MED of each path `ident` holds for `prefix`.
fn held(vrf: &Vrf, ident: usize, prefix: IpNet) -> Vec<(u32, Option<u32>)> {
    let out = &vrf.vrf.peers.get_by_idx(ident).unwrap().adj_out;
    let rows = match prefix {
        IpNet::V4(p) => out.v4.0.get(&p),
        IpNet::V6(p) => out.v6.0.get(&p),
    };
    let mut rows: Vec<_> = rows
        .into_iter()
        .flatten()
        .map(|r| (r.local_id, r.attr.med.as_ref().map(|m| m.med)))
        .collect();
    rows.sort();
    rows
}

fn inject(vrf: &mut Vrf, rtype: RibType, prefix: IpNet, metric: u32) {
    match prefix {
        IpNet::V4(p) => vrf.vrf.redist_inject_v4(rtype, p, metric),
        IpNet::V6(p) => vrf.vrf.redist_inject_v6(rtype, p, metric),
    }
}

fn withdraw(vrf: &mut Vrf, rtype: RibType, prefix: IpNet) {
    match prefix {
        IpNet::V4(p) => vrf.vrf.redist_withdraw_v4(rtype, p),
        IpNet::V6(p) => vrf.vrf.redist_withdraw_v6(rtype, p),
    }
}

#[tokio::test]
async fn a_ce_is_told_of_what_a_redistributed_route_does() {
    for prefix in ["10.73.1.0/24", "2001:db8:73:1::/64"] {
        let prefix: IpNet = prefix.parse().unwrap();
        let mut vrf = Vrf::unattached("vrf-blue");
        // An IPv6 route leaves with our IPv6 address as next hop.
        let local = Some("[2001:db8::9]:179".parse().unwrap());
        let addpath = vrf.peer("10.1.0.2", 65101, |peer| {
            for afi in [Afi::Ip, Afi::Ip6] {
                let fam = AfiSafi::new(afi, Safi::Unicast);
                peer.opt.add_path.entry(fam).or_default().send = true;
            }
            peer.param.local_addr = local;
        });
        let plain = vrf.peer("10.2.0.2", 65102, |peer| peer.param.local_addr = local);

        inject(&mut vrf, RibType::Kernel, prefix, 70);
        let sent = held(&vrf, addpath, prefix);
        let [(kernel, Some(70))] = sent[..] else {
            panic!("{prefix}: one path with the metric as MED: {sent:?}");
        };
        let med = |vrf: &Vrf| {
            let rows = held(vrf, plain, prefix);
            rows.iter().map(|r| r.1).collect::<Vec<_>>()
        };
        assert_eq!(med(&vrf), [Some(70)], "{prefix}");

        inject(&mut vrf, RibType::Kernel, prefix, 60);
        assert_eq!(held(&vrf, addpath, prefix), [(kernel, Some(60))]);
        assert_eq!(med(&vrf), [Some(60)], "{prefix}");

        // Another source of the same prefix is another path.
        inject(&mut vrf, RibType::Static, prefix, 80);
        assert_eq!(held(&vrf, addpath, prefix).len(), 2, "{prefix}");
        withdraw(&mut vrf, RibType::Kernel, prefix);
        let left = held(&vrf, addpath, prefix);
        assert!(
            matches!(left[..], [(id, Some(80))] if id != kernel),
            "{prefix}: the static route's path is left: {left:?}"
        );
        assert_eq!(med(&vrf), [Some(80)], "{prefix}");

        withdraw(&mut vrf, RibType::Static, prefix);
        assert!(held(&vrf, addpath, prefix).is_empty(), "{prefix}");
        assert!(med(&vrf).is_empty(), "{prefix}");
    }
}

/// What the RIB was told to install for `prefix` last: next hop and labels.
fn installed(vrf: &mut Vrf, prefix: IpNet) -> Option<(IpAddr, usize)> {
    use crate::rib::{Message, Nexthop};
    let mut last = None;
    while let Ok(m) = vrf.rib.try_recv() {
        let (p, entry) = match m.msg {
            Message::Ipv4Add { prefix, rib } => (IpNet::V4(prefix), Some(rib)),
            Message::Ipv6Add { prefix, rib } => (IpNet::V6(prefix), Some(rib)),
            Message::Ipv4Del { prefix, .. } => (IpNet::V4(prefix), None),
            Message::Ipv6Del { prefix, .. } => (IpNet::V6(prefix), None),
            _ => continue,
        };
        assert_eq!(p, prefix);
        last = entry.map(|e| match e.nexthop {
            Nexthop::Uni(uni) => (uni.addr, uni.mpls.len()),
            other => panic!("{prefix}: {other:?}"),
        });
    }
    last
}

/// When a route of the VRF itself goes, the runner-up forwards: a CE's route
/// to its next hop, an imported one through its tunnel. It was selected and
/// announced, and the RIB kept what the VRF's own route had left there.
#[tokio::test]
async fn the_route_that_is_left_is_installed() {
    for (prefix, nh) in [
        ("10.73.4.0/24", "10.1.0.2"),
        ("2001:db8:73:4::/64", "2001:db8:1::2"),
    ] {
        let net: IpNet = prefix.parse().unwrap();
        let nh: IpAddr = nh.parse().unwrap();
        for redistributed in [true, false] {
            let what = format!("{prefix}, redistributed: {redistributed}");
            let mut vrf = Vrf::unattached("vrf-blue");
            let ce = vrf.peer("10.1.0.2", 65101, |_| {});
            let add = |vrf: &mut Vrf| match net {
                _ if redistributed => inject(vrf, RibType::Kernel, net, 0),
                IpNet::V4(p) => vrf.vrf.originate_self_network_v4(p),
                IpNet::V6(p) => vrf.vrf.originate_self_network_v6(p),
            };
            let del = |vrf: &mut Vrf| match net {
                _ if redistributed => withdraw(vrf, RibType::Kernel, net),
                IpNet::V4(p) => vrf.vrf.withdraw_self_network_v4(p),
                IpNet::V6(p) => vrf.vrf.withdraw_self_network_v6(p),
            };

            // A CE's route.
            add(&mut vrf);
            vrf.announce(ce, prefix, "65101", &nh.to_string());
            assert_ne!(installed(&mut vrf, net), Some((nh, 0)), "{what}: ours wins");
            del(&mut vrf);
            assert_eq!(installed(&mut vrf, net), Some((nh, 0)), "{what}");

            // An imported one, with a transport and a service label.
            let mut vrf = Vrf::unattached("vrf-blue");
            let egress: IpAddr = "192.168.0.2".parse().unwrap();
            let transport = [crate::rib::nht::ResolvedNexthop {
                addr: egress,
                ifindex: 7,
                labels: vec![16002],
                segs: vec![],
                seg_encap: None,
            }];
            let rd = "65002:1".parse().unwrap();
            let attr = bgp_packet::BgpAttr::new();
            let vpn = ImportSource::Vpn;
            add(&mut vrf);
            match net {
                IpNet::V4(p) => vrf
                    .vrf
                    .handle_import_v4(rd, vpn, p, attr, 100, &transport, false),
                IpNet::V6(p) => vrf
                    .vrf
                    .handle_import_v6(rd, vpn, p, attr, 100, &transport, false),
            }
            installed(&mut vrf, net);
            del(&mut vrf);
            assert_eq!(installed(&mut vrf, net), Some((egress, 2)), "{what}");
        }
    }
}
