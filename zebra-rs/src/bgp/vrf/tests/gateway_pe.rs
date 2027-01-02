//! The task of a `gateway-pe` VRF sends what it imported from one side to
//! the other side alone (RFC 10039): an EVPN route to the VPN table, a VPN
//! route to the EVPN table. A route of its own goes to both.
use bgp_packet::{BgpAttr, ClusterList, Med, OriginatorId, RouteDistinguisher};
use ipnet::IpNet;
use tokio::sync::mpsc;

use super::ImportSource::{Evpn, Vpn};
use super::*;
use crate::rib::client::{ProtoId, RibClient};

pub(super) const PREFIXES: [&str; 2] = ["10.2.0.0/24", "2001:db8:2::/64"];

pub(super) struct Vrf {
    pub vrf: BgpVrf,
    _inbox: BgpVrfInbox,
    pub global: mpsc::UnboundedReceiver<BgpGlobalMsg>,
}

/// What the VPN and the EVPN table have of the VRF: a route by its MED, or
/// none.
type Tables = (Option<u32>, Option<u32>);

impl Vrf {
    pub fn new(reexport: Reexport) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(inbound_rx));
        let ctx = ProtoContext::default_table(RibClient::new(inbound_tx, ProtoId::from_raw(0)));
        let (global_tx, global) = mpsc::unbounded_channel();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let router_id = Ipv4Addr::new(10, 0, 0, 9);
        let (mut vrf, _inbox) = BgpVrf::new(
            "red".to_string(),
            ctx,
            router_id,
            65000,
            16,
            global_tx,
            rib_rx,
        );
        vrf.reexport = reexport;
        Self {
            vrf,
            _inbox,
            global,
        }
    }

    fn import(&mut self, rd: &str, source: ImportSource, prefix: &str, med: u32) {
        let attr = BgpAttr {
            med: Some(Med::new(med)),
            ..Default::default()
        };
        self.import_attr(rd, source, prefix, attr);
    }

    pub fn import_attr(&mut self, rd: &str, source: ImportSource, prefix: &str, attr: BgpAttr) {
        self.import_via(rd, source, prefix, attr, false);
    }

    /// `via_ibgp`: an iBGP peer sent the route.
    pub fn import_via(
        &mut self,
        rd: &str,
        source: ImportSource,
        prefix: &str,
        attr: BgpAttr,
        via_ibgp: bool,
    ) {
        let rd: RouteDistinguisher = rd.parse().unwrap();
        let transport = [crate::rib::nht::ResolvedNexthop {
            addr: "192.0.2.1".parse().unwrap(),
            ifindex: 2,
            labels: vec![1001],
            segs: Vec::new(),
            seg_encap: None,
        }];
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self
                .vrf
                .handle_import_v4(rd, source, p, attr, 100, &transport, via_ibgp),
            IpNet::V6(p) => self
                .vrf
                .handle_import_v6(rd, source, p, attr, 100, &transport, via_ibgp),
        }
    }

    pub fn withdraw_import(&mut self, rd: &str, source: ImportSource, prefix: &str) {
        let rd: RouteDistinguisher = rd.parse().unwrap();
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.vrf.handle_withdraw_import(rd, source, p),
            IpNet::V6(p) => self.vrf.handle_withdraw_import_v6(rd, source, p),
        }
    }

    pub fn network(&mut self, prefix: &str, there: bool) {
        match (prefix.parse().unwrap(), there) {
            (IpNet::V4(p), true) => self.vrf.originate_self_network_v4(p),
            (IpNet::V6(p), true) => self.vrf.originate_self_network_v6(p),
            (IpNet::V4(p), false) => self.vrf.withdraw_self_network_v4(p),
            (IpNet::V6(p), false) => self.vrf.withdraw_self_network_v6(p),
        }
    }

    /// `tables` after what the VRF has told the default instance since. A
    /// route without a MED is 0.
    fn apply(&mut self, tables: &mut Tables) {
        while let Ok(msg) = self.global.try_recv() {
            let (to, route) = match msg {
                BgpGlobalMsg::Export { to, attr, .. } | BgpGlobalMsg::ExportV6 { to, attr, .. } => {
                    (to, Some(attr.med.map_or(0, |m| m.med)))
                }
                BgpGlobalMsg::WithdrawExport { to, .. }
                | BgpGlobalMsg::WithdrawExportV6 { to, .. } => (to, None),
                _ => continue,
            };
            if to.vpn() {
                tables.0 = route;
            }
            if to.evpn() {
                tables.1 = route;
            }
        }
    }
}

pub(super) fn gateway() -> Reexport {
    Reexport {
        gateway_pe: true,
        ..Default::default()
    }
}

/// One prefix from both sides under one RD: the winner's source decides the
/// table, and a change of winner takes the route out of the other.
#[tokio::test]
async fn a_gateway_exports_an_import_to_the_other_side_alone() {
    for prefix in PREFIXES {
        let mut red = Vrf::new(gateway());
        let mut tables = (None, None);

        red.import("65011:1", Vpn, prefix, 70);
        red.apply(&mut tables);
        assert_eq!(tables, (None, Some(70)), "{prefix}: from the core");

        // Of two equal imports the EVPN one wins.
        red.import("65011:1", Evpn, prefix, 70);
        red.apply(&mut tables);
        assert_eq!(tables, (Some(70), None), "{prefix}: from the fabric");

        red.withdraw_import("65011:1", Evpn, prefix);
        red.apply(&mut tables);
        assert_eq!(tables, (None, Some(70)), "{prefix}: the core's again");

        red.withdraw_import("65011:1", Vpn, prefix);
        red.apply(&mut tables);
        assert_eq!(tables, (None, None), "{prefix}: none is left");
    }
}

/// A route of the VRF's own goes to both sides, beside an import too.
#[tokio::test]
async fn a_gateway_exports_its_own_route_to_both_sides() {
    for prefix in PREFIXES {
        let mut red = Vrf::new(gateway());
        let mut tables = (None, None);
        red.import("65011:1", Evpn, prefix, 70);
        red.network(prefix, true);
        red.apply(&mut tables);
        assert_eq!(tables, (Some(0), Some(0)), "{prefix}");

        red.network(prefix, false);
        red.apply(&mut tables);
        assert_eq!(tables, (Some(70), None), "{prefix}: the import again");
    }
}

/// `inter-as-hybrid` relays between VPN domains: an import goes to both
/// tables, whichever it came from. With `gateway-pe` as well, only the
/// Type-5 routes are kept from going back.
#[tokio::test]
async fn an_inter_as_hybrid_vrf_exports_every_import() {
    let both = Reexport {
        inter_as_hybrid: true,
        gateway_pe: true,
    };
    let hybrid = Reexport {
        inter_as_hybrid: true,
        gateway_pe: false,
    };
    for (reexport, source, want) in [
        (hybrid, Vpn, (Some(70), Some(70))),
        (hybrid, Evpn, (Some(70), Some(70))),
        (both, Vpn, (Some(70), Some(70))),
        (both, Evpn, (Some(70), None)),
        (Reexport::default(), Vpn, (None, None)),
        (Reexport::default(), Evpn, (None, None)),
    ] {
        for prefix in PREFIXES {
            let mut red = Vrf::new(reexport);
            let mut tables = (None, None);
            red.import("65011:1", source, prefix, 70);
            red.apply(&mut tables);
            assert_eq!(tables, want, "{prefix} {reexport:?} {source:?}");
        }
    }
}

#[tokio::test]
async fn local_import_requires_installation_and_keeps_the_own_vpn_path() {
    use crate::bgp::vrf::local::{LocalCandidate, LocalPath};
    let task = Vrf::new(Reexport::default());
    let exporter = task.vrf.exporter();
    let p: ipnet::Ipv4Net = PREFIXES[0].parse().unwrap();
    let own = task.vrf.self_originated_rib(p.into(), Default::default());
    let mut imported = own.clone();
    imported.remote_id = LOCAL_ID_BASE;
    imported.vrf_imported = true;
    let mut attr = crate::bgp::inst::tag_attr_with_export_rts(
        Default::default(),
        &["65000:99".parse().unwrap()].into(),
    );
    attr.med = Some(Med::new(42));
    imported.attr = Arc::new(attr);
    let path = Arc::new(LocalPath {
        source: "blue".into(),
        table_id: 20,
        generation: 1,
        revision: 2,
        winner: own.clone(),
        transport: vec![],
    });
    for (installed, reachable) in [(false, true), (true, false), (true, true)] {
        imported.nexthop_reachable = reachable;
        imported.local_import = Some(Arc::new(LocalCandidate {
            path: path.clone(),
            installed,
        }));
        let selected = std::slice::from_ref(&imported);
        let candidates = std::slice::from_ref(&own);
        let routes = vrf_exports_policed(&exporter, ExportTo::Both, p, selected, candidates);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].0, ExportTo::Vpn);
        assert!(routes[0].1.as_ref().unwrap().attr.med.is_none());
        assert_eq!(routes[1].0, ExportTo::LocalEvpn);
        assert!(!routes[1].0.vpn());
        assert_eq!(routes[1].1.is_some(), installed && reachable);
        if let Some(Sent { attr, .. }) = &routes[1].1 {
            assert_eq!(attr.med.as_ref().unwrap().med, 42);
            assert!(attr.ecom.as_ref().is_none_or(|e| e.0.is_empty()));
        }
        let replay = vrf_exports_policed(&exporter, ExportTo::Evpn, p, selected, &[]);
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].0, ExportTo::LocalEvpn);
    }
}

/// An import that came through a route reflector goes out as a new route of
/// this VRF: without the reflection path (RFC 4456), by which the reflector
/// would drop it, and with its other attributes.
#[tokio::test]
async fn a_re_exported_import_has_no_reflection_path() {
    let hybrid = Reexport {
        inter_as_hybrid: true,
        gateway_pe: false,
    };
    let reflected = BgpAttr {
        med: Some(Med::new(70)),
        originator_id: Some(OriginatorId::new(Ipv4Addr::new(10, 0, 0, 2))),
        cluster_list: Some(ClusterList {
            list: vec![Ipv4Addr::new(10, 0, 0, 8)],
        }),
        ..Default::default()
    };
    for reexport in [gateway(), hybrid] {
        for source in [Vpn, Evpn] {
            for prefix in PREFIXES {
                let what = format!("{prefix} {reexport:?} {source:?}");
                let mut red = Vrf::new(reexport);
                red.import_attr("65011:1", source, prefix, reflected.clone());
                let mut exports = 0;
                while let Ok(msg) = red.global.try_recv() {
                    let (BgpGlobalMsg::Export { attr, .. } | BgpGlobalMsg::ExportV6 { attr, .. }) =
                        msg
                    else {
                        continue;
                    };
                    exports += 1;
                    assert_eq!(attr.originator_id, None, "{what}");
                    assert_eq!(attr.cluster_list, None, "{what}");
                    assert_eq!(attr.med, Some(Med::new(70)), "{what}");
                }
                assert_eq!(exports, 1, "{what}");
            }
        }
    }
}
