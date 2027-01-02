//! The import and export policies of a VRF: `afi-safi {ipv4|ipv6} policy`
//! for its VPN routes and `afi-safi evpn policy` for its Type-5 ones.
use std::collections::BTreeMap;
use std::str::FromStr;

use bgp_packet::{
    BgpAttr, BgpNexthop, ExtCommunity, ExtCommunityValue, Med, PrefixSid, PrefixSidTlv,
    RouteDistinguisher,
};
use ipnet::IpNet;
use tokio::sync::mpsc;

use super::super::policy::VrfPolicyDir::{Export, Import};
use super::super::policy::VrfPolicyTable::{Evpn, Ipv4, Ipv6};
use super::ImportSource::Vpn;
use super::*;
use crate::policy::{
    EvpnRouteType, ExtCommunityMatcher, ExtCommunitySet, NumericSet, PolicyAction, PolicyList,
    PolicyRx, SetCommunityMode, SetExtCommunityConfig,
};
use crate::rib::client::{ProtoId, RibClient};

const V4: &str = "10.1.0.0/24";
const V6: &str = "2001:db8:1::/64";
const TYPE5: ImportSource = ImportSource::Evpn;
const SOO: &str = "65000:11";
/// The encapsulation (VXLAN) and the Router's MAC of a Type-5.
const VXLAN: [(u8, u8, [u8; 6]); 2] = [
    (0x03, 0x0c, [0, 0, 0, 0, 0, 8]),
    (0x06, 0x03, [2, 0, 0, 0x40, 0, 2]),
];

fn value(high_type: u8, low_type: u8, val: [u8; 6]) -> ExtCommunityValue {
    let mut v: ExtCommunityValue = RouteDistinguisher::from_str(SOO).unwrap().into();
    (v.high_type, v.low_type, v.val) = (high_type, low_type, val);
    v
}

fn soo() -> ExtCommunityValue {
    let mut v: ExtCommunityValue = RouteDistinguisher::from_str(SOO).unwrap().into();
    v.low_type = 0x03;
    v
}

fn soo_set() -> ExtCommunitySet {
    let mut set = ExtCommunitySet::default();
    set.vals
        .insert(ExtCommunityMatcher::from_str(&format!("soo:{SOO}")).unwrap());
    set
}

fn attr(med: u32, communities: &[ExtCommunityValue]) -> BgpAttr {
    BgpAttr {
        med: Some(Med::new(med)),
        nexthop: Some(BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
        ecom: Some(ExtCommunity(communities.iter().cloned().collect())),
        ..Default::default()
    }
}

/// Denies what has the Site of Origin, permits the rest.
fn no_soo() -> PolicyList {
    let mut list = PolicyList::default();
    let deny = list.entry(5);
    deny.action = PolicyAction::Deny;
    deny.ext_community_set = Some(soo_set());
    list.entry(10).action = PolicyAction::Permit;
    list
}

/// Permits all, with the Site of Origin in place of its communities.
fn set_soo() -> PolicyList {
    let mut list = permit();
    list.entry(10).set_ext_community = Some(SetExtCommunityConfig {
        name: "SOO".to_string(),
        mode: SetCommunityMode::Replace,
        resolved: Some(soo_set()),
    });
    list
}

fn permit() -> PolicyList {
    let mut list = PolicyList::default();
    list.entry(10).action = PolicyAction::Permit;
    list
}

fn set_med(med: u32) -> PolicyList {
    let mut list = permit();
    list.entry(10).med = Some(NumericSet::Set(med));
    list
}

/// What the default instance has of the VRF in the VPN and EVPN tables.
type Tables = BTreeMap<(&'static str, String), BgpAttr>;

struct Lab {
    vrf: BgpVrf,
    _inbox: BgpVrfInbox,
    global: mpsc::UnboundedReceiver<BgpGlobalMsg>,
    names: VrfPolicyNames,
    tables: Tables,
}

impl Lab {
    fn new() -> Self {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(inbound_rx));
        let ctx = ProtoContext::default_table(RibClient::new(inbound_tx, ProtoId::from_raw(0)));
        let (global_tx, global) = mpsc::unbounded_channel();
        let (_rib_tx, rib_rx) = mpsc::unbounded_channel();
        let router_id = Ipv4Addr::new(10, 0, 0, 9);
        let name = "red".to_string();
        let (vrf, _inbox) = BgpVrf::new(name, ctx, router_id, 65000, 16, global_tx, rib_rx);
        Self {
            vrf,
            _inbox,
            global,
            names: Default::default(),
            tables: Default::default(),
        }
    }

    /// A policy of the name `name` at one of the six places.
    fn bind(&mut self, table: VrfPolicyTable, dir: VrfPolicyDir, name: &str) {
        self.names
            .insert(VrfPolicyUse::new(table, dir), name.to_string());
        self.vrf
            .process_global_msg(BgpVrfMsg::Policies(self.names.clone()));
    }

    fn unbind(&mut self, table: VrfPolicyTable, dir: VrfPolicyDir) {
        self.names.remove(&VrfPolicyUse::new(table, dir));
        self.vrf
            .process_global_msg(BgpVrfMsg::Policies(self.names.clone()));
    }

    /// What the policy actor says about `name`.
    fn answer(
        &mut self,
        table: VrfPolicyTable,
        dir: VrfPolicyDir,
        name: &str,
        policy_list: Option<PolicyList>,
    ) {
        let (ident, policy_type) = VrfPolicyUse::new(table, dir).watch();
        self.vrf.process_policy_msg(PolicyRx::PolicyList {
            name: name.to_string(),
            ident,
            policy_type,
            policy_list,
        });
    }

    fn policy(&mut self, table: VrfPolicyTable, dir: VrfPolicyDir, list: PolicyList) {
        self.bind(table, dir, "P");
        self.answer(table, dir, "P", Some(list));
    }

    fn import(&mut self, source: ImportSource, prefix: &str, attr: BgpAttr) {
        let rd: RouteDistinguisher = "65001:1".parse().unwrap();
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self
                .vrf
                .handle_import_v4(rd, source, p, attr, 100, &[], false),
            IpNet::V6(p) => self
                .vrf
                .handle_import_v6(rd, source, p, attr, 100, &[], false),
        }
    }

    fn network(&mut self) {
        self.vrf.originate_self_network_v4(V4.parse().unwrap());
        self.vrf.originate_self_network_v6(V6.parse().unwrap());
    }

    fn paths(&self, prefix: &str) -> Vec<BgpRib> {
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.vrf.shard.v4.candidates(p).to_vec(),
            IpNet::V6(p) => self.vrf.shard.v6.candidates(p).to_vec(),
        }
    }

    /// The one path of the VRF to `prefix`.
    fn path(&self, prefix: &str) -> BgpRib {
        let [path] = &self.paths(prefix)[..] else {
            panic!("{prefix}: {} paths", self.paths(prefix).len());
        };
        path.clone()
    }

    /// Brings `tables` up to date. Returns what was exported or withdrawn,
    /// and the tables asked to be imported once more.
    fn told(&mut self) -> (Vec<(&'static str, String)>, Vec<VrfPolicyTable>) {
        let (mut exports, mut reimports) = (Vec::new(), Vec::new());
        while let Ok(msg) = self.global.try_recv() {
            let (to, prefix, attr) = match msg {
                BgpGlobalMsg::Export {
                    to, prefix, attr, ..
                } => (to, prefix.to_string(), Some(attr)),
                BgpGlobalMsg::ExportV6 {
                    to, prefix, attr, ..
                } => (to, prefix.to_string(), Some(attr)),
                BgpGlobalMsg::WithdrawExport { to, prefix, .. } => (to, prefix.to_string(), None),
                BgpGlobalMsg::WithdrawExportV6 { to, prefix, .. } => (to, prefix.to_string(), None),
                BgpGlobalMsg::Reimport { vrf, table } => {
                    assert_eq!(vrf, "red");
                    reimports.push(table);
                    continue;
                }
                _ => continue,
            };
            for (table, named) in [("vpn", to.vpn()), ("evpn", to.evpn())] {
                if !named {
                    continue;
                }
                let key = (table, prefix.clone());
                exports.push(key.clone());
                match &attr {
                    Some(attr) => self.tables.insert(key, attr.clone()),
                    None => self.tables.remove(&key),
                };
            }
        }
        (exports, reimports)
    }

    fn exported(&mut self) -> Vec<(&'static str, String)> {
        self.told();
        self.tables.keys().cloned().collect()
    }
}

fn on(keys: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    keys.iter().map(|(t, p)| (*t, p.to_string())).collect()
}

/// Each import policy is for the routes of its own table: a Site of Origin
/// refused there is imported from the other ones.
#[tokio::test]
async fn an_import_policy_is_for_the_routes_of_its_table() {
    for denying in [Ipv4, Ipv6, Evpn] {
        let mut lab = Lab::new();
        lab.policy(denying, Import, no_soo());
        for (table, source, prefix) in [
            (Ipv4, Vpn, V4),
            (Ipv6, Vpn, V6),
            (Evpn, TYPE5, "10.2.0.0/24"),
            (Evpn, TYPE5, "2001:db8:2::/64"),
        ] {
            lab.import(source, prefix, attr(1, &[soo()]));
            let held = lab.paths(prefix).len();
            assert_eq!(held, usize::from(table != denying), "{denying:?} {prefix}");
            lab.import(source, prefix, attr(1, &[]));
            assert_eq!(lab.paths(prefix).len(), 1, "{denying:?} {prefix}");
        }
    }
}

/// A route that comes again with what the policy denies leaves the VRF, and
/// the path from the other table stays.
#[tokio::test]
async fn a_route_denied_now_leaves_the_vrf() {
    for prefix in [V4, V6] {
        let mut lab = Lab::new();
        lab.policy(Ipv4, Import, no_soo());
        lab.policy(Ipv6, Import, no_soo());
        lab.import(Vpn, prefix, attr(1, &[]));
        lab.import(TYPE5, prefix, attr(2, &[soo()]));
        assert_eq!(lab.paths(prefix).len(), 2, "{prefix}");
        lab.import(Vpn, prefix, attr(1, &[soo()]));
        assert_eq!(lab.path(prefix).attr.med, Some(Med::new(2)), "{prefix}");
    }
}

/// The policy sets what it does on the VRF's path alone, and not what the
/// route is forwarded by.
#[tokio::test]
async fn an_import_policy_leaves_what_forwards_the_route() {
    let sid = PrefixSid {
        tlvs: vec![PrefixSidTlv::LabelIndex {
            flags: 0,
            label_index: 7,
        }],
    };
    let vxlan = VXLAN.map(|(high, low, val)| value(high, low, val));
    let mut list = set_soo();
    let entry = list.entry(10);
    entry.weight = Some(77);
    entry.set_tag = Some(88);
    entry.set_prefix_sid_label_index = Some(99);
    entry.set_next_hop = Some(crate::policy::SetNextHop::SelfAddr);
    for prefix in [V4, V6] {
        let mut lab = Lab::new();
        lab.policy(Evpn, Import, list.clone());
        let mut route = attr(1, &vxlan);
        route.prefix_sid = Some(sid.clone());
        route.nexthop = Some(BgpNexthop::Evpn("192.0.2.1".parse().unwrap()));
        lab.import(TYPE5, prefix, route);
        let path = lab.path(prefix);
        assert_eq!((path.weight, path.tag), (77, 88), "{prefix}");
        assert_eq!(path.attr.prefix_sid, Some(sid.clone()), "{prefix}");
        let ecom = path.attr.ecom.clone().unwrap();
        for v in vxlan.iter().chain([&soo()]) {
            assert!(ecom.0.contains(v), "{prefix}: {v:?}");
        }
        assert_eq!(
            path.vxlan_vtep,
            Some("192.0.2.1".parse().unwrap()),
            "{prefix}"
        );
    }
}

/// A name without a policy denies everything, until there is one. Each
/// answer has the routes of the table imported once more.
#[tokio::test]
async fn a_name_without_a_policy_denies() {
    let mut lab = Lab::new();
    lab.bind(Ipv4, Import, "P");
    assert_eq!(lab.told().1, [], "nothing to go by yet");
    lab.import(Vpn, V4, attr(1, &[]));
    assert!(lab.paths(V4).is_empty());
    lab.answer(Ipv4, Import, "P", None);
    assert_eq!(lab.told().1, [Ipv4]);
    lab.answer(Ipv4, Import, "P", Some(permit()));
    assert_eq!(lab.told().1, [Ipv4]);
    lab.import(Vpn, V4, attr(1, &[]));
    assert_eq!(lab.paths(V4).len(), 1);
    // The same policy: nothing to do.
    lab.answer(Ipv4, Import, "P", Some(permit()));
    assert_eq!(lab.told().1, []);
    lab.unbind(Ipv4, Import);
    assert_eq!(lab.told().1, [Ipv4]);
    // What the actor says to an unbinding.
    lab.answer(Ipv4, Import, "P", None);
    assert_eq!(lab.told().1, []);
    lab.import(Vpn, V4, attr(1, &[]));
    assert_eq!(lab.paths(V4).len(), 1);
}

/// With another name the policy there was is in force until the answer, and
/// the `None` for the old name is not an answer.
#[tokio::test]
async fn another_name_takes_over_when_it_is_answered() {
    let mut lab = Lab::new();
    lab.policy(Ipv6, Import, set_med(5));
    lab.told();
    lab.bind(Ipv6, Import, "Q");
    lab.answer(Ipv6, Import, "P", None);
    assert_eq!(lab.told().1, []);
    lab.import(Vpn, V6, attr(1, &[]));
    assert_eq!(lab.path(V6).attr.med, Some(Med::new(5)));
    lab.answer(Ipv6, Import, "Q", Some(set_med(6)));
    assert_eq!(lab.told().1, [Ipv6]);
    lab.import(Vpn, V6, attr(1, &[]));
    assert_eq!(lab.path(V6).attr.med, Some(Med::new(6)));
}

/// Each export policy is for the routes of its own table, those there
/// already and those that come.
#[tokio::test]
async fn an_export_policy_is_for_the_routes_of_its_table() {
    let all = on(&[("evpn", V4), ("evpn", V6), ("vpn", V4), ("vpn", V6)]);
    let deny = || {
        let mut list = permit();
        list.entry(10).action = PolicyAction::Deny;
        list
    };
    for (table, gone) in [
        (Ipv4, on(&[("vpn", V4)])),
        (Ipv6, on(&[("vpn", V6)])),
        (Evpn, on(&[("evpn", V4), ("evpn", V6)])),
    ] {
        let left: Vec<_> = all.iter().filter(|k| !gone.contains(k)).cloned().collect();
        // Bound first.
        let mut lab = Lab::new();
        lab.policy(table, Export, deny());
        lab.network();
        assert_eq!(lab.exported(), left, "{table:?}");
        // Bound to a VRF with routes: those of the table alone are told of.
        let mut lab = Lab::new();
        lab.network();
        assert_eq!(lab.exported(), all, "{table:?}");
        lab.bind(table, Export, "P");
        assert_eq!(lab.told().0, [], "{table:?}");
        lab.answer(table, Export, "P", None);
        assert_eq!(lab.told().0, gone, "{table:?}: no such policy");
        assert_eq!(lab.exported(), left, "{table:?}: no such policy");
        lab.answer(table, Export, "P", Some(permit()));
        assert_eq!(lab.told().0, gone, "{table:?}");
        assert_eq!(lab.exported(), all, "{table:?}");
        lab.answer(table, Export, "P", Some(deny()));
        assert_eq!(lab.exported(), left, "{table:?}");
        lab.unbind(table, Export);
        assert_eq!(lab.told().0, gone, "{table:?}");
        assert_eq!(lab.exported(), all, "{table:?}");
        assert_eq!(lab.told().1, [], "{table:?}");
    }
}

/// The default instance has other route targets for a table: the routes for
/// it alone come once more, through the policy, with those it adds.
#[tokio::test]
async fn the_routes_are_exported_again_when_asked() {
    let mut lab = Lab::new();
    lab.policy(Ipv4, Export, set_soo());
    lab.network();
    lab.exported();
    lab.tables.clear();
    lab.vrf.process_global_msg(BgpVrfMsg::Reexport(Ipv4));
    assert_eq!(lab.told().0, on(&[("vpn", V4)]));
    let ecom = lab.tables[&("vpn", V4.to_string())].ecom.clone().unwrap();
    assert!(ecom.0.contains(&soo()));
}

/// The gateways of one site: what goes to the fabric gets their Site of
/// Origin, and what has it does not go to the core.
#[tokio::test]
async fn a_gateway_keeps_a_route_of_its_site_from_the_core() {
    for (prefix, core) in [(V4, Ipv4), (V6, Ipv6)] {
        let mut lab = Lab::new();
        lab.vrf.reexport.gateway_pe = true;
        lab.policy(Evpn, Export, set_soo());
        lab.policy(core, Export, no_soo());
        lab.import(Vpn, prefix, attr(1, &[]));
        assert_eq!(lab.exported(), on(&[("evpn", prefix)]));
        let ecom = lab.tables[&("evpn", prefix.to_string())]
            .ecom
            .clone()
            .unwrap();
        assert!(ecom.0.contains(&soo()), "{prefix}");
        assert!(
            !lab.path(prefix)
                .attr
                .ecom
                .clone()
                .unwrap()
                .0
                .contains(&soo()),
            "{prefix}: the VRF's own path is as it was"
        );

        let mut lab = Lab::new();
        lab.vrf.reexport.gateway_pe = true;
        lab.policy(core, Export, no_soo());
        lab.import(TYPE5, prefix, attr(1, &[soo()]));
        assert_eq!(lab.paths(prefix).len(), 1, "{prefix}");
        assert_eq!(lab.exported(), []);
        lab.import(TYPE5, prefix, attr(1, &[]));
        assert_eq!(lab.exported(), on(&[("vpn", prefix)]));
    }
}

/// `match evpn route-type` in a policy of a VRF: a Type-5 is `prefix`, and
/// a VPN route is none of them. Neither has a VNI to match.
#[tokio::test]
async fn the_evpn_clauses_match_a_type5() {
    let imported = |edit: fn(&mut crate::policy::PolicyEntry)| {
        let mut list = permit();
        edit(list.entry(10));
        let mut lab = Lab::new();
        lab.policy(Ipv4, Import, list.clone());
        lab.policy(Evpn, Import, list);
        lab.import(Vpn, "10.3.0.0/24", attr(1, &[]));
        lab.import(TYPE5, "10.4.0.0/24", attr(1, &[]));
        (
            lab.paths("10.3.0.0/24").len(),
            lab.paths("10.4.0.0/24").len(),
        )
    };
    assert_eq!(imported(|_| ()), (1, 1));
    assert_eq!(
        imported(|e| e.match_evpn_route_type = Some(EvpnRouteType::Prefix)),
        (0, 1)
    );
    assert_eq!(
        imported(|e| e.match_evpn_route_type = Some(EvpnRouteType::MacIp)),
        (0, 0)
    );
    assert_eq!(imported(|e| e.match_evpn_vni = Some(100)), (0, 0));
}

/// The watch of each place says which it is, and that of a neighbor or of
/// something else is none of them.
#[test]
fn a_watch_names_its_place() {
    for table in [Ipv4, Ipv6, Evpn] {
        for dir in [Import, Export] {
            let at = VrfPolicyUse::new(table, dir);
            let (ident, policy_type) = at.watch();
            assert_eq!(VrfPolicyUse::of_watch(ident, policy_type), Some(at));
            let neighbor = crate::policy::PolicyType::PolicyListIn;
            assert_eq!(VrfPolicyUse::of_watch(ident, neighbor), None);
        }
    }
}

fn local_vrf_decision(
    policies: &VrfPolicies,
    source: Option<&str>,
    prefix: &str,
) -> Option<PolicyDecision> {
    let prefix: IpNet = prefix.parse().unwrap();
    let at = VrfPolicyUse::new(VrfPolicyTable::of(prefix, Vpn), Import);
    policies.apply(
        at,
        prefix,
        PolicyRoute {
            source_vrf: source,
            attr: BgpAttr {
                com: Some(bgp_packet::Community::from([123u32])),
                ..Default::default()
            },
            weight: 0,
            tag: 0,
            rpki: Default::default(),
        },
    )
}

#[test]
fn local_vrf_source_and_prefix_must_both_match_even_in_a_called_policy() {
    use crate::policy::{CommunitySet, PrefixSet, SetCommunityConfig};
    let mut policies = VrfPolicies::default();
    let mut defaults = PrefixSet::default();
    for prefix in ["0.0.0.0/0", "::/0"] {
        defaults.entry(prefix.parse().unwrap()).eq = Some(0);
    }
    let mut communities = CommunitySet::default();
    communities.vals.insert("no-export".parse().unwrap());
    let mut filter = permit();
    let entry = filter.entry(10);
    entry.match_source_vrf = Some("internet".into());
    entry.prefix_set_name = Some("DEFAULTS".into());
    entry.prefix_set = Some(defaults);
    entry.set_community = Some(SetCommunityConfig {
        name: "LOCAL".into(),
        mode: SetCommunityMode::Additive,
        resolved: Some(communities),
    });
    let mut caller = permit();
    caller.entry(10).call_name = Some("filter".into());
    caller.entry(10).call_policy = Some(Arc::new(filter));
    let names: VrfPolicyNames = [Ipv4, Ipv6]
        .into_iter()
        .map(|t| (VrfPolicyUse::new(t, Import), "P".into()))
        .collect();
    assert!(local_vrf_decision(&policies, Some("internet"), V4).is_some());
    policies.bind(&names);
    for (at, name) in names {
        let (default, other) = if at.table == Ipv4 {
            ("0.0.0.0/0", V4)
        } else {
            ("::/0", V6)
        };
        assert!(local_vrf_decision(&policies, Some("internet"), default).is_none());
        assert!(policies.resolve(at, &name, Some(caller.clone())));
        let result = local_vrf_decision(&policies, Some("internet"), default).unwrap();
        let com = result.attr.com.unwrap();
        assert!(com.contains(&123));
        assert!(com.contains(&bgp_packet::CommunityValue::NO_EXPORT.value()));
        assert!(local_vrf_decision(&policies, None, default).is_none());
        assert!(local_vrf_decision(&policies, Some("tenant"), default).is_none());
        assert!(local_vrf_decision(&policies, Some("internet"), other).is_none());
        assert!(policies.resolve(at, &name, None));
        assert!(local_vrf_decision(&policies, Some("internet"), default).is_none());
    }
}

#[test]
fn local_vrf_host_exclusions_follow_policy_and_set_changes() {
    use crate::policy::PrefixSet;
    for (table, range, host, other) in [
        (Ipv4, "203.0.113.0/27", "203.0.113.25/32", "203.0.113.26/32"),
        (
            Ipv6,
            "2001:db8:2f:ff00::/56",
            "2001:db8:2f:ff00::8/128",
            "2001:db8:2f:ff00::9/128",
        ),
    ] {
        let mut policies = VrfPolicies::default();
        let at = VrfPolicyUse::new(table, Import);
        policies.bind(&[(at, "P".into())].into());
        let mut list = PolicyList::default();
        let deny = list.entry(10);
        deny.action = PolicyAction::Deny;
        deny.match_source_vrf = Some("internet".into());
        deny.prefix_set_name = Some("EXCLUDED".into());
        let allow = list.entry(20);
        allow.action = PolicyAction::Permit;
        allow.match_source_vrf = Some("internet".into());
        allow.prefix_set_name = Some("PUBLIC".into());
        let mut public = PrefixSet::default();
        public.entry(range.parse().unwrap());
        allow.prefix_set = Some(public);
        list.entry(30).action = PolicyAction::Deny;
        let allowed = |p: &VrfPolicies, net| local_vrf_decision(p, Some("internet"), net).is_some();
        for (excluded, admitted) in [(host, other), (other, host)] {
            let mut set = PrefixSet::default();
            set.entry(excluded.parse().unwrap());
            list.entry(10).prefix_set = Some(set);
            assert!(policies.resolve(at, "P", Some(list.clone())));
            assert!(!allowed(&policies, excluded));
            assert!(allowed(&policies, admitted));
            assert!(local_vrf_decision(&policies, Some("other"), admitted).is_none());
        }
        list.entry(20).prefix_set = None;
        assert!(policies.resolve(at, "P", Some(list)));
        assert!(!allowed(&policies, host));
    }
}
