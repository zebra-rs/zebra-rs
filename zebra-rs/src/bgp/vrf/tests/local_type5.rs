//! The Type-5 routes a VRF makes of local imports (#3031), once those are
//! installed. Nothing installs them yet: [`Task::install`] stands for it.
use bgp_packet::{BgpAttr, DPath, LocalPref, Med};
use ipnet::IpNet;
use std::collections::BTreeMap;
use tokio::sync::mpsc::UnboundedReceiver;

use super::super::domains::DomainIds;
use super::super::local::{Family, LocalCandidate, LocalPath};
use super::ImportSource::{Evpn, Vpn};
use super::gateway_pe_tests::{PREFIXES, gateway};
use super::*;

const LOCAL: u32 = 42;
const OTHER: u32 = 70;

struct Task {
    vrf: BgpVrf,
    rx: UnboundedReceiver<BgpGlobalMsg>,
    /// What the VPN and the EVPN table have of the VRF, by MED, and the
    /// D-PATH of the Type-5.
    vpn: Option<u32>,
    evpn: Option<u32>,
    d_path: Option<DPath>,
}

fn attr(med: u32, pref: Option<u32>) -> BgpAttr {
    BgpAttr {
        med: Some(Med::new(med)),
        local_pref: pref.map(LocalPref::new),
        ..Default::default()
    }
}

impl Task {
    fn new(name: &str, table: u32, reexport: Reexport) -> Self {
        let (mut vrf, rx) = super::tests::export_test_vrf(name, table);
        vrf.reexport = reexport;
        vrf.local_watch(Family::V4, Some(1));
        vrf.local_watch(Family::V6, Some(1));
        Task {
            vrf,
            rx,
            vpn: None,
            evpn: None,
            d_path: None,
        }
    }

    fn import(&mut self, rd: &str, source: ImportSource, prefix: &str, attr: BgpAttr) {
        let (rd, via) = (
            rd.parse().unwrap(),
            super::tests::transport("192.0.2.1", 16),
        );
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self
                .vrf
                .handle_import_v4(rd, source, p, attr, 100, &via, true),
            IpNet::V6(p) => self
                .vrf
                .handle_import_v6(rd, source, p, attr, 100, &via, true),
        }
    }

    fn withdraw(&mut self, rd: &str, source: ImportSource, prefix: &str) {
        let rd = rd.parse().unwrap();
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.vrf.handle_withdraw_import(rd, source, p),
            IpNet::V6(p) => self.vrf.handle_withdraw_import_v6(rd, source, p),
        }
    }

    fn network(&mut self, prefix: &str) {
        match prefix.parse().unwrap() {
            IpNet::V4(p) => self.vrf.originate_self_network_v4(p),
            IpNet::V6(p) => self.vrf.originate_self_network_v6(p),
        }
    }

    /// Select and export again, as after any change that is handled.
    fn refresh(&mut self, prefix: &str) {
        let exporter = self.vrf.exporter();
        match prefix.parse().unwrap() {
            IpNet::V4(p) => {
                let selected = self.vrf.shard.v4.select_best_path(p);
                vrf_export_best_v4(&exporter, p, &selected, self.vrf.shard.v4.candidates(p));
            }
            IpNet::V6(p) => {
                let selected = self.vrf.shard.v6.select_best_path(p);
                vrf_export_best_v6(&exporter, p, &selected, self.vrf.shard.v6.candidates(p));
            }
        }
    }

    fn local_row(&self, prefix: &str) -> Option<BgpRib> {
        let rows = match prefix.parse().unwrap() {
            IpNet::V4(p) => self.vrf.shard.v4.candidates(p),
            IpNet::V6(p) => self.vrf.shard.v6.candidates(p),
        };
        rows.iter().find(|r| r.local_import.is_some()).cloned()
    }

    fn local_import(&mut self, source: &str, prefix: &str, path: Option<Arc<LocalPath>>) {
        self.vrf
            .local_import(source.into(), prefix.parse().unwrap(), path);
    }

    /// The local import is in the FIB: what an installer has to do then.
    fn install(&mut self, prefix: &str, weight: u32) {
        let mut row = self.local_row(prefix).expect("a local import");
        let path = row.local_import.as_ref().unwrap().path.clone();
        row.local_import = Some(Arc::new(LocalCandidate {
            path,
            installed: true,
        }));
        row.nexthop_reachable = true;
        row.weight = weight;
        match prefix.parse().unwrap() {
            IpNet::V4(p) => drop(self.vrf.shard.v4.update(p, row)),
            IpNet::V6(p) => drop(self.vrf.shard.v6.update(p, row)),
        }
        self.refresh(prefix);
    }

    /// The tables after what the VRF told the default instance since.
    fn told(&mut self) -> (Option<u32>, Option<u32>) {
        while let Ok(msg) = self.rx.try_recv() {
            let (to, attr) = match msg {
                BgpGlobalMsg::Export { to, attr, .. } | BgpGlobalMsg::ExportV6 { to, attr, .. } => {
                    (to, Some(attr))
                }
                BgpGlobalMsg::WithdrawExport { to, .. }
                | BgpGlobalMsg::WithdrawExportV6 { to, .. } => (to, None),
                BgpGlobalMsg::LocalType5 { import, .. } => (ExportTo::Evpn, Some(import.attr)),
                _ => continue,
            };
            let med = attr.as_ref().map(|a| a.med.as_ref().map_or(0, |m| m.med));
            if to.vpn() {
                self.vpn = med;
            }
            if to.evpn() {
                self.evpn = med;
                self.d_path = attr.and_then(|a| a.d_path);
            }
        }
        (self.vpn, self.evpn)
    }
}

/// What VRF core publishes of a route it imported from `source`.
pub(super) fn published(source: ImportSource, prefix: &str, attr: BgpAttr) -> Arc<LocalPath> {
    let mut core = Task::new("core", 10, Reexport::default());
    core.import("65011:1", source, prefix, attr);
    core.vrf.publish_local_changes();
    let mut path = None;
    while let Ok(msg) = core.rx.try_recv() {
        if let BgpGlobalMsg::Local(update) = msg {
            path = update.path;
        }
    }
    path.expect("a publication")
}

fn with_local(reexport: Reexport, prefix: &str) -> Task {
    let mut task = Task::new("tenant", 20, reexport);
    task.local_import(
        "core",
        prefix,
        Some(published(Evpn, prefix, attr(LOCAL, None))),
    );
    task
}

/// Finding 1.
#[tokio::test]
async fn f1a_type5_goes_when_a_fabric_route_takes_over() {
    for prefix in PREFIXES {
        let mut task = with_local(Reexport::default(), prefix);
        task.install(prefix, 0);
        assert_eq!(task.told(), (None, Some(LOCAL)), "control {prefix}");
        task.import("65012:1", Evpn, prefix, attr(OTHER, Some(300)));
        assert_eq!(task.told(), (None, None), "{prefix}");
    }
}

#[tokio::test]
async fn f1b_type5_comes_when_the_local_import_is_best_again() {
    for prefix in PREFIXES {
        let mut task = with_local(Reexport::default(), prefix);
        task.import("65012:1", Evpn, prefix, attr(OTHER, Some(300)));
        task.install(prefix, 0);
        assert_eq!(task.told(), (None, None), "control {prefix}");
        task.withdraw("65012:1", Evpn, prefix);
        assert_eq!(task.told(), (None, Some(LOCAL)), "{prefix}");
    }
}

/// Finding 2.
#[tokio::test]
async fn f2_type5_goes_when_the_source_withdraws() {
    for prefix in PREFIXES {
        let mut task = with_local(Reexport::default(), prefix);
        task.install(prefix, 0);
        assert_eq!(task.told(), (None, Some(LOCAL)), "control {prefix}");
        task.local_import("core", prefix, None);
        assert!(task.local_row(prefix).is_none(), "the candidate is gone");
        let after = task.told();
        task.evpn = None;
        task.vrf.reexport_table(VrfPolicyTable::Evpn, |_| true);
        let replay = task.told();
        assert_eq!((after, replay), ((None, None), (None, None)), "{prefix}");
    }
}

/// Finding 3: the looped half. The VRF's own route stays in both tables
/// beside a looped import from the fabric or the core.
#[tokio::test]
async fn f3_own_type5_stays_beside_a_looped_local_import() {
    let ids = ids();
    let mut looped = attr(LOCAL, None);
    ids.domains().unwrap().leave(&mut looped, Some(Vpn));
    for prefix in PREFIXES {
        for source in [Some(Vpn), Some(Evpn), None] {
            let mut task = Task::new("tenant", 20, gateway());
            task.vrf.domains = ids.domains();
            task.network(prefix);
            assert_eq!(task.told(), (Some(0), Some(0)), "control {prefix}");
            match source {
                Some(source) => {
                    let mut looped = looped.clone();
                    looped.local_pref = Some(LocalPref::new(300));
                    task.import("65012:1", source, prefix, looped);
                }
                None => {
                    let path = published(Evpn, prefix, looped.clone());
                    task.local_import("core", prefix, Some(path));
                    // As an import route-map's `set weight` has it.
                    task.install(prefix, 65000);
                }
            }
            assert_eq!(task.told(), (Some(0), Some(0)), "{prefix} {source:?}");
        }
    }
}

/// Finding 3: the pending half. Can a pending local import be selected?
#[tokio::test]
async fn f3_a_pending_local_import_is_never_selected() {
    for prefix in PREFIXES {
        let mut task = with_local(Reexport::default(), prefix);
        task.refresh(prefix);
        assert!(task.local_row(prefix).unwrap().local_import_pending());
        assert!(task.vrf.shard.v4.1.iter().next().is_none());
        assert!(task.vrf.shard.v6.1.iter().next().is_none());
        task.network(prefix);
        assert_eq!(task.told(), (Some(0), Some(0)), "{prefix}");
    }
}

fn ids() -> DomainIds {
    DomainIds {
        evpn: Some("6500:1".parse().unwrap()),
        vpn: Some("6500:2".parse().unwrap()),
        local: None,
    }
}

/// Finding 5: a route of the core, taken from it directly or through a local
/// VRF, and then a second gateway of the same domains.
#[tokio::test]
async fn f5_type5_of_a_leaked_core_route_names_the_core() {
    for prefix in PREFIXES {
        let mut result = BTreeMap::new();
        for direct in [true, false] {
            let mut task = Task::new("tenant", 20, gateway());
            task.vrf.domains = ids().domains();
            if direct {
                task.import("65011:1", Vpn, prefix, attr(LOCAL, None));
            } else {
                let path = published(Vpn, prefix, attr(LOCAL, None));
                task.local_import("core", prefix, Some(path));
                task.install(prefix, 0);
            }
            assert_eq!(task.told(), (None, Some(LOCAL)), "control {prefix}");
            let mut second = Task::new("tenant", 20, gateway());
            second.vrf.domains = ids().domains();
            let mut sent = attr(LOCAL, None);
            sent.d_path = task.d_path.clone();
            second.import("65020:1", Evpn, prefix, sent);
            let back_to_core = second.told().0;
            result.insert(direct, (task.d_path.is_some(), back_to_core));
        }
        assert_eq!(result[&true], (true, None), "control {prefix}");
        assert_eq!(result[&false], (true, None), "{prefix}");
    }
}

/// Finding 6.
#[tokio::test]
async fn f6_a_replay_of_the_same_publication_changes_nothing() {
    for prefix in PREFIXES {
        let mut task = Task::new("tenant", 20, gateway());
        let path = published(Vpn, prefix, attr(LOCAL, None));
        task.local_import("core", prefix, Some(path.clone()));
        task.install(prefix, 0);
        assert_eq!(task.told(), (None, Some(LOCAL)), "control {prefix}");
        // `LocalImports::replay`, after a change of the import policy.
        task.local_import("core", prefix, Some(path));
        let pending = task.local_row(prefix).unwrap().local_import_pending();
        // A worse route comes, and the prefix is selected anew.
        task.import("65012:1", Vpn, prefix, attr(OTHER, Some(50)));
        assert_eq!(
            (pending, task.told()),
            (false, (None, Some(LOCAL))),
            "{prefix}"
        );
    }
}

/// Finding 4: red and blue import each other on two PEs of one iBGP fabric.
/// Each step is followed through in full, as if findings 1, 2 and 6 were
/// fixed, until nothing is left to tell. What is told twice counts once, as
/// `LocalImports::publish` has it.
struct Fabric {
    pes: [[Task; 2]; 2],
    prefix: &'static str,
    published: BTreeMap<(usize, usize), Option<(Arc<BgpAttr>, u32)>>,
    sent: BTreeMap<(usize, usize), Option<BgpAttr>>,
}

impl Fabric {
    fn step(&mut self, pe: usize, v: usize, msg: BgpGlobalMsg) -> bool {
        let prefix = self.prefix;
        let (to, attr, via_ibgp) = match msg {
            BgpGlobalMsg::Local(update) => {
                let winner = update.path.as_ref().map(|p| &p.winner);
                let key = winner.map(|w| (w.attr.clone(), w.remote_id));
                let old = self.published.insert((pe, v), key.clone());
                if old.unwrap_or(None) == key {
                    return false;
                }
                let dest = &mut self.pes[pe][1 - v];
                dest.local_import(["red", "blue"][v], prefix, update.path);
                match key {
                    Some(_) => dest.install(prefix, 0),
                    None => dest.refresh(prefix),
                }
                return true;
            }
            BgpGlobalMsg::Export {
                to, attr, via_ibgp, ..
            }
            | BgpGlobalMsg::ExportV6 {
                to, attr, via_ibgp, ..
            } => (to, Some(attr), via_ibgp),
            BgpGlobalMsg::WithdrawExport { to, .. } | BgpGlobalMsg::WithdrawExportV6 { to, .. } => {
                (to, None, false)
            }
            BgpGlobalMsg::LocalType5 { import, .. } => {
                (ExportTo::Evpn, Some(import.attr), import.via_ibgp)
            }
            _ => return false,
        };
        if !to.evpn() {
            return false;
        }
        // The peer is an iBGP one.
        let attr = attr.filter(|_| !via_ibgp);
        let old = self.sent.insert((pe, v), attr.clone());
        if old.unwrap_or(None) == attr {
            return false;
        }
        let rd = format!("65000:{}{}", pe + 1, v + 1);
        let dest = &mut self.pes[1 - pe][v];
        match attr {
            Some(attr) => dest.import(&rd, Evpn, prefix, attr),
            None => dest.withdraw(&rd, Evpn, prefix),
        }
        dest.refresh(prefix);
        true
    }

    /// The rounds until all is quiet.
    fn settle(&mut self) -> Option<usize> {
        (0..60).find(|_| {
            let mut quiet = true;
            for (pe, v) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                self.pes[pe][v].vrf.publish_local_changes();
                while let Ok(msg) = self.pes[pe][v].rx.try_recv() {
                    quiet &= !self.step(pe, v, msg);
                }
            }
            quiet
        })
    }

    fn rows(&self) -> Vec<usize> {
        let tasks = self.pes.iter().flatten();
        tasks
            .map(|t| match self.prefix.parse().unwrap() {
                IpNet::V4(p) => t.vrf.shard.v4.candidates(p).len(),
                IpNet::V6(p) => t.vrf.shard.v6.candidates(p).len(),
            })
            .collect()
    }
}

/// `to_both`: the origin's route comes to both PEs, or the second gets it
/// late (its RT was added later, say).
#[tokio::test]
async fn f4_the_fabric_loses_a_route_its_origin_withdrew() {
    for prefix in PREFIXES {
        let mut ghosts = Vec::new();
        for late in [false, true] {
            let task = |(name, table)| Task::new(name, table, Reexport::default());
            let mut fabric = Fabric {
                pes: [0, 1].map(|_| [("red", 10), ("blue", 20)].map(task)),
                prefix,
                published: BTreeMap::new(),
                sent: BTreeMap::new(),
            };
            for pe in [0, 1] {
                let red = &mut fabric.pes[pe][0];
                red.import("65011:1", Evpn, prefix, attr(LOCAL, None));
                red.refresh(prefix);
                if late {
                    assert!(fabric.settle().is_some(), "control: {prefix} settles");
                }
            }
            assert!(fabric.settle().is_some(), "control: {prefix} settles");
            assert!(fabric.rows().iter().all(|n| *n > 0), "control: all have it");
            for pe in [0, 1] {
                let red = &mut fabric.pes[pe][0];
                red.withdraw("65011:1", Evpn, prefix);
                red.refresh(prefix);
            }
            let settled = fabric.settle();
            ghosts.push((late, settled, fabric.rows()));
        }
        let gone = |(_, settled, rows): &(bool, Option<usize>, Vec<usize>)| {
            settled.is_some() && rows.iter().all(|n| *n == 0)
        };
        assert!(ghosts.iter().all(gone), "{prefix}: {ghosts:?}");
    }
}

#[tokio::test]
async fn replacement_needs_its_own_installation() {
    for prefix in PREFIXES {
        for restart in [false, true] {
            let mut task = with_local(Reexport::default(), prefix);
            task.install(prefix, 0);
            assert_eq!(task.told(), (None, Some(LOCAL)));
            let mut next = published(Evpn, prefix, attr(OTHER, None));
            let path = Arc::get_mut(&mut next).unwrap();
            if restart {
                path.generation += 1;
            } else {
                path.revision += 1;
            }
            task.local_import("core", prefix, Some(next));
            assert!(task.local_row(prefix).unwrap().local_import_pending());
            assert_eq!(task.told(), (None, None));
            task.install(prefix, 0);
            assert_eq!(task.told(), (None, Some(OTHER)));
        }
    }
}

/// The last export to the VPN or the EVPN table since: its MED and whether it
/// is kept from iBGP peers, or `None` for a withdrawal.
fn last(task: &mut Task, evpn: bool) -> Option<(u32, bool)> {
    let of = |to: ExportTo| if evpn { to.evpn() } else { to.vpn() };
    let mut last = Err("nothing exported");
    while let Ok(msg) = task.rx.try_recv() {
        match msg {
            BgpGlobalMsg::Export {
                to, attr, via_ibgp, ..
            }
            | BgpGlobalMsg::ExportV6 {
                to, attr, via_ibgp, ..
            } if of(to) => last = Ok(Some((attr.med.map_or(0, |m| m.med), via_ibgp))),
            BgpGlobalMsg::WithdrawExport { to, .. } | BgpGlobalMsg::WithdrawExportV6 { to, .. }
                if of(to) =>
            {
                last = Ok(None)
            }
            BgpGlobalMsg::LocalType5 { import, .. } if evpn => {
                let med = import.attr.med.map_or(0, |m| m.med);
                last = Ok(Some((med, import.via_ibgp)))
            }
            _ => {}
        }
    }
    last.unwrap()
}

/// Only a fabric route an iBGP peer sent is kept from the iBGP peers of the
/// fabric when it is leaked, not one from the core or from an iBGP CE.
#[tokio::test]
async fn g2_a_leak_from_the_core_or_a_ce_goes_to_ibgp_peers() {
    let mut failed = Vec::new();
    for prefix in PREFIXES {
        let fabric = published(Evpn, prefix, attr(LOCAL, None));
        let core = published(Vpn, prefix, attr(LOCAL, None));
        let mut winner = core.winner.clone();
        winner.typ = crate::bgp::route::BgpRibType::IBGP;
        (winner.vrf_imported, winner.via_ibgp, winner.remote_id) = (false, false, 0);
        let ce = Arc::new(LocalPath {
            source: core.source.clone(),
            table_id: core.table_id,
            winner,
            generation: core.generation,
            revision: core.revision,
            transport: core.transport.clone(),
        });
        for (what, path, kept) in [
            ("fabric", fabric, true),
            ("core", core, false),
            ("CE", ce, false),
        ] {
            let mut task = Task::new("tenant", 20, Reexport::default());
            task.local_import("core", prefix, Some(path));
            task.install(prefix, 0);
            let got = last(&mut task, true);
            if got != Some((LOCAL, kept)) {
                failed.push((prefix, what, got));
            }
        }
        // The same core route, imported by a gateway directly.
        let mut task = Task::new("tenant", 20, gateway());
        task.import("65011:1", Vpn, prefix, attr(LOCAL, None));
        assert_eq!(last(&mut task, true), Some((LOCAL, false)), "control");
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Beside a leak that iBGP peers may not have, the VRF's own route is sent.
#[tokio::test]
async fn g3_the_own_type5_stays_beside_a_leak_from_ibgp() {
    for prefix in PREFIXES {
        let mut task = Task::new("tenant", 20, Reexport::default());
        task.network(prefix);
        assert_eq!(last(&mut task, true), Some((0, false)), "control {prefix}");
        let path = published(Evpn, prefix, attr(LOCAL, None));
        task.local_import("core", prefix, Some(path));
        task.install(prefix, 65000);
        assert_eq!(last(&mut task, true), Some((0, false)), "{prefix}");
    }
}

/// A fabric route still goes to the core when a leak is the best path.
#[tokio::test]
async fn g7_a_fabric_route_is_relayed_beside_a_leak() {
    let hybrid = Reexport {
        inter_as_hybrid: true,
        ..Default::default()
    };
    let mut failed = Vec::new();
    for prefix in PREFIXES {
        for (what, reexport) in [("gateway", gateway()), ("hybrid", hybrid)] {
            let mut task = Task::new("tenant", 20, reexport);
            task.import("65012:1", Evpn, prefix, attr(OTHER, None));
            assert_eq!(last(&mut task, false), Some((OTHER, false)), "control");
            let path = published(Evpn, prefix, attr(LOCAL, None));
            task.local_import("core", prefix, Some(path));
            task.install(prefix, 65000);
            let got = last(&mut task, false);
            if got != Some((OTHER, false)) {
                failed.push((prefix, what, got));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// With a leak as the best path, a VPN route from an iBGP peer still goes to
/// the VPN's eBGP peers, and to them alone.
#[tokio::test]
async fn g7_a_vpn_route_from_ibgp_stays_restricted_beside_a_leak() {
    for prefix in PREFIXES {
        let hybrid = Reexport {
            inter_as_hybrid: true,
            ..Default::default()
        };
        let mut task = Task::new("tenant", 20, hybrid);
        task.import("65012:1", Vpn, prefix, attr(OTHER, None));
        assert_eq!(last(&mut task, false), Some((OTHER, true)), "control");
        let path = published(Evpn, prefix, attr(LOCAL, None));
        task.local_import("core", prefix, Some(path));
        task.install(prefix, 65000);
        assert!(task.local_row(prefix).is_some(), "control");
        assert_eq!(last(&mut task, false), Some((OTHER, true)), "{prefix}");
    }
}

/// An export policy that denies the leak leaves the VRF's own route.
#[tokio::test]
async fn g6_the_own_type5_stays_beside_a_leak_the_policy_denies() {
    use crate::bgp::vrf::{VrfPolicyDir, VrfPolicyTable, VrfPolicyUse};
    use crate::policy::{NumericMatch, PolicyAction, PolicyList};
    let at = VrfPolicyUse::new(VrfPolicyTable::Evpn, VrfPolicyDir::Export);
    for prefix in PREFIXES {
        for (denied, want) in [(LOCAL, 0), (LOCAL + 1, LOCAL)] {
            let mut task = Task::new("tenant", 20, Reexport::default());
            task.network(prefix);
            let mut list = PolicyList::default();
            let deny = list.entry(5);
            deny.action = PolicyAction::Deny;
            deny.match_med = Some(NumericMatch::Eq(denied));
            list.entry(10).action = PolicyAction::Permit;
            Arc::make_mut(&mut task.vrf.policies).bind(&[(at, "P".into())].into());
            assert!(Arc::make_mut(&mut task.vrf.policies).resolve(at, "P", Some(list)));
            let path = published(Vpn, prefix, attr(LOCAL, None));
            task.local_import("core", prefix, Some(path));
            task.install(prefix, 65000);
            assert_eq!(last(&mut task, true), Some((want, false)), "{prefix}");
        }
    }
}

/// What a VRF with the network `prefix` tells the default instance, and what
/// it does when an installed leak of `prefix` is the best path.
pub(in crate::bgp) fn own_then_leak(prefix: &str) -> [Vec<BgpGlobalMsg>; 2] {
    let mut task = Task::new("red", 20, Reexport::default());
    task.network(prefix);
    let own = std::iter::from_fn(|| task.rx.try_recv().ok()).collect();
    let path = published(Vpn, prefix, attr(LOCAL, None));
    task.local_import("core", prefix, Some(path));
    task.install(prefix, 65000);
    [
        own,
        std::iter::from_fn(|| task.rx.try_recv().ok()).collect(),
    ]
}
