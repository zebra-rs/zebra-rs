//! The RPKI task: owner of the `rpki` configuration and of the
//! validation database.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Error;

use crate::config::{
    Args, ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel, path_from_command,
};

use super::config::StaticConfig;
use super::table::{RpkiDb, SOURCE_STATIC, Vrp};

pub type ShowCallback = fn(&Rpki, Args, bool) -> Result<String, Error>;

/// The last time the VRPs in effect changed, and by how many.
pub struct LastChange {
    pub at: Instant,
    pub added: usize,
    pub removed: usize,
}

pub struct Rpki {
    pub cm: ConfigChannel,
    pub show: ShowChannel,
    pub(super) show_cb: HashMap<String, ShowCallback>,
    /// The validation database. This task is its only writer.
    pub db: Arc<RpkiDb>,
    /// `rpki static` as configured.
    statics: StaticConfig,
    /// Whether a line of the commit in progress was one of `statics`.
    statics_dirty: bool,
    /// The VRPs the database holds from the static configuration.
    pub(super) static_vrps: BTreeSet<Vrp>,
    pub(super) last_change: Option<LastChange>,
}

impl Rpki {
    pub fn new() -> Self {
        let mut rpki = Self {
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            show_cb: HashMap::new(),
            db: Arc::new(RpkiDb::default()),
            statics: StaticConfig::default(),
            statics_dirty: false,
            static_vrps: BTreeSet::new(),
            last_change: None,
        };
        rpki.show_build();
        rpki
    }

    /// One message of the configuration manager. The lines of a commit
    /// edit the configured entries; the database follows at the commit's
    /// end, in one step.
    pub fn process_cm_msg(&mut self, msg: ConfigRequest) {
        match msg.op {
            ConfigOp::Set | ConfigOp::Delete => {
                let (path, args) = path_from_command(&msg.paths);
                if !StaticConfig::handles(&path) {
                    return;
                }
                match self.statics.exec(&path, args, msg.op) {
                    Ok(()) => self.statics_dirty = true,
                    Err(e) => tracing::warn!("{e:#}"),
                }
            }
            ConfigOp::CommitEnd => self.commit(),
            _ => {}
        }
    }

    /// Bring the database to what the static configuration now stands
    /// for. A reader sees the VRPs of before the commit or those of
    /// after it, never a mix.
    fn commit(&mut self) {
        if !std::mem::take(&mut self.statics_dirty) {
            return;
        }
        let (vrps, refused) = self.statics.vrps();
        for line in refused {
            tracing::warn!("{line}; not installed");
        }
        let (mut added, mut removed) = (0, 0);
        {
            let mut table = self.db.write();
            for vrp in self.static_vrps.difference(&vrps) {
                removed += usize::from(table.remove(vrp, SOURCE_STATIC));
            }
            for vrp in vrps.difference(&self.static_vrps) {
                added += usize::from(table.insert(*vrp, SOURCE_STATIC));
            }
        }
        self.static_vrps = vrps;
        if added + removed > 0 {
            self.last_change = Some(LastChange {
                at: Instant::now(),
                added,
                removed,
            });
        }
    }

    /// The paths `show rpki …` is answered under, sorted.
    #[cfg(test)]
    pub fn show_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.show_cb.keys().cloned().collect();
        paths.sort_unstable();
        paths
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, args) = path_from_command(&msg.paths);
        if let Some(f) = self.show_cb.get(&path) {
            let output = match f(self, args, msg.json) {
                Ok(result) => result,
                Err(e) => format!("{e}"),
            };
            let _ = msg.resp.send(output).await;
        }
    }

    pub async fn event_loop(&mut self) {
        loop {
            tokio::select! {
                Some(msg) = self.cm.rx.recv() => {
                    self.process_cm_msg(msg);
                }
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
            }
        }
    }
}

pub fn serve(mut rpki: Rpki) {
    tokio::spawn(async move {
        rpki.event_loop().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CommandPath;
    use crate::rpki::table::RpkiState;
    use bgp_packet::OriginAs;

    // `YangMatch` values of the vty protocol, as `path_from_command`
    // reads them: a node name, and the value of a key or a leaf.
    const DIR: i32 = 0;
    const KEY: i32 = 2;
    const KEY_MATCHED: i32 = 3;
    const LEAF: i32 = 4;
    const LEAF_MATCHED: i32 = 5;

    fn cp(name: &str, ymatch: i32) -> CommandPath {
        CommandPath {
            name: name.to_string(),
            ymatch,
            ..Default::default()
        }
    }

    /// `rpki static <prefix> [origin-as <as> [max-length <n>]]` as the
    /// manager parses the line.
    fn line(prefix: &str, origin: Option<&str>, max_len: Option<&str>) -> Vec<CommandPath> {
        let mut paths = vec![cp("rpki", DIR), cp("static", KEY), cp(prefix, KEY_MATCHED)];
        if let Some(asn) = origin {
            paths.push(cp("origin-as", KEY));
            paths.push(cp(asn, KEY_MATCHED));
        }
        if let Some(len) = max_len {
            paths.push(cp("max-length", LEAF));
            paths.push(cp(len, LEAF_MATCHED));
        }
        paths
    }

    fn send(rpki: &mut Rpki, paths: Vec<CommandPath>, op: ConfigOp) {
        rpki.process_cm_msg(ConfigRequest::new(paths, op));
    }

    fn commit_end(rpki: &mut Rpki) {
        send(rpki, Vec::new(), ConfigOp::CommitEnd);
    }

    fn state(rpki: &Rpki, prefix: &str, origin: u32) -> RpkiState {
        rpki.db
            .read()
            .validate(prefix.parse().unwrap(), OriginAs::As(origin))
    }

    fn change(rpki: &Rpki) -> Option<(usize, usize)> {
        rpki.last_change.as_ref().map(|c| (c.added, c.removed))
    }

    /// The paths above are what `path_from_command` turns into the
    /// callback paths and arguments the static configuration takes.
    #[test]
    fn a_config_line_reaches_the_static_configuration() {
        let (path, args) = path_from_command(&line("192.0.2.0/24", Some("65001"), Some("28")));
        assert_eq!(path, "/rpki/static/origin-as/max-length");
        assert_eq!(
            args.0.iter().collect::<Vec<_>>(),
            ["192.0.2.0/24", "65001", "28"]
        );
    }

    /// Nothing of a commit is in the database before its end, and all
    /// of it is there after.
    #[test]
    fn the_database_follows_at_the_end_of_the_commit() {
        let mut rpki = Rpki::new();
        send(&mut rpki, line("192.0.2.0/24", None, None), ConfigOp::Set);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("2001:db8::/32", Some("65002"), Some("48")),
            ConfigOp::Set,
        );
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::NotFound);
        assert_eq!(change(&rpki), None);

        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::Valid);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65002), RpkiState::Invalid);
        assert_eq!(state(&rpki, "2001:db8:1::/48", 65002), RpkiState::Valid);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65001), RpkiState::NotFound);
        assert_eq!(change(&rpki), Some((2, 0)));
        assert_eq!((rpki.db.read().v4_len(), rpki.db.read().v6_len()), (1, 1));
    }

    /// A commit that changes one entry removes the old VRP and adds the
    /// new one; a commit that changes nothing of `rpki static` leaves
    /// the record of the last change alone.
    #[test]
    fn a_later_commit_changes_only_what_differs() {
        let mut rpki = Rpki::new();
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("198.51.100.0/24", Some("65003"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), Some((2, 0)));

        // max-length 24 (the default) becomes 28: one VRP for another.
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), Some((1, 1)));
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::Valid);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(rpki.db.read().v4_len(), 2);

        // A commit of something else, and one that says the same again.
        let at = rpki.last_change.as_ref().unwrap().at;
        commit_end(&mut rpki);
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            vec![
                cp("system", DIR),
                cp("hostname", LEAF),
                cp("r1", LEAF_MATCHED),
            ],
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(rpki.last_change.as_ref().unwrap().at, at);
        assert_eq!(change(&rpki), Some((1, 1)));

        // Deleting the prefix takes its VRP out; the other one stays.
        send(
            &mut rpki,
            line("192.0.2.0/24", None, None),
            ConfigOp::Delete,
        );
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), None),
            ConfigOp::Delete,
        );
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("28")),
            ConfigOp::Delete,
        );
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::Valid);
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/28", 65001), RpkiState::NotFound);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(change(&rpki), Some((0, 1)));
        assert_eq!(rpki.db.read().v4_len(), 1);
        assert_eq!(rpki.static_vrps.len(), 1);
    }

    /// An entry whose max-length is outside the prefix's range is not
    /// installed, and the rest of the commit is.
    #[test]
    fn an_entry_that_stands_for_no_vrp_is_left_out() {
        let mut rpki = Rpki::new();
        send(
            &mut rpki,
            line("192.0.2.0/24", Some("65001"), Some("16")),
            ConfigOp::Set,
        );
        send(
            &mut rpki,
            line("198.51.100.0/24", Some("65003"), None),
            ConfigOp::Set,
        );
        commit_end(&mut rpki);
        assert_eq!(state(&rpki, "192.0.2.0/24", 65001), RpkiState::NotFound);
        assert_eq!(state(&rpki, "198.51.100.0/24", 65003), RpkiState::Valid);
        assert_eq!(change(&rpki), Some((1, 0)));
    }

    /// Lines of other subsystems, and a malformed one of this one, are
    /// passed over.
    #[test]
    fn other_lines_are_not_this_tasks() {
        let mut rpki = Rpki::new();
        send(
            &mut rpki,
            vec![cp("router", DIR), cp("static", DIR)],
            ConfigOp::Set,
        );
        send(&mut rpki, vec![cp("rpki", DIR)], ConfigOp::Set);
        send(
            &mut rpki,
            vec![cp("rpki", DIR), cp("static", KEY)],
            ConfigOp::Set,
        );
        send(&mut rpki, Vec::new(), ConfigOp::CommitStart);
        commit_end(&mut rpki);
        assert_eq!(change(&rpki), None);
        assert_eq!(rpki.db.read().v4_len(), 0);
    }
}
