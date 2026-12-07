//! `rpki tracing …`: which of the RPKI task's informational log lines
//! are written.
//!
//! ```text
//! set rpki tracing session
//! set rpki tracing packet
//! ```
//!
//! Each category is a presence leaf of `zebra-rpki-tracing.yang`: named
//! to turn it on, deleted to turn it off. With none set the task logs
//! only what an operator has to know without asking: a cache that fails
//! (once, until it has answered again) and data that is dropped.

use anyhow::{Result, bail};

use crate::config::ConfigOp;

const TRACING: &str = "/rpki/tracing";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tracing {
    /// Every category below.
    all: bool,
    /// Connections, state changes, queries answered, errors.
    session: bool,
    /// One line per PDU sent and received.
    packet: bool,
    /// What each End of Data changed in the database.
    table: bool,
}

impl Tracing {
    /// Whether `path` is a node of `rpki tracing`.
    pub fn handles(path: &str) -> bool {
        path == TRACING
            || path
                .strip_prefix(TRACING)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Take one configuration line: `Set` or `Delete` of a node of
    /// `rpki tracing`. It takes effect at once, not at the commit's end:
    /// a category set in a commit traces what that commit starts.
    pub fn exec(&mut self, path: &str, op: ConfigOp) -> Result<()> {
        let on = match op {
            ConfigOp::Set => true,
            ConfigOp::Delete => false,
            _ => bail!("rpki tracing: neither a set nor a delete"),
        };
        match path.strip_prefix(TRACING).unwrap_or_default() {
            // The block itself: a line for each leaf under it comes as
            // well, in no promised order.
            "" => {
                if !on {
                    *self = Self::default();
                }
            }
            "/all" => self.all = on,
            "/session" => self.session = on,
            "/packet" => self.packet = on,
            "/table" => self.table = on,
            other => bail!("rpki tracing: unknown category {other}"),
        }
        Ok(())
    }

    pub fn session(&self) -> bool {
        self.all || self.session
    }

    pub fn packet(&self) -> bool {
        self.all || self.packet
    }

    pub fn table(&self) -> bool {
        self.all || self.table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_category_is_on_while_it_or_all_is_set() {
        let mut tracing = Tracing::default();
        assert!(!tracing.session() && !tracing.packet() && !tracing.table());

        tracing.exec("/rpki/tracing", ConfigOp::Set).unwrap();
        assert_eq!(tracing, Tracing::default());

        tracing
            .exec("/rpki/tracing/session", ConfigOp::Set)
            .unwrap();
        assert!(tracing.session() && !tracing.packet() && !tracing.table());
        tracing.exec("/rpki/tracing/packet", ConfigOp::Set).unwrap();
        assert!(tracing.session() && tracing.packet() && !tracing.table());
        tracing.exec("/rpki/tracing/table", ConfigOp::Set).unwrap();
        assert!(tracing.session() && tracing.packet() && tracing.table());

        tracing
            .exec("/rpki/tracing/session", ConfigOp::Delete)
            .unwrap();
        tracing
            .exec("/rpki/tracing/packet", ConfigOp::Delete)
            .unwrap();
        tracing
            .exec("/rpki/tracing/table", ConfigOp::Delete)
            .unwrap();
        assert_eq!(tracing, Tracing::default());

        // `all` covers each, and going away leaves what was set beside
        // it.
        tracing.exec("/rpki/tracing/all", ConfigOp::Set).unwrap();
        assert!(tracing.session() && tracing.packet() && tracing.table());
        tracing.exec("/rpki/tracing/table", ConfigOp::Set).unwrap();
        tracing.exec("/rpki/tracing/all", ConfigOp::Delete).unwrap();
        assert!(!tracing.session() && !tracing.packet() && tracing.table());

        // The block deleted: nothing is on, whichever line comes first.
        tracing.exec("/rpki/tracing/all", ConfigOp::Set).unwrap();
        tracing.exec("/rpki/tracing", ConfigOp::Delete).unwrap();
        assert_eq!(tracing, Tracing::default());
    }

    #[test]
    fn only_its_own_nodes_are_taken() {
        assert!(Tracing::handles("/rpki/tracing"));
        assert!(Tracing::handles("/rpki/tracing/packet"));
        assert!(!Tracing::handles("/rpki/tracings"));
        assert!(!Tracing::handles("/rpki/cache"));

        let mut tracing = Tracing::default();
        assert!(tracing.exec("/rpki/tracing/bogus", ConfigOp::Set).is_err());
        assert!(
            tracing
                .exec("/rpki/tracing/all", ConfigOp::CommitEnd)
                .is_err()
        );
        assert_eq!(tracing, Tracing::default());
    }
}
