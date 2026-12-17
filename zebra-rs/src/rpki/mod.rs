//! RPKI: the validation database of the daemon.
//!
//! One task owns the `rpki` configuration and a single table of
//! Validated ROA Payloads (VRPs) — prefix, max-length, origin AS. Every
//! BGP instance, the default one and each VRF, validates its routes
//! against that one table (RFC 6811): whether an AS may originate a
//! prefix does not depend on the routing table the route was learned in.
//!
//! The table is the union of its sources: the configuration
//! (`rpki static`) and each cache the task has an RTR session with
//! (`rpki cache`: draft-ietf-sidrops-8210bis, RFC 8210 and RFC 6810). A
//! VRP is in effect while one source has it. A task that validates
//! routes holds a [`Handle`]: it reads the database through it, and
//! subscribes to be told ([`RpkiRx`]) which prefixes' VRPs changed, so
//! that it can look at its routes to them again. BGP is that task (`bgp/rpki.rs`): it marks each received
//! route Valid / Invalid / NotFound for policy to match and does nothing
//! else with the state. `docs/design/bgp-rpki-plan.md` has the whole
//! design.
//!
//! A cache that speaks version 2 of the protocol sends ASPA records as
//! well: a customer AS and the ASes it names as its providers. They are
//! kept in a second table, by source as the VRPs are and with those of
//! the configuration (`rpki aspa`), and shown (`show rpki aspa`). The
//! AS_PATH of a route is verified against that table
//! (draft-ietf-sidrops-aspa-verification): BGP asks for it for each
//! IPv4 or IPv6 unicast route of an eBGP neighbor whose `otc-local-role`
//! says who the neighbor is, marks the route Valid / Unknown / Invalid
//! for policy to match (`match aspa`), and is told ([`RpkiRx`]) which
//! customer ASes' records changed, so that it can verify again the
//! routes with one of them on their path.
//!
//! * [`table`] — the VRP table and the validation of a route against it.
//! * [`aspa`] — the ASPA table: the providers each customer AS names.
//! * [`verify`] — the verification of an AS_PATH against the ASPA table.
//! * [`config`] — the `rpki static` list and the `rpki aspa` one.
//! * [`rtr`] — one RTR session as a state machine: events and the time
//!   in, what to send and what to install out. No socket, no clock.
//! * [`conn`] — one TCP connection to a cache: PDUs in and out.
//! * [`cache`] — the `rpki cache` list, and each cache's session,
//!   connection and share of the table.
//! * [`tracing`] — `rpki tracing`.
//! * [`inst`] — the task: configuration, connections and timers in,
//!   database and changes out.
//! * [`show`] — `show rpki …`.

mod aspa;
mod cache;
mod config;
mod conn;
mod inst;
mod rtr;
mod show;
mod table;
mod tracing;
mod verify;

#[cfg(test)]
#[path = "tests/cache.rs"]
pub(crate) mod cache_tests;
#[cfg(test)]
#[path = "tests/rtr.rs"]
mod rtr_tests;

pub use config::check_aspa_record;
pub use inst::{Handle, Message, Rpki, RpkiRx, serve};
pub use table::{RpkiDb, RpkiState};
#[cfg(test)]
pub use table::{SOURCE_STATIC, Vrp};
pub use verify::{AspaNeighbor, AspaState, Validity};
