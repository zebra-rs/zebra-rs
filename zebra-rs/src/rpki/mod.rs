//! RPKI: the validation database of the daemon.
//!
//! One task owns the `rpki` configuration and a single table of
//! Validated ROA Payloads (VRPs) — prefix, max-length, origin AS. Every
//! BGP instance, the default one and each VRF, validates its routes
//! against that one table (RFC 6811): whether an AS may originate a
//! prefix does not depend on the routing table the route was learned in.
//!
//! For now the table is filled from the configuration alone
//! (`rpki static`); the RTR client that learns VRPs from a cache builds
//! on it. A task that validates routes holds a [`Handle`]: it reads the
//! database through it, and subscribes to be told ([`RpkiRx`]) which
//! prefixes' VRPs changed, so that it can look at its routes to them
//! again. BGP is that task (`bgp/rpki.rs`): it marks each received
//! route Valid / Invalid / NotFound for policy to match and does nothing
//! else with the state. `docs/design/bgp-rpki-plan.md` has the whole
//! design.
//!
//! * [`table`] — the VRP table and the validation of a route against it.
//! * [`config`] — the `rpki static` list.
//! * [`inst`] — the task: configuration in, database and changes out.
//! * [`show`] — `show rpki …`.

mod config;
mod inst;
mod show;
mod table;

pub use inst::{Handle, Message, Rpki, RpkiRx, serve};
pub use table::{RpkiDb, RpkiState};
#[cfg(test)]
pub use table::{SOURCE_STATIC, Vrp};
