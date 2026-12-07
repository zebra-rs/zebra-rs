//! RPKI: the validation database of the daemon.
//!
//! One task owns the `rpki` configuration and a single table of
//! Validated ROA Payloads (VRPs) — prefix, max-length, origin AS. Every
//! BGP instance, the default one and each VRF, validates its routes
//! against that one table (RFC 6811): whether an AS may originate a
//! prefix does not depend on the routing table the route was learned in.
//!
//! For now the table is filled from the configuration alone
//! (`rpki static`), and is read by `show rpki …` alone: nothing here
//! changes routing yet. The RTR client that learns VRPs from a cache,
//! and the BGP side that marks routes Valid / Invalid / NotFound for
//! policy to match, build on it. `docs/design/bgp-rpki-plan.md` has the
//! whole design.
//!
//! * [`table`] — the VRP table and the validation of a route against it.
//! * [`config`] — the `rpki static` list.
//! * [`inst`] — the task: configuration in, database out.
//! * [`show`] — `show rpki …`.

mod config;
mod inst;
mod show;
mod table;

pub use inst::{Rpki, serve};
