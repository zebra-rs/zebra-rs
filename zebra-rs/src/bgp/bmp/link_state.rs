//! BGP Link-State (RFC 9552; AFI 16388, SAFI 71) as a monitoring
//! station is shown it.
//!
//! The BGP task holds the tables, as it does those of EVPN and of MUP
//! ([`held`](super::held)), and the family is one table: a Link-State
//! object — a node, a link, a prefix — has no route distinguisher, and
//! the NLRI that describes it is its key, whole. So a route says
//! nothing in its NLRI that its key does not, announced or withdrawn.
//!
//! What an object is like — the metrics of a link, the SIDs of a node
//! — is in the BGP-LS Attribute (RFC 9552 §5.3), which is one of the
//! path's attributes and is reported with them. The next hop of a route
//! a neighbor sent is kept in its attributes too, IPv4 or IPv6; an
//! object the router originates itself, from its IS-IS database, has
//! none.
//!
//! No path identifier is read in this family: a neighbor has one path
//! for an object.

use bgp_packet::BgpLsNlri;

use crate::bgp::route::BgpRib;

use super::config::BmpFamily;
use super::event::BmpNlri;
use super::tables::RouteName;

impl RouteName for BgpLsNlri {
    fn nlri(&self, _family: BmpFamily, _row: Option<&BgpRib>) -> BmpNlri {
        BmpNlri::LinkState(self.clone())
    }
}
