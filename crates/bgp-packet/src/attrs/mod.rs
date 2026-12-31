pub mod attr;
pub use attr::*;

pub mod flags;
pub use flags::*;

// Non-`pub` module: the crate root globs `attrs::*`, and a `pub mod
// unknown` here would collide with the existing `caps::unknown` module
// name. Re-export the contents (UnknownAttr) without the module name.
mod unknown;
pub use unknown::*;

pub mod origin;
pub use origin::*;

pub mod aspath;
pub mod aspath_token;
pub use aspath::*;

pub mod nexthop;
pub use nexthop::*;

pub mod med;
pub use med::*;

pub mod local_pref;
pub use local_pref::*;

pub mod atomic;
pub use atomic::*;

pub mod aggregator;
pub use aggregator::*;

pub mod com;
pub use com::*;

pub mod originator_id;
pub use originator_id::*;

pub mod cluster_list;
pub use cluster_list::*;

pub mod ext_com;
pub use ext_com::*;
pub mod ext_com_token;

pub mod ext_ipv6_com;
pub use ext_ipv6_com::*;
pub mod ext_ipv6_com_token;

pub mod ext_com_type;
pub use ext_com_type::*;

pub mod large_com;
pub use large_com::*;

pub mod rd;
pub use rd::*;

pub mod aigp;
pub use aigp::*;

pub mod otc;
pub use otc::*;

pub mod d_path;
pub use d_path::*;

pub mod emitter;
pub use emitter::*;

pub mod pmsi_tunnel;
pub use pmsi_tunnel::*;

pub mod prefix_sid;
pub use prefix_sid::*;

pub mod tunnel_encap;
pub use tunnel_encap::*;

pub mod mp_reach;
pub use mp_reach::*;

pub mod mp_unreach;
pub use mp_unreach::*;

pub mod nlri_ipv4;
pub use nlri_ipv4::*;

pub mod nlri_ipv6;
pub use nlri_ipv6::*;

pub mod nlri_vpnv4;
pub use nlri_vpnv4::*;

pub mod nlri_vpnv6;
pub use nlri_vpnv6::*;

pub mod nlri_bgpls;
pub use nlri_bgpls::*;

pub mod bgpls_attr;
pub use bgpls_attr::*;

pub mod nlri_evpn;
pub use nlri_evpn::*;

pub mod nlri_rtcv4;
pub use nlri_rtcv4::*;

pub mod nlri_rtcv6;
pub use nlri_rtcv6::*;

pub mod nlri_mup;
pub use nlri_mup::*;

pub mod nlri_flowspec;
pub use nlri_flowspec::*;

pub mod flowspec_action;
pub use flowspec_action::*;

pub mod nlri_labeled_unicast;
pub use nlri_labeled_unicast::*;

pub mod nlri_srpolicy;
pub use nlri_srpolicy::*;

pub mod srpolicy;
pub use srpolicy::*;

#[cfg(test)]
mod nlri_trailing_bits_tests;
