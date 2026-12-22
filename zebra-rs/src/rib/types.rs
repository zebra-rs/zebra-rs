/// RIB types.
const RIB_KERNEL: u8 = 0;
const RIB_CONNECTED: u8 = 1;
const RIB_STATIC: u8 = 2;
const RIB_OSPF: u8 = 4;
const RIB_ISIS: u8 = 5;
const RIB_BGP: u8 = 6;
const RIB_DHCP: u8 = 7;
const RIB_DHCP_CLIENT: u8 = 8;
const RIB_RA: u8 = 9;

#[derive(Debug, PartialEq, Eq, Clone, Default, Copy, PartialOrd, Ord, serde::Serialize)]
pub enum RibType {
    Kernel,
    Connected,
    #[default]
    Static,
    Ospf,
    Isis,
    Bgp,
    /// A route the kernel reports under `RTPROT_DHCP` that zebra-rs did
    /// not install: another DHCP client's, or a delegated-prefix route
    /// insomnia's DHCPv6 server added. Learned, never installed, like
    /// `Kernel`.
    Dhcp,
    /// A route from a lease zebra-rs's own DHCP client holds (the `dhcpc`
    /// task): a protocol route, installed under `RTPROT_DHCP`. Kept apart
    /// from `Dhcp` so every kernel-route path can go on treating `Dhcp` as
    /// learned.
    DhcpClient,
    /// A route a received Router Advertisement gives the `nd` task's RA
    /// host: the default route through the router, or an on-link prefix.
    /// A protocol route, installed under `RTPROT_RA`.
    Ra,
    Other(u8),
}

impl RibType {
    pub fn u8(&self) -> u8 {
        (*self).into()
    }
}

impl From<u8> for RibType {
    fn from(d: u8) -> Self {
        match d {
            RIB_KERNEL => Self::Kernel,
            RIB_CONNECTED => Self::Connected,
            RIB_STATIC => Self::Static,
            RIB_OSPF => Self::Ospf,
            RIB_ISIS => Self::Isis,
            RIB_BGP => Self::Bgp,
            RIB_DHCP => Self::Dhcp,
            RIB_DHCP_CLIENT => Self::DhcpClient,
            RIB_RA => Self::Ra,
            _ => Self::Other(d),
        }
    }
}

impl From<RibType> for u8 {
    fn from(v: RibType) -> u8 {
        match v {
            RibType::Kernel => RIB_KERNEL,
            RibType::Connected => RIB_CONNECTED,
            RibType::Static => RIB_STATIC,
            RibType::Ospf => RIB_OSPF,
            RibType::Isis => RIB_ISIS,
            RibType::Bgp => RIB_BGP,
            RibType::Dhcp => RIB_DHCP,
            RibType::DhcpClient => RIB_DHCP_CLIENT,
            RibType::Ra => RIB_RA,
            RibType::Other(d) => d,
        }
    }
}

impl TryFrom<String> for RibType {
    type Error = ();

    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "kernel" => Ok(RibType::Kernel),
            "connected" => Ok(RibType::Connected),
            "static" => Ok(RibType::Static),
            "ospf" => Ok(RibType::Ospf),
            "isis" => Ok(RibType::Isis),
            "bgp" => Ok(RibType::Bgp),
            "dhcp" => Ok(RibType::Dhcp),
            _ => Err(()),
        }
    }
}

impl RibType {
    pub fn abbrev(&self) -> char {
        match self {
            Self::Kernel => 'K',
            Self::Static => 'S',
            Self::Connected => 'C',
            Self::Bgp => 'B',
            Self::Ospf => 'O',
            Self::Isis => 'i',
            Self::Dhcp | Self::DhcpClient => 'D',
            Self::Ra => 'A',
            Self::Other(_) => '?',
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, PartialOrd, Ord, serde::Serialize)]
pub enum RibSubType {
    Default,
    OspfIa,
    OspfNssa1,
    OspfNssa2,
    OspfExternal1,
    OspfExternal2,
    IsisLevel1,
    IsisLevel2,
    IsisIntraArea,
    /// A main-table `proto bgp` route the kernel reported and zebra-rs
    /// does not claim: another daemon's, or an earlier run's without
    /// `--claim-main-bgp`. Next-hop tracking uses it like any other kernel
    /// route; no protocol redistributes it (`redist::row_admits`).
    KernelBgp,
    Other(u8),
}

/// RIB sub types.
const RIB_SUB_DEFAULT: u8 = 0;
const RIB_SUB_OSPF_IA: u8 = 1;
const RIB_SUB_OSPF_NSSA_1: u8 = 2;
const RIB_SUB_OSPF_NSSA_2: u8 = 3;
const RIB_SUB_OSPF_EXTERNAL_1: u8 = 4;
const RIB_SUB_OSPF_EXTERNAL_2: u8 = 5;
const RIB_SUB_ISIS_LEVEL_1: u8 = 6;
const RIB_SUB_ISIS_LEVEL_2: u8 = 7;
const RIB_SUB_ISIS_INTRA_AREA: u8 = 8;
const RIB_SUB_KERNEL_BGP: u8 = 9;

impl From<u8> for RibSubType {
    fn from(d: u8) -> Self {
        match d {
            RIB_SUB_DEFAULT => Self::Default,
            RIB_SUB_OSPF_IA => Self::OspfIa,
            RIB_SUB_OSPF_NSSA_1 => Self::OspfNssa1,
            RIB_SUB_OSPF_NSSA_2 => Self::OspfNssa2,
            RIB_SUB_OSPF_EXTERNAL_1 => Self::OspfExternal1,
            RIB_SUB_OSPF_EXTERNAL_2 => Self::OspfExternal2,
            RIB_SUB_ISIS_LEVEL_1 => Self::IsisLevel1,
            RIB_SUB_ISIS_LEVEL_2 => Self::IsisLevel2,
            RIB_SUB_ISIS_INTRA_AREA => Self::IsisIntraArea,
            RIB_SUB_KERNEL_BGP => Self::KernelBgp,
            _ => Self::Other(d),
        }
    }
}

impl RibSubType {
    pub fn abbrev(&self) -> String {
        match self {
            Self::Default => "".to_string(),
            Self::OspfIa => "IA".to_string(),
            Self::OspfNssa1 => "N1".to_string(),
            Self::OspfNssa2 => "N2".to_string(),
            Self::OspfExternal1 => "E1".to_string(),
            Self::OspfExternal2 => "E2".to_string(),
            Self::IsisLevel1 => "L1".to_string(),
            Self::IsisLevel2 => "L2".to_string(),
            Self::IsisIntraArea => "ia".to_string(),
            Self::KernelBgp | Self::Other(_) => "".to_string(),
        }
    }

    /// Machine-readable name for the JSON `subtype` field. The protocol
    /// prefix is dropped — the sibling `protocol` field already carries
    /// it — so IS-IS levels render bare as "level1" / "level2". Other
    /// variants keep their lowercased debug name unchanged.
    pub fn name(&self) -> String {
        match self {
            Self::IsisLevel1 => "level1".to_string(),
            Self::IsisLevel2 => "level2".to_string(),
            Self::IsisIntraArea => "intra-area".to_string(),
            Self::KernelBgp => "bgp".to_string(),
            other => format!("{other:?}").to_lowercase(),
        }
    }
}

// ---- redistribute messaging types ------------------------------------
//
// Shared between `rib::Message` (proto → rib subscribe/filter) and
// `RibRx` (rib → proto route push). Pure data only — the walker and
// the steady-state dispatch hook land in follow-ups.

/// Address-family selector for a redistribute subscription. Kept as a
/// thin enum (not the heavier `bgp_packet::AfiSafi`) because RIB only
/// distinguishes IPv4 vs IPv6 for redistribution — SAFI doesn't apply.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash)]
pub enum RedistAfi {
    Ipv4,
    Ipv6,
}

/// Where this batch sits in the message stream for a given filter row.
/// `More` is steady-state delivery (mid-bulk or post-EoR delta);
/// `Eor` marks the end of the initial walk-and-replay triggered by
/// `RedistAdd` / `RedistUpdate`, or the final batch of withdrawals
/// triggered by `RedistDel`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BulkPhase {
    More,
    Eor,
}

/// Minimal route attributes delivered to a redistribute subscriber.
/// Carries what policy almost always matches on (prefix, nexthop,
/// metric, tag, subtype) plus the egress ifindex. Communities /
/// originator-id etc. are BGP-only and intentionally omitted from
/// this baseline — they'd grow `extra: Option<…>` later without
/// changing the wire shape.
///
/// `subtype` is per-entry (not per-message) so a wildcard
/// subscription replays in a single pass with one final EoR, instead
/// of N walks and N EoRs (one per subtype).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntryV4 {
    pub prefix: ipnet::Ipv4Net,
    pub nexthop: std::net::Ipv4Addr,
    pub subtype: RibSubType,
    pub metric: u32,
    pub tag: u32,
    pub ifindex: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntryV6 {
    pub prefix: ipnet::Ipv6Net,
    pub nexthop: std::net::Ipv6Addr,
    pub subtype: RibSubType,
    pub metric: u32,
    pub tag: u32,
    pub ifindex: u32,
}

/// Homogeneous per-AFI batch. One of these variants per `RouteAdd` /
/// `RouteDel` message — keeps the inner `Vec` tight (no per-entry
/// AFI tag, no `enum{V4(…),V6(…)}` overhead) since a single
/// subscription is always one AFI by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteBatch {
    V4(Vec<RouteEntryV4>),
    V6(Vec<RouteEntryV6>),
}

/// Cap per-message route count. Bounded so a slow consumer can't be
/// blocked by one giant Vec, and so steady-state GC pressure stays
/// flat. ~32 KiB per IPv4 batch at this size; tune later if profiles
/// say so.
pub const REDIST_BATCH_MAX: usize = 1024;
