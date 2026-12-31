//! SRv6 SID allocation registry. Each entry is one SID address that some
//! protocol (IS-IS, OSPF, BGP) has carved out of a locator and is now
//! advertising as End / End.X / End.DT4 / etc. The RIB is the central
//! registry so `show segment-routing srv6 sid` has a single source of
//! truth across protocols.

use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use ipnet::Ipv6Net;

/// SRv6 endpoint behavior for an allocated SID. RFC 8986 base set plus
/// the RFC 9800 NEXT-C-SID (uSID) variants we install today; other
/// behaviors (End.DT4, End.DT6, End.B6, ...) extend the enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum SidBehavior {
    /// Plain End — RFC 8986 §4.1, "node SID". The SID identifies the
    /// owner node; no per-link context.
    End,
    /// End.X — RFC 8986 §4.2, "L3 cross-connect" / adjacency SID.
    /// Bound to a specific outgoing interface and neighbor.
    EndX,
    /// uN — RFC 9800 NEXT-C-SID flavor of End. Same host-local
    /// processing semantics; the kernel additionally shifts the
    /// destination address by `ln + fun` bits before passing the
    /// packet on. Carries a [`SidStructure`] so the FIB knows the
    /// shift width.
    UN,
    /// uA — RFC 9800 NEXT-C-SID flavor of End.X. Same per-adjacency
    /// forwarding as End.X with the additional uSID shift; carries a
    /// [`SidStructure`].
    UA,
    /// LIB twin of a uA — the same adjacency cross-connect anchored at
    /// `block:function` (no locator-node bits), which is how the uA
    /// appears as the *active* uSID inside a NEXT-C-SID carrier after
    /// the owner's uN shift. Installs as a /(LB+Fun) prefix with the
    /// NEXT-CSID flavor (shift while uSIDs remain, classic End.X
    /// fallback at end-of-carrier). Only locally significant — every
    /// node reuses the same LIB function space. Dynamic-only; not a
    /// config-facing behavior.
    UALib,
    /// End.DT4 — RFC 8986 §4.6. Decapsulates and looks up the inner
    /// IPv4 packet in a configured table. Today only operator-
    /// configured static routes use it; the table-id arg isn't
    /// modeled yet (always uses the route's table at install time).
    EndDT4,
    /// End.DT6 — RFC 8986 §4.7. Decapsulates and looks up the inner
    /// IPv6 packet in a configured table. Same caveat as End.DT4.
    EndDT6,
    /// End.DT46 — RFC 8986 §4.8. Dual-family decap: pops the outer
    /// IPv6 / SRH and looks the inner IPv4 *or* IPv6 packet up in a
    /// VRF table (`SEG6_LOCAL_VRFTABLE`). One SID serves both AFIs,
    /// which is how BGP L3VPN-over-SRv6 binds a single per-VRF SID;
    /// the table-id is carried in [`Sid::table_id`].
    EndDT46,
    /// End.B6.Encaps — RFC 8986 §4.14 (IANA codepoint 14). The SID is a
    /// Binding SID for an SR Policy: a packet arriving with this SID is
    /// encapsulated (outer IPv6 + SRH) onto the policy's segment list
    /// (carried in [`Sid::segs`]) and forwarded. BGP SR Policy
    /// (SAFI 73) installs the advertised SRv6 Binding SID this way.
    EndB6Encap,
    /// End.DT2U — RFC 8986 §4.11 (IANA codepoint 23). Decapsulates and
    /// switches the inner **Ethernet frame** by unicast destination MAC in
    /// the bridge domain carried in [`Sid::table_id`] (the VNI). The EVPN-
    /// over-SRv6 unicast service SID (RFC 9252 §6.1/§6.2), one per VNI,
    /// advertised on Type-2 routes. The kernel has no such seg6local
    /// action — the cradle eBPF tee is the data plane, so the FIB skips
    /// the netlink install.
    EndDT2U,
    /// End.DT2M — RFC 8986 §4.12 (IANA codepoint 24). Decapsulates and
    /// **floods** the inner Ethernet frame in the bridge domain
    /// ([`Sid::table_id`] = VNI). The EVPN-over-SRv6 BUM service SID
    /// (RFC 9252 §6.4), advertised on Type-3 IMET routes. Cradle-tee-only,
    /// like End.DT2U.
    EndDT2M,
    /// End.DX2 — RFC 8986 §4.9 (IANA codepoint 21). Decapsulates and
    /// emits the inner Ethernet frame **raw** on one bound attachment
    /// circuit ([`Sid::ifindex`]) — the EVPN VPWS (E-Line, RFC 8214)
    /// egress, advertised on Type-1 Ethernet A-D per-EVI routes with an
    /// L2 Service Prefix-SID (RFC 9252 §6.3). Cradle-tee-only, like
    /// End.DT2U.
    EndDX2,
    /// End.DX2V — decapsulation and VLAN L2 table lookup (IANA codepoint
    /// 22, RFC 8986 §4.10): the VLAN-scoped EVPN VPWS (E-Line) egress —
    /// the inner frame's 802.1Q VID picks the attachment circuit from
    /// the SID's VLAN table ([`Sid::table_id`]). Cradle-tee-only, like
    /// End.DX2.
    EndDX2V,
    /// End.Replicate — RFC 9524 §5.2 SR-P2MP replication segment. The SID is
    /// a replication-tree node: an arriving copy is cloned to each downstream
    /// branch (outer DA rewritten to the branch's downstream Replication-SID,
    /// Hop Limit decremented), and a Bud also delivers a copy locally. The
    /// kernel has no such seg6local action — the cradle eBPF tee is the data
    /// plane (`REPL_SEG`), so the FIB skips the netlink install like the EVPN
    /// L2 SIDs. Installed by an operator `replication-segment` config.
    EndReplicate,
    /// End.M — Mirroring Context segment (IANA codepoint 74,
    /// draft-ietf-rtgwg-srv6-egress-protection). A variant of End.DT6:
    /// the protector decapsulates the outer IPv6/SRH and looks the inner
    /// packet up in the *mirror-context* table of the failed egress
    /// (carried in [`Sid::table_id`]), reproducing that egress's
    /// forwarding. Installed by IS-IS egress-protection on the protector.
    EndM,
    /// End with REPLACE-C-SID — RFC 9800 §4.2.1 (IANA codepoint 101).
    /// The endpoint rewrites only the C-SID bits of the DA from packed
    /// containers in the segment list, driven by the index argument in
    /// the DA. Carries a [`SidStructure`]; installs at /(LB+LN+Fun) so
    /// the argument stays wild. No kernel seg6local support — cradle
    /// tee only.
    EndRep,
    /// End.X with REPLACE-C-SID — RFC 9800 §4.2.2 (IANA codepoint 105).
    /// As `EndRep`, then forwards out the bound adjacency. Cradle tee
    /// only, like `EndRep`.
    EndXRep,
    /// End.T — RFC 8986 §4.3 (IANA codepoint 9). The End walk with the
    /// egress lookup scoped to the table in [`Sid::table_id`] (a locator
    /// bound to a VRF via its `vrf` leaf). Installs at /128; the kernel
    /// has a native End.T seg6local action.
    EndT,
    /// uT — End.T with NEXT-C-SID (IANA codepoint 85): a uN whose
    /// end-of-carrier lookup is scoped to [`Sid::table_id`]. Installs as
    /// a /(LB+LN) prefix like uN. No kernel flavor op composes NEXT-CSID
    /// with End.T — cradle tee only.
    UT,
    /// End.DX4 — RFC 8986 §4.5 (IANA codepoint 17): decapsulate and
    /// cross-connect the inner IPv4 packet to a bound adjacency — the
    /// per-CE VPN egress. Static-config only today (`action End.DX4` +
    /// `nh4`); kernel-native seg6local action.
    EndDX4,
    /// End.DX6 — RFC 8986 §4.4 (IANA codepoint 16): the IPv6 sibling of
    /// `EndDX4` (`action End.DX6` + `nh6`).
    EndDX6,
}

impl fmt::Display for SidBehavior {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::End => write!(f, "End"),
            Self::EndX => write!(f, "End.X"),
            Self::UN => write!(f, "uN"),
            Self::UA => write!(f, "uA"),
            Self::UALib => write!(f, "uA(LIB)"),
            Self::EndDT4 => write!(f, "End.DT4"),
            Self::EndDT6 => write!(f, "End.DT6"),
            Self::EndDT46 => write!(f, "End.DT46"),
            Self::EndB6Encap => write!(f, "End.B6.Encaps"),
            Self::EndDT2U => write!(f, "End.DT2U"),
            Self::EndDT2M => write!(f, "End.DT2M"),
            Self::EndM => write!(f, "End.M"),
            Self::EndRep => write!(f, "End(REP)"),
            Self::EndXRep => write!(f, "End.X(REP)"),
            Self::EndT => write!(f, "End.T"),
            Self::UT => write!(f, "uT"),
            Self::EndDX4 => write!(f, "End.DX4"),
            Self::EndDX6 => write!(f, "End.DX6"),
            Self::EndDX2 => write!(f, "End.DX2"),
            Self::EndDX2V => write!(f, "End.DX2V"),
            Self::EndReplicate => write!(f, "End.Replicate"),
        }
    }
}

impl FromStr for SidBehavior {
    type Err = SidBehaviorParseError;

    /// Accept the canonical `Display` strings used in the YANG enum.
    /// Case-sensitive — keep operator config matching the spec
    /// spelling rather than papering over typos.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "End" => Ok(Self::End),
            "End.X" => Ok(Self::EndX),
            "uN" => Ok(Self::UN),
            // UALib is deliberately absent: it is derived from a uA at
            // install time, never named in config.
            "uA" => Ok(Self::UA),
            "End.DX4" => Ok(Self::EndDX4),
            "End.DX6" => Ok(Self::EndDX6),
            "End.DT4" => Ok(Self::EndDT4),
            "End.DT6" => Ok(Self::EndDT6),
            "End.DT46" => Ok(Self::EndDT46),
            "End.B6.Encaps" => Ok(Self::EndB6Encap),
            // End.DT2U / End.DT2M / End.DX2 / End.DX2V are deliberately
            // absent: they are allocated by BGP EVPN (per-VNI or per-VPWS
            // service), never named in config.
            "End.M" => Ok(Self::EndM),
            other => Err(SidBehaviorParseError(other.to_string())),
        }
    }
}

#[derive(Debug)]
pub struct SidBehaviorParseError(pub String);

impl fmt::Display for SidBehaviorParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown SRv6 endpoint behavior: {:?}", self.0)
    }
}

impl std::error::Error for SidBehaviorParseError {}

/// SRv6 SID Structure (RFC 9352 §9): how the 128-bit SID is partitioned
/// into Locator-Block / Locator-Node / Function / Argument bits.
/// Required to install a uSID SID into the kernel because the
/// `seg6local` NEXT-C-SID flavor needs Lblen / Nflen attributes to
/// know what to shift; classic End / End.X don't carry one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SidStructure {
    pub lb_bits: u8,
    pub ln_bits: u8,
    pub fun_bits: u8,
    pub arg_bits: u8,
}

/// Optional context that disambiguates per-link / per-VRF SIDs. End is
/// always `None`; End.X carries the outgoing interface name. Future
/// per-VRF behaviors (End.DT4, End.DT6) would add a `Vrf(String)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidContext {
    None,
    Interface(String),
}

impl fmt::Display for SidContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "-"),
            Self::Interface(name) => write!(f, "Interface '{}'", name),
        }
    }
}

/// How the SID's function bits were chosen: by an allocator, or by the
/// configuration (a BGP VRF's `segment-routing srv6 function`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidAllocationType {
    Dynamic,
    Explicit,
}

impl fmt::Display for SidAllocationType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dynamic => write!(f, "dynamic"),
            Self::Explicit => write!(f, "explicit"),
        }
    }
}

/// Owner of a SID, rendered by the protocol name alone ("isis" / "bgp")
/// in the show table. The instance number is retained as a hook for
/// future multi-instance support (separate L1 / L2 IS-IS instances,
/// multiple BGP VRFs, ...) but is not displayed today — every protocol
/// passes 0 and there is no protocol-instance support yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidOwner {
    pub proto: String,
    pub instance: u32,
}

impl SidOwner {
    pub fn new(proto: impl Into<String>, instance: u32) -> Self {
        Self {
            proto: proto.into(),
            instance,
        }
    }

    /// RIB type for entries installed on behalf of this owner — drives
    /// the `show ipv6 route` code letter, the entry's administrative
    /// distance, and the kernel `proto` stamp on the seg6local route.
    /// Owners register as "isis", "ospfv3", or "bgp" today; unknown
    /// names conservatively map to IS-IS (the historical default,
    /// which used to be hard-coded for every SID regardless of owner).
    pub fn rib_type(&self) -> crate::rib::RibType {
        use crate::rib::RibType;
        match self.proto.as_str() {
            p if p.starts_with("ospf") => RibType::Ospf,
            "bgp" => RibType::Bgp,
            _ => RibType::Isis,
        }
    }
}

impl fmt::Display for SidOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Protocol name only. zebra-rs has no protocol-instance support
        // (`instance` is always 0), so an `isis(0)`-style suffix would be
        // noise in `show segment-routing srv6 sid` and the install logs.
        write!(f, "{}", self.proto)
    }
}

/// A single allocated SID — one row in `show segment-routing srv6 sid`.
/// Identified uniquely by `addr`; the registry rejects duplicate adds
/// without going through a Del first.
///
/// `ifindex` and `nh6` carry the install hints the FIB needs:
///   - End: `ifindex` is the loopback (the action is purely local
///     processing, but the kernel rejects seg6local routes without an
///     output device); `nh6` is `None`.
///   - End.X: `ifindex` is the outgoing link, `nh6` is the IPv6 link-
///     local of the neighbor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    pub addr: Ipv6Addr,
    pub behavior: SidBehavior,
    pub context: SidContext,
    pub owner: SidOwner,
    pub locator: String,
    pub allocation_type: SidAllocationType,
    pub ifindex: u32,
    pub nh6: Option<Ipv6Addr>,
    /// Partitioning of the SID's bits. Required for `UN`/`UA`; ignored
    /// for classic `End`/`EndX` (left `None`).
    pub structure: Option<SidStructure>,
    /// Kernel routing-table id the decap looks the inner packet up in,
    /// for the End.DT* behaviors. `0` means `RT_TABLE_MAIN` (the
    /// default IS-IS / static path lands inner traffic in the main
    /// table); BGP L3VPN-over-SRv6 sets it to the VRF's table so an
    /// End.DT46 decap lands in the right VRF. Ignored by End / End.X /
    /// uN / uA.
    pub table_id: u32,
    /// SRH segment list pushed by `End.B6.Encaps` (RFC 8986 §4.14), in
    /// forwarding order. Empty for every other behavior.
    pub segs: Vec<Ipv6Addr>,
    /// RFC 8986 §4.16 flavor bits (`locator::FLAVOR_*`), copied from the
    /// owning locator at allocation. Meaningful for End/uN (full mask) and
    /// End.X/uA (PSP only — their USP/USD variants are not implemented);
    /// always 0 for the DT*/B6/End.M service behaviors.
    pub flavors: u8,
}

impl Sid {
    /// The behavior with its flavors, as the show commands print it:
    /// `End`, `End (USD)`, `uN (PSP, USD)`, `End.X (PSP)`.
    pub fn behavior_text(&self) -> String {
        format!(
            "{}{}",
            self.behavior,
            super::locator::flavor_suffix(self.flavors)
        )
    }

    /// IPv6 prefix the FIB / RIB indexes this SID under. End / End.X /
    /// uA install at /128; uN is a *prefix* install (the locator's
    /// LB+LN portion) so the NEXT-CSID flavor matches every function
    /// value beneath it. Returns `Ipv6Net::new(addr, 128)` as a
    /// degenerate-fallback for uN without a SidStructure — that
    /// shouldn't happen in practice, but a /128 keeps the FIB and RIB
    /// in lock-step instead of one tracking the locator and the
    /// other tracking the host address.
    pub fn prefix(&self) -> Ipv6Net {
        match self.behavior {
            SidBehavior::End
            | SidBehavior::EndX
            | SidBehavior::UA
            | SidBehavior::EndDT4
            | SidBehavior::EndDT6
            | SidBehavior::EndDT46
            | SidBehavior::EndB6Encap
            | SidBehavior::EndDT2U
            | SidBehavior::EndDT2M
            | SidBehavior::EndM
            | SidBehavior::EndT
            | SidBehavior::EndDX4
            | SidBehavior::EndDX6
            | SidBehavior::EndDX2
            | SidBehavior::EndDX2V
            | SidBehavior::EndReplicate => {
                Ipv6Net::new(self.addr, 128).expect("/128 is always valid")
            }
            SidBehavior::UALib => {
                let plen = self
                    .structure
                    .map(|s| s.lb_bits.saturating_add(s.fun_bits))
                    .unwrap_or(128);
                let masked = mask_v6(self.addr, plen);
                Ipv6Net::new(masked, plen)
                    .unwrap_or_else(|_| Ipv6Net::new(self.addr, 128).expect("/128 is always valid"))
            }
            SidBehavior::UN | SidBehavior::UT => {
                let plen = self
                    .structure
                    .map(|s| s.lb_bits.saturating_add(s.ln_bits))
                    .unwrap_or(128);
                let masked = mask_v6(self.addr, plen);
                Ipv6Net::new(masked, plen)
                    .unwrap_or_else(|_| Ipv6Net::new(self.addr, 128).expect("/128 is always valid"))
            }
            // REPLACE-C-SID SIDs match Block + C-SID (LB+LN+Fun) — the
            // argument (with its container index) must stay wild.
            SidBehavior::EndRep | SidBehavior::EndXRep => {
                let plen = self
                    .structure
                    .map(|s| {
                        s.lb_bits
                            .saturating_add(s.ln_bits)
                            .saturating_add(s.fun_bits)
                    })
                    .unwrap_or(128);
                let masked = mask_v6(self.addr, plen);
                Ipv6Net::new(masked, plen)
                    .unwrap_or_else(|_| Ipv6Net::new(self.addr, 128).expect("/128 is always valid"))
            }
        }
    }
}

/// Zero the lower (128 - prefix_len) bits of `addr`.
fn mask_v6(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len >= 128 {
        return addr;
    }
    let bits = u128::from(addr);
    let shift = 128 - u32::from(prefix_len);
    let mask = !0u128 << shift;
    Ipv6Addr::from(bits & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn behavior_render_matches_show_table() {
        assert_eq!(SidBehavior::End.to_string(), "End");
        assert_eq!(SidBehavior::EndX.to_string(), "End.X");
        assert_eq!(SidBehavior::EndDT4.to_string(), "End.DT4");
        assert_eq!(SidBehavior::EndDT6.to_string(), "End.DT6");
        assert_eq!(SidBehavior::EndDT46.to_string(), "End.DT46");
    }

    #[test]
    fn behavior_round_trips_from_str() {
        // The static route YANG enum and the Display strings must stay
        // in sync — every value the YANG accepts must parse back.
        for variant in [
            SidBehavior::End,
            SidBehavior::EndX,
            SidBehavior::UN,
            SidBehavior::UA,
            SidBehavior::EndDT4,
            SidBehavior::EndDT6,
            SidBehavior::EndDT46,
        ] {
            let s = variant.to_string();
            let parsed: SidBehavior = s.parse().expect("round-trip");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn behavior_unknown_string_is_error() {
        assert!("End.DT1".parse::<SidBehavior>().is_err());
        assert!("end".parse::<SidBehavior>().is_err()); // case-sensitive
    }

    #[test]
    fn context_none_renders_as_dash() {
        // Operators expect a literal '-' for End SIDs (no interface
        // binding); empty string would look like a missing field.
        assert_eq!(SidContext::None.to_string(), "-");
    }

    #[test]
    fn context_interface_quotes_the_name() {
        assert_eq!(
            SidContext::Interface("enp0s7".into()).to_string(),
            "Interface 'enp0s7'"
        );
    }

    #[test]
    fn owner_renders_protocol_name_only() {
        // No protocol-instance support, so the instance is not shown.
        assert_eq!(SidOwner::new("isis", 0).to_string(), "isis");
        assert_eq!(SidOwner::new("bgp", 1).to_string(), "bgp");
    }

    #[test]
    fn sid_owner_maps_to_owning_rib_type() {
        use crate::rib::RibType;
        assert_eq!(SidOwner::new("isis", 0).rib_type(), RibType::Isis);
        assert_eq!(SidOwner::new("ospfv3", 0).rib_type(), RibType::Ospf);
        assert_eq!(SidOwner::new("ospf", 0).rib_type(), RibType::Ospf);
        assert_eq!(SidOwner::new("bgp", 0).rib_type(), RibType::Bgp);
        // Unknown owners keep the historical IS-IS default.
        assert_eq!(SidOwner::new("static", 0).rib_type(), RibType::Isis);
    }

    #[test]
    fn allocation_type_renders_lowercase() {
        // Lower-case matches the FRR-style table in the design doc and
        // keeps the column narrow.
        assert_eq!(SidAllocationType::Dynamic.to_string(), "dynamic");
        assert_eq!(SidAllocationType::Explicit.to_string(), "explicit");
    }
}
