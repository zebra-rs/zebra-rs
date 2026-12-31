//! The domains a gateway PE's VRF joins (RFC 10039 §4): what it adds to the
//! D-PATH of a route it takes from one to the other, and how it finds a
//! route that went out of one of them and came back.

use std::fmt;
use std::str::FromStr;

use bgp_packet::{BgpAttr, DPath, DPathDomain};

use super::msg::ImportSource;

/// SAFI of an EVPN and of a VPNv4 / VPNv6 route, as ISF_SAFI_TYPE; 0 is for
/// a route of the VRF's own.
const ISF_SAFI_EVPN: u8 = 70;
const ISF_SAFI_IPVPN: u8 = 128;
const ISF_SAFI_LOCAL: u8 = 0;

/// A DOMAIN-ID, `<global>:<local>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainId {
    pub global: u32,
    pub local: u16,
}

impl FromStr for DomainId {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        let (global, local) = s.split_once(':').ok_or(())?;
        Ok(Self {
            global: global.parse().map_err(|_| ())?,
            local: local.parse().map_err(|_| ())?,
        })
    }
}

impl fmt::Display for DomainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.global, self.local)
    }
}

impl DomainId {
    fn with_safi(self, safi_type: u8) -> DPathDomain {
        DPathDomain {
            global: self.global,
            local: self.local,
            safi_type,
        }
    }

    fn is_of(self, domain: &DPathDomain) -> bool {
        (self.global, self.local) == (domain.global, domain.local)
    }
}

/// `router bgp vrf <name> domain-id {evpn|vpn|local}`, as configured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainIds {
    pub evpn: Option<DomainId>,
    pub vpn: Option<DomainId>,
    pub local: Option<DomainId>,
}

/// The domains of a VRF that uses D-PATH. One that has no such value adds
/// nothing to a D-PATH and finds no route looped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domains {
    evpn: DomainId,
    vpn: DomainId,
    local: Option<DomainId>,
}

impl DomainIds {
    /// The two sides both have a DOMAIN-ID, and not the same one: §4 asks
    /// for two distinct ones, and with one alone a route could leave without
    /// the domain it came from.
    pub fn domains(self) -> Option<Domains> {
        let (evpn, vpn) = (self.evpn?, self.vpn?);
        (evpn != vpn).then_some(Domains {
            evpn,
            vpn,
            local: self.local,
        })
    }
}

impl Domains {
    /// §4, point 4: has the route crossed a domain of this VRF already? The
    /// SAFI type the domain is listed with does not matter.
    pub fn looped(&self, attr: &BgpAttr) -> bool {
        let own = [Some(self.evpn), Some(self.vpn), self.local];
        attr.d_path.as_ref().is_some_and(|d_path| {
            d_path
                .domains()
                .any(|domain| own.iter().flatten().any(|id| id.is_of(domain)))
        })
    }

    /// Put the domain a route leaves in front of its D-PATH: the side it was
    /// imported `from`, or for one of the VRF's own (`None`) the `local` one,
    /// when it has one.
    pub fn leave(&self, attr: &mut BgpAttr, from: Option<ImportSource>) {
        let domain = match from {
            Some(ImportSource::Evpn) => self.evpn.with_safi(ISF_SAFI_EVPN),
            Some(ImportSource::Vpn) => self.vpn.with_safi(ISF_SAFI_IPVPN),
            None => match self.local {
                Some(local) => local.with_safi(ISF_SAFI_LOCAL),
                None => return,
            },
        };
        match &mut attr.d_path {
            Some(d_path) => d_path.prepend(domain),
            none => *none = Some(DPath::new(domain)),
        }
    }
}
