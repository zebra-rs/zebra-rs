use netlink_packet_route::link::LinkFlags;

pub trait LinkFlagsExt {
    fn is_up(&self) -> bool;
    fn is_admin_up(&self) -> bool;
    fn is_lower_up(&self) -> bool;
    fn is_loopback(&self) -> bool;
    fn is_loopback_like(&self) -> bool;
}

impl LinkFlagsExt for LinkFlags {
    fn is_up(&self) -> bool {
        self.is_admin_up() && self.is_lower_up()
    }

    fn is_admin_up(&self) -> bool {
        (*self & LinkFlags::Up) == LinkFlags::Up
    }

    fn is_lower_up(&self) -> bool {
        (*self & LinkFlags::LowerUp) == LinkFlags::LowerUp
    }

    fn is_loopback(&self) -> bool {
        (*self & LinkFlags::Loopback) == LinkFlags::Loopback
    }

    /// Whether no neighbor can be on this device: the loopback, and any
    /// device that resolves no neighbor address (`IFF_NOARP`) without
    /// being one end of a point-to-point link. That is a dummy device
    /// and a VRF master, the usual carriers of a "loopback address"
    /// besides `lo`. A tunnel is `NOARP` too, but point-to-point: it has
    /// a neighbor.
    ///
    /// An address on such a device is ours and reachable through any
    /// link, so a session sourced from it does not ride the device.
    fn is_loopback_like(&self) -> bool {
        self.is_loopback()
            || (self.contains(LinkFlags::Noarp) && !self.contains(LinkFlags::Pointopoint))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_like_devices_have_no_neighbor() {
        let up = LinkFlags::Up | LinkFlags::LowerUp;
        // `lo`, a dummy device, a VRF master.
        assert!((up | LinkFlags::Loopback).is_loopback_like());
        assert!((up | LinkFlags::Broadcast | LinkFlags::Noarp).is_loopback_like());
        assert!((up | LinkFlags::Noarp | LinkFlags::Controller).is_loopback_like());
        // An Ethernet link, a bridge, a GRE or WireGuard tunnel.
        assert!(!(up | LinkFlags::Broadcast | LinkFlags::Multicast).is_loopback_like());
        assert!(!(up | LinkFlags::Pointopoint | LinkFlags::Noarp).is_loopback_like());
        assert!(!LinkFlags::default().is_loopback_like());
    }
}
