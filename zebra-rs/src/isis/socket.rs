use std::io::IoSlice;
use std::os::fd::{AsRawFd, RawFd};

use nix::sys::socket::{self, LinkAddr, SockaddrLike};
use socket2::{Domain, SockFilter, Socket, Type};

use super::network::{L1_ISS, L2_ISS, P2P_ISS};

const ISIS_BPF_FILTER: [SockFilter; 10] = [
    // l0: ldh [0]
    SockFilter::new(0x28, 0, 0, 0x00000000),
    // l1: jeq #0xfefe, l2, l4
    SockFilter::new(0x15, 0, 2, 0x0000fefe),
    // l2: ldb [3]
    SockFilter::new(0x30, 0, 0, 0x00000003),
    // l3: jmp l7
    SockFilter::new(0x05, 0, 0, 0x00000003),
    // l4: ldh proto
    SockFilter::new(0x28, 0, 0, 0xfffff000),
    // l5: jeq #0x00fe, l6, l9
    SockFilter::new(0x15, 0, 3, 0x000000fe),
    // l6: ldb [0]
    SockFilter::new(0x30, 0, 0, 0x00000000),
    // l7: jeq #0x83, l8, l9
    SockFilter::new(0x15, 0, 1, 0x00000083),
    // l8: ret #0x40000
    SockFilter::new(0x06, 0, 0, 0x00040000),
    // l9: ret #0
    SockFilter::new(0x06, 0, 0, 0x00000000),
];

pub fn isis_socket(ifindex: u32) -> Result<Socket, std::io::Error> {
    // Create with protocol 0 and attach the BPF filter BEFORE bind. An
    // AF_PACKET socket with protocol 0 is delivered nothing, and it is
    // bind() that installs the protocol hook — so this order leaves no
    // window where packets queue unfiltered (the libpcap recipe).
    //
    // The previous order (socket(ETH_P_ALL) → bind → attach_filter) had
    // two races: between socket() and bind() the socket captured from
    // EVERY interface, and anything queued before attach_filter() was
    // delivered despite the filter. Observed live as a burst of looped-
    // back mDNS packets from `lo` hitting the IS-IS parser (one "Error
    // Packet parse" per link socket mid-setup) at daemon start.
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, None)?;

    let _ = socket.set_nonblocking(true);

    socket.attach_filter(&ISIS_BPF_FILTER)?;

    let sockaddr = link_addr(libc::ETH_P_ALL as u16, ifindex, None);

    socket::bind(socket.as_raw_fd(), &sockaddr)?;

    join_isis_multicast(socket.as_raw_fd(), ifindex);

    Ok(socket)
}

/// Join the IS-IS L2 multicast groups on this interface's `AF_PACKET`
/// socket.
///
/// IS-IS runs directly over IEEE 802.3 and addresses its Hellos / SNPs /
/// LSPs to well-known L2 multicast MACs: AllL1ISs (`01:80:c2:00:00:14`)
/// and AllL2ISs (`01:80:c2:00:00:15`) on a LAN, and AllISs
/// (`09:00:2b:00:00:05`) on a point-to-point circuit. A physical NIC
/// applies a hardware multicast filter, so a raw `AF_PACKET` socket
/// receives these frames only if the interface has joined the group (or
/// is in promiscuous / all-multicast mode). Without the join, adjacencies
/// come up only while some other tool holds the NIC promiscuous (e.g.
/// `tcpdump`), then go silent — the neighbour hold timer stops being
/// refreshed and the adjacency is reaped ~hold-time later. A veth pair
/// delivers all multicast to its peer regardless of membership, which is
/// why the veth-based BDD suite never exercised this path.
///
/// All three groups are joined unconditionally at socket creation. The
/// socket is level- and circuit-type agnostic — the BPF filter already
/// accepts any IS-IS NLPID and the receive handlers gate by PDU type and
/// level — so joining every group up front also means a live
/// `network-type` (P2P↔LAN) or `is-type` (L1/L2) change needs no re-join.
///
/// A failed join is logged but non-fatal: it must not tear down the
/// link, and it keeps the previous "warn and skip on socket error"
/// contract of the caller intact for the fatal cases (bind / filter)
/// only.
///
/// Two failures are no warning ([`expected_join_failure`]). A socket is
/// made for every link the daemon sees, and
///
/// - a link with no Ethernet address (a TUN device, an IP tunnel) has no
///   multicast filter for these groups, and IS-IS no frame to send on it:
///   the kernel answers `EINVAL`;
/// - a link can be gone by the time it is asked for, deleted or moved to
///   another network namespace right after the kernel announced it: the
///   answer is `ENODEV`. A test harness that makes its veth pairs in the
///   daemon's namespace and moves them out does that for every one.
///
/// Either is said once for the link, at debug.
fn join_isis_multicast(fd: i32, ifindex: u32) {
    for group in [L1_ISS, L2_ISS, P2P_ISS] {
        let mreq = isis_mreq(ifindex, &group);
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                libc::PACKET_ADD_MEMBERSHIP,
                &mreq as *const libc::packet_mreq as *const libc::c_void,
                std::mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            if let Some(why) = expected_join_failure(&err) {
                // The two other groups would get the same answer.
                tracing::debug!(
                    "isis: ifindex {} {}, multicast groups not joined",
                    ifindex,
                    why
                );
                return;
            }
            tracing::warn!(
                "isis: PACKET_ADD_MEMBERSHIP for {:02x?} on ifindex {} failed: {}",
                group,
                ifindex,
                err
            );
        }
    }
}

/// What a failed `PACKET_ADD_MEMBERSHIP` says of the link when the
/// failure is one to expect, and `None` when it is one to report.
///
/// - `EINVAL`: the link has no Ethernet address. The kernel refuses a
///   `PACKET_MR_MULTICAST` group whose address is not the length of the
///   device's own (`packet_mc_add`, `packet_dev_mc`), and the request
///   built by [`isis_mreq`] gives it no other reason for that answer: a
///   device whose hardware address is not 6 octets long, which a TUN
///   device (0) and an IPv4 tunnel (4) are.
/// - `ENODEV`: no device has that ifindex in this network namespace any
///   more ([`link_is_gone`]).
fn expected_join_failure(err: &std::io::Error) -> Option<&'static str> {
    if err.raw_os_error() == Some(libc::EINVAL) {
        Some("has no Ethernet address")
    } else if link_is_gone(err) {
        Some("is gone")
    } else {
        None
    }
}

/// Whether a socket call failed because the link it names is not there:
/// `ENODEV`, from `bind` as from the membership request. The link was
/// deleted, or moved to another network namespace, between the kernel's
/// announcement of it and the call. Nothing is wrong, and nothing is
/// left to do for the link.
pub(crate) fn link_is_gone(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENODEV)
}

/// Build the `PACKET_MR_MULTICAST` membership request for one group MAC on
/// `ifindex`. Split out from the syscall so the wire-level fields can be
/// unit-tested without `CAP_NET_RAW`.
fn isis_mreq(ifindex: u32, group: &[u8; 6]) -> libc::packet_mreq {
    let mut mreq: libc::packet_mreq = unsafe { std::mem::zeroed() };
    mreq.mr_ifindex = ifindex as i32;
    mreq.mr_type = libc::PACKET_MR_MULTICAST as u16;
    mreq.mr_alen = 6;
    mreq.mr_address[..6].copy_from_slice(group);
    mreq
}

fn sockaddr_ll(protocol: u16, ifindex: u32, addr: Option<[u8; 6]>) -> libc::sockaddr_ll {
    let mut sll = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: protocol.to_be(),
        sll_ifindex: ifindex as i32,
        sll_halen: 0,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_addr: [0; 8],
    };
    if let Some(addr) = addr {
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&addr);
    }
    sll
}

pub fn link_addr(protocol: u16, ifindex: u32, addr: Option<[u8; 6]>) -> LinkAddr {
    let sll = sockaddr_ll(protocol, ifindex, addr);
    let ssl_len = std::mem::size_of_val(&sll) as libc::socklen_t;
    unsafe { LinkAddr::from_raw(&sll as *const _ as *const _, Some(ssl_len)) }.unwrap()
}

/// The longest hardware address a network device has (the kernel's
/// `MAX_ADDR_LEN`).
const MAX_ADDR_LEN: usize = 32;

/// The address a frame is sent to: a `sockaddr_ll` with the room behind
/// it that the longest hardware address takes.
///
/// A `sockaddr_ll` has eight octets for the address, which is enough
/// for Ethernet's six. But a send on a `SOCK_DGRAM` packet socket is
/// refused, `EINVAL`, when the address handed over is shorter than the
/// *device's* own, whatever length the address states (`packet_snd`:
/// `msg_namelen < dev->addr_len + offsetof(sockaddr_ll, sll_addr)`). An
/// ip6gre tunnel's hardware address is its local IPv6 address, sixteen
/// octets: with a plain `sockaddr_ll` no frame was ever sent on one.
#[repr(C)]
struct SendAddr {
    sll: libc::sockaddr_ll,
    room: [u8; MAX_ADDR_LEN - 8],
}

/// Send `iov` as one frame out of `ifindex`, under `protocol`, to the
/// link-layer address `dest` where the link has addresses.
pub fn send_frame(
    fd: RawFd,
    iov: &[IoSlice<'_>],
    protocol: u16,
    ifindex: u32,
    dest: Option<[u8; 6]>,
) -> std::io::Result<usize> {
    let mut addr = SendAddr {
        sll: sockaddr_ll(protocol, ifindex, dest),
        room: [0; MAX_ADDR_LEN - 8],
    };
    // Zeroed and then filled in: `msghdr` has padding fields on some C
    // libraries, which a literal would have to name.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr as *mut SendAddr as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<SendAddr>() as libc::socklen_t;
    // An `IoSlice` is an `iovec` (the standard library says so), and
    // `sendmsg` does not write through the pointer.
    msg.msg_iov = iov.as_ptr() as *mut libc::iovec;
    msg.msg_iovlen = iov.len() as _;
    let sent = unsafe { libc::sendmsg(fd, &msg, 0) };
    if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The membership request must name the interface, ask for a specific
    /// multicast group (PACKET_MR_MULTICAST, not ALLMULTI/PROMISC), and
    /// carry the exact 6-byte group MAC in the low bytes with alen=6. A
    /// wrong alen or a byte-swapped MAC would make the kernel program the
    /// wrong hardware filter and silently drop IS-IS frames.
    #[test]
    fn mreq_targets_the_group_mac() {
        for group in [L1_ISS, L2_ISS, P2P_ISS] {
            let mreq = isis_mreq(7, &group);
            assert_eq!(mreq.mr_ifindex, 7);
            assert_eq!(mreq.mr_type, libc::PACKET_MR_MULTICAST as u16);
            assert_eq!(mreq.mr_alen, 6);
            assert_eq!(&mreq.mr_address[..6], &group[..]);
            // Padding bytes past the address length stay zero.
            assert_eq!(&mreq.mr_address[6..], &[0, 0]);
        }
    }

    /// Two answers to the join are to be expected, and each used to
    /// bring three warnings for every link event: `EINVAL`, the kernel
    /// saying the link's hardware address is not 6 octets long (a TUN
    /// device, an IP tunnel), and `ENODEV`, the link gone before it was
    /// asked for (a veth made here and moved to another namespace). Any
    /// other failure is still one to warn about: memory, a missing
    /// capability.
    #[test]
    fn the_join_failures_to_expect_are_einval_and_enodev() {
        let err = std::io::Error::from_raw_os_error;
        assert_eq!(
            expected_join_failure(&err(libc::EINVAL)),
            Some("has no Ethernet address")
        );
        assert_eq!(expected_join_failure(&err(libc::ENODEV)), Some("is gone"));
        for errno in [libc::ENOMEM, libc::EPERM, libc::ENOBUFS, libc::ENXIO] {
            assert_eq!(expected_join_failure(&err(errno)), None, "errno {errno}");
        }
        // An error that carries no errno is neither answer.
        let other = std::io::Error::other("no errno");
        assert_eq!(expected_join_failure(&other), None);
    }

    /// Only `ENODEV` says the link is gone. A missing capability
    /// (`EPERM`), which is what a daemon without `CAP_NET_RAW` gets
    /// opening the socket, is not that, and has to stay a warning.
    #[test]
    fn only_enodev_means_the_link_is_gone() {
        let err = std::io::Error::from_raw_os_error;
        assert!(link_is_gone(&err(libc::ENODEV)));
        for errno in [libc::EPERM, libc::EACCES, libc::EINVAL, libc::ENXIO] {
            assert!(!link_is_gone(&err(errno)), "errno {errno}");
        }
        assert!(!link_is_gone(&std::io::Error::other("no errno")));
    }

    /// The address a frame is sent to has room for a hardware address
    /// of any device, behind a `sockaddr_ll` laid out as the kernel
    /// reads it: twelve octets, then the address. Twenty octets in all,
    /// a `sockaddr_ll` and no more, is what an ip6gre tunnel refuses.
    #[test]
    fn the_send_address_has_room_for_any_hardware_address() {
        let before_addr = std::mem::offset_of!(libc::sockaddr_ll, sll_addr);
        assert_eq!(before_addr, 12);
        assert_eq!(std::mem::offset_of!(SendAddr, sll), 0);
        assert_eq!(std::mem::size_of::<SendAddr>(), before_addr + MAX_ADDR_LEN);
        // An ip6gre tunnel's address is an IPv6 address.
        assert!(std::mem::size_of::<SendAddr>() >= before_addr + 16);
        assert!(std::mem::size_of::<libc::sockaddr_ll>() < before_addr + 16);
    }

    /// What the frame is sent under and to is in the `sockaddr_ll`: the
    /// protocol in network order, the interface, and the six octets of
    /// a group address, or no address at all on a link that has none.
    #[test]
    fn the_sockaddr_names_the_protocol_the_link_and_the_group() {
        let sll = sockaddr_ll(0x00FE, 7, None);
        assert_eq!(sll.sll_family, libc::AF_PACKET as u16);
        assert_eq!(sll.sll_protocol, 0x00FEu16.to_be());
        assert_eq!(sll.sll_ifindex, 7);
        assert_eq!(sll.sll_halen, 0);
        assert_eq!(sll.sll_addr, [0; 8]);

        let sll = sockaddr_ll(53, 7, Some(P2P_ISS));
        assert_eq!(sll.sll_protocol, 53u16.to_be());
        assert_eq!(sll.sll_halen, 6);
        assert_eq!(&sll.sll_addr[..6], &P2P_ISS[..]);
        assert_eq!(&sll.sll_addr[6..], &[0, 0]);
    }

    /// Guard the exact IS-IS group MACs — AllL1ISs, AllL2ISs, AllISs.
    /// These are what the send path targets; the join must match or RX
    /// and TX diverge.
    #[test]
    fn isis_group_macs_are_well_known() {
        assert_eq!(L1_ISS, [0x01, 0x80, 0xC2, 0x00, 0x00, 0x14]);
        assert_eq!(L2_ISS, [0x01, 0x80, 0xC2, 0x00, 0x00, 0x15]);
        assert_eq!(P2P_ISS, [0x09, 0x00, 0x2B, 0x00, 0x00, 0x05]);
    }
}
