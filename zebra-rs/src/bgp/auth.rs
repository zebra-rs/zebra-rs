// TCP MD5 (RFC 2385) and TCP-AO (RFC 5925 / RFC 5926) setsockopt
// helpers for BGP session authentication, plus the zebra-rs-side
// RFC 8177 key-chain data model used by TCP-AO.
//
// Linux-only; non-Linux builds log a warning and no-op so that
// configuration with MD5 / AO still parses but does not enforce
// authentication. This matches zebra-rs's Linux-primary posture.

use std::io;
use std::net::IpAddr;

pub mod rollover;
use rollover::{AoKeys, can_follow};

#[cfg(target_os = "linux")]
use std::{mem, os::fd::RawFd};

#[cfg(target_os = "linux")]
#[repr(C)]
struct TcpMd5Sig {
    tcpm_addr: libc::sockaddr_storage,
    tcpm_flags: u8,
    tcpm_prefixlen: u8,
    tcpm_keylen: u16,
    tcpm_ifindex: i32,
    tcpm_key: [u8; libc::TCP_MD5SIG_MAXKEYLEN],
}

/// `TCP_MD5SIG_FLAG_PREFIX` from `<linux/tcp.h>`: interpret
/// `tcpm_prefixlen` so the key covers a whole prefix instead of the
/// single address in `tcpm_addr`. Not exposed by the `libc` crate for
/// linux targets (only for hurd), so it is spelled out here.
#[cfg(target_os = "linux")]
const TCP_MD5SIG_FLAG_PREFIX: u8 = 0x1;

/// Install a TCP MD5 shared secret on `fd` keyed by `peer_ip`.
///
/// Must be called:
/// - Before `connect()` on an active-side `TcpSocket` (so the outgoing
///   SYN carries a valid MD5 option).
/// - Before the peer's SYN arrives on a listening socket (so the
///   handshake can validate the incoming MD5 option).
///
/// An empty `key` removes the entry for that peer on the socket.
#[cfg(target_os = "linux")]
pub fn set_tcp_md5_key(fd: RawFd, peer_ip: IpAddr, key: &[u8]) -> io::Result<()> {
    set_md5(fd, peer_ip, None, key)
}

/// Whether `err` is the kernel's answer to the removal of a key the
/// socket does not have: an empty `key` asks for the removal, and
/// ENOENT says there was nothing to remove.
///
/// That is the state asked for, not a failure. It is also the common
/// case: a listener is swept for every neighbor each time it is bound
/// or a neighbor's configuration changes, and a neighbor without a
/// password has no key there. A failed install, and a removal that
/// fails any other way, stay errors.
pub fn md5_nothing_to_remove(key: &[u8], err: &io::Error) -> bool {
    key.is_empty() && err.kind() == io::ErrorKind::NotFound
}

/// Prefix-scoped variant: one key authenticates every source inside
/// `prefix`. This is what makes TCP MD5 usable with
/// `dynamic-neighbors` — the listener must validate the MD5 option on
/// a SYN whose source has no peer entry yet (the peer is only
/// materialized *after* the handshake completes), so a per-address key
/// can never be installed in time.
///
/// Requires `TCP_MD5SIG_EXT` (Linux 4.13+). An empty `key` removes the
/// prefix entry.
#[cfg(target_os = "linux")]
pub fn set_tcp_md5_key_prefix(fd: RawFd, prefix: ipnet::IpNet, key: &[u8]) -> io::Result<()> {
    // `network()` truncates host bits: the kernel matches on the
    // masked address, and a key installed under an unmasked one would
    // silently never match an inbound SYN.
    set_md5(fd, prefix.network(), Some(prefix.prefix_len()), key)
}

/// Shared core for both scopes. `prefixlen` of `None` keys the entry
/// on the exact address (classic `TCP_MD5SIG`); `Some(len)` switches
/// to the extended request that carries the prefix length.
#[cfg(target_os = "linux")]
fn set_md5(fd: RawFd, addr: IpAddr, prefixlen: Option<u8>, key: &[u8]) -> io::Result<()> {
    if key.len() > libc::TCP_MD5SIG_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "TCP MD5 key too long ({} > {})",
                key.len(),
                libc::TCP_MD5SIG_MAXKEYLEN
            ),
        ));
    }

    let mut sig: TcpMd5Sig = unsafe { mem::zeroed() };
    match addr {
        IpAddr::V4(a) => {
            let sa = unsafe {
                &mut *(&mut sig.tcpm_addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
            };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(a).to_be(),
            };
        }
        IpAddr::V6(a) => {
            let sa = unsafe {
                &mut *(&mut sig.tcpm_addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6)
            };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_addr.s6_addr = a.octets();
        }
    }
    sig.tcpm_keylen = key.len() as u16;
    sig.tcpm_key[..key.len()].copy_from_slice(key);

    let optname = match prefixlen {
        Some(len) => {
            sig.tcpm_flags = TCP_MD5SIG_FLAG_PREFIX;
            sig.tcpm_prefixlen = len;
            libc::TCP_MD5SIG_EXT
        }
        None => libc::TCP_MD5SIG,
    };

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            optname,
            &sig as *const TcpMd5Sig as *const libc::c_void,
            mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_tcp_md5_key(_fd: i32, _peer_ip: IpAddr, _key: &[u8]) -> io::Result<()> {
    tracing::warn!("TCP MD5 authentication not supported on this platform; no-op");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_tcp_md5_key_prefix(_fd: i32, _prefix: ipnet::IpNet, _key: &[u8]) -> io::Result<()> {
    tracing::warn!("TCP MD5 authentication not supported on this platform; no-op");
    Ok(())
}

// =========================================================
// TCP-AO (RFC 5925) setsockopt wrapper.
// =========================================================

#[cfg(target_os = "linux")]
const TCP_AO_ADD_KEY: libc::c_int = 38;
#[cfg(target_os = "linux")]
const TCP_AO_DEL_KEY: libc::c_int = 39;
/// For a listener only: the key cannot be found any more when the call
/// returns, which does not wait for it to be freed. That takes some 7 ms a
/// key, and a listen-range can have many.
#[cfg(target_os = "linux")]
const TCP_AO_DEL_ASYNC: u32 = 1 << 2;
#[cfg(target_os = "linux")]
const TCP_AO_MAXKEYLEN: usize = 80;
#[cfg(target_os = "linux")]
const TCP_AO_ALG_NAME_MAX: usize = 64;
#[cfg(target_os = "linux")]
const TCP_AO_KEYF_EXCLUDE_OPT: u8 = 1 << 1;

// struct tcp_ao_add from <linux/tcp.h> (kernel >= 6.7).
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoAdd {
    addr: libc::sockaddr_storage,
    alg_name: [u8; TCP_AO_ALG_NAME_MAX],
    ifindex: i32,
    flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    key: [u8; TCP_AO_MAXKEYLEN],
}

// struct tcp_ao_del from <linux/tcp.h>.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoDel {
    addr: libc::sockaddr_storage,
    ifindex: i32,
    flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    current_key: u8,
    rnext: u8,
    keyflags: u8,
    del_async: u8,
}

#[cfg(target_os = "linux")]
fn fill_sockaddr(addr: &mut libc::sockaddr_storage, peer_ip: IpAddr) {
    match peer_ip {
        IpAddr::V4(a) => {
            let sa =
                unsafe { &mut *(addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in) };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(a).to_be(),
            };
        }
        IpAddr::V6(a) => {
            let sa =
                unsafe { &mut *(addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6) };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_addr.s6_addr = a.octets();
        }
    }
}

/// Install a TCP-AO Master Key Tuple for `peer_ip` on `fd` via
/// `setsockopt(TCP_AO_ADD_KEY)`.
///
/// - `alg_name`: Linux crypto API name, e.g. `"hmac(sha1)"`.
/// - `key`: raw master key bytes (≤ 80 B).
/// - `send_id` / `recv_id`: RFC 5925 §3.1 on-wire KeyIDs.
/// - `include_tcp_options`: when false, sets
///   `TCP_AO_KEYF_EXCLUDE_OPT` so the MAC does not cover TCP
///   options other than TCP-AO itself.
///
/// Must be called before `connect()` on the active side and before
/// the peer's SYN arrives on the listener side.
#[cfg(target_os = "linux")]
pub fn set_tcp_ao_key(
    fd: RawFd,
    peer_ip: IpAddr,
    alg_name: &str,
    key: &[u8],
    send_id: u8,
    recv_id: u8,
    include_tcp_options: bool,
) -> io::Result<()> {
    set_ao(
        fd,
        peer_ip,
        None,
        alg_name,
        key,
        send_id,
        recv_id,
        include_tcp_options,
    )
}

/// Prefix-scoped variant: one MKT authenticates every source inside
/// `prefix`. The dynamic-neighbors counterpart of
/// [`set_tcp_md5_key_prefix`] — a listen-range peer is materialized
/// only after its SYN is accepted, but the kernel verifies the AO MAC
/// during the handshake, so a per-address MKT can never be installed
/// in time.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn set_tcp_ao_key_prefix(
    fd: RawFd,
    prefix: ipnet::IpNet,
    alg_name: &str,
    key: &[u8],
    send_id: u8,
    recv_id: u8,
    include_tcp_options: bool,
) -> io::Result<()> {
    // Masked, for the same reason as MD5: the kernel matches the
    // inbound source against the masked network.
    set_ao(
        fd,
        prefix.network(),
        Some(prefix.prefix_len()),
        alg_name,
        key,
        send_id,
        recv_id,
        include_tcp_options,
    )
}

/// Shared core. `prefixlen` of `None` keys the MKT on the exact
/// address (host prefix, the static-peer case); `Some(len)` scopes it
/// to a whole prefix.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn set_ao(
    fd: RawFd,
    addr: IpAddr,
    prefixlen: Option<u8>,
    alg_name: &str,
    key: &[u8],
    send_id: u8,
    recv_id: u8,
    include_tcp_options: bool,
) -> io::Result<()> {
    let peer_ip = addr;
    if key.len() > TCP_AO_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TCP-AO key too long ({} > {})", key.len(), TCP_AO_MAXKEYLEN),
        ));
    }
    if alg_name.len() >= TCP_AO_ALG_NAME_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "TCP-AO algorithm name too long ({} >= {})",
                alg_name.len(),
                TCP_AO_ALG_NAME_MAX
            ),
        ));
    }

    let mut add: TcpAoAdd = unsafe { mem::zeroed() };
    fill_sockaddr(&mut add.addr, peer_ip);
    add.alg_name[..alg_name.len()].copy_from_slice(alg_name.as_bytes());
    add.prefix = prefixlen.unwrap_or(if peer_ip.is_ipv4() { 32 } else { 128 });
    add.sndid = send_id;
    add.rcvid = recv_id;
    add.maclen = 12; // RFC 5926 default 96-bit MAC
    add.keylen = key.len() as u8;
    add.key[..key.len()].copy_from_slice(key);
    if !include_tcp_options {
        add.keyflags |= TCP_AO_KEYF_EXCLUDE_OPT;
    }

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_AO_ADD_KEY,
            &add as *const TcpAoAdd as *const libc::c_void,
            mem::size_of::<TcpAoAdd>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Remove the TCP-AO MKT for `peer_ip` from the listener `fd`.
#[cfg(target_os = "linux")]
pub fn del_tcp_ao_key(fd: RawFd, peer_ip: IpAddr, send_id: u8, recv_id: u8) -> io::Result<()> {
    del_ao(fd, peer_ip, None, send_id, recv_id)
}

/// Remove a prefix-scoped MKT from the listener `fd`. The kernel keys MKTs by
/// (address, prefixlen, send_id, recv_id), so a prefix entry must be
/// deleted with the same prefix length it was added under — deleting
/// it as a host route silently leaves it installed.
#[cfg(target_os = "linux")]
pub fn del_tcp_ao_key_prefix(
    fd: RawFd,
    prefix: ipnet::IpNet,
    send_id: u8,
    recv_id: u8,
) -> io::Result<()> {
    del_ao(
        fd,
        prefix.network(),
        Some(prefix.prefix_len()),
        send_id,
        recv_id,
    )
}

#[cfg(target_os = "linux")]
fn del_ao(
    fd: RawFd,
    peer_ip: IpAddr,
    prefixlen: Option<u8>,
    send_id: u8,
    recv_id: u8,
) -> io::Result<()> {
    let mut addr: libc::sockaddr_storage = unsafe { mem::zeroed() };
    fill_sockaddr(&mut addr, peer_ip);
    let prefix = prefixlen.unwrap_or(if peer_ip.is_ipv4() { 32 } else { 128 });
    del_ao_of(fd, addr, prefix, send_id, recv_id, true)
}

#[cfg(target_os = "linux")]
fn del_ao_of(
    fd: RawFd,
    addr: libc::sockaddr_storage,
    prefix: u8,
    send_id: u8,
    recv_id: u8,
    of_listener: bool,
) -> io::Result<()> {
    let mut del: TcpAoDel = unsafe { mem::zeroed() };
    if of_listener {
        del.flags = TCP_AO_DEL_ASYNC;
    }
    del.addr = addr;
    del.prefix = prefix;
    del.sndid = send_id;
    del.rcvid = recv_id;

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_AO_DEL_KEY,
            &del as *const TcpAoDel as *const libc::c_void,
            mem::size_of::<TcpAoDel>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_tcp_ao_key(
    _fd: i32,
    _peer_ip: IpAddr,
    _alg_name: &str,
    _key: &[u8],
    _send_id: u8,
    _recv_id: u8,
    _include_tcp_options: bool,
) -> io::Result<()> {
    tracing::warn!("TCP-AO authentication not supported on this platform; no-op");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn del_tcp_ao_key(_fd: i32, _peer_ip: IpAddr, _send_id: u8, _recv_id: u8) -> io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub fn set_tcp_ao_key_prefix(
    _fd: i32,
    _prefix: ipnet::IpNet,
    _alg_name: &str,
    _key: &[u8],
    _send_id: u8,
    _recv_id: u8,
    _include_tcp_options: bool,
) -> io::Result<()> {
    tracing::warn!("TCP-AO authentication not supported on this platform; no-op");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn del_tcp_ao_key_prefix(
    _fd: i32,
    _prefix: ipnet::IpNet,
    _send_id: u8,
    _recv_id: u8,
) -> io::Result<()> {
    Ok(())
}

// =========================================================
// TCP-AO key-chain resolution.
//
// The on-disk `/key-chains/...` data model lives in
// `policy::keychain` and is pushed to BGP as `PolicyRx::KeyChain`
// snapshots. The types below are just the BGP-side bindings that
// translate one of those policy keys into the kernel
// setsockopt struct.
// =========================================================

/// Project the shared policy algorithm enum onto the Linux crypto
/// API name passed in `tcp_ao_add.alg_name`. Returns `None` for
/// algorithms the kernel path doesn't implement here — `Md5` in
/// particular belongs to TCP-MD5's flat-password flow (RFC 2385),
/// not TCP-AO's key-chain flow, so the resolve falls through.
pub fn tcp_ao_alg_from_policy(a: crate::policy::CryptoAlgorithm) -> Option<&'static str> {
    use crate::policy::CryptoAlgorithm as P;
    match a {
        P::HmacSha1 => Some("hmac(sha1)"),
        P::AesCmacPrf128 => Some("cmac(aes128)"),
        P::HmacSha256 => Some("hmac(sha256)"),
        P::HmacSha384 => Some("hmac(sha384)"),
        P::HmacSha512 => Some("hmac(sha512)"),
        P::Md5 => None,
    }
}

/// Per-neighbor TCP-AO configuration (zebra-bgp-auth.yang `tcp-ao`
/// presence container).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AoConfig {
    /// Name of a configured key chain under `/key-chains`.
    pub key_chain: String,
    /// Whether the TCP-AO MAC covers TCP options other than TCP-AO
    /// itself. Maps to Linux TCP_AO_KEYF_EXCLUDE_OPT (inverted).
    pub include_tcp_options: bool,
}

impl Default for AoConfig {
    fn default() -> Self {
        Self {
            key_chain: String::new(),
            include_tcp_options: true,
        }
    }
}

/// Fully resolved TCP-AO parameters for a specific session, ready to
/// pass into `set_tcp_ao_key`. Cached on `PeerTransportConfig` so the
/// active-side `peer_connect` can apply it without needing to walk
/// the `Bgp` registry at spawn time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAoKey {
    pub alg_name: &'static str,
    pub key_material: Vec<u8>,
    pub send_id: u8,
    pub recv_id: u8,
    pub include_tcp_options: bool,
}

impl AoConfig {
    /// Resolve `(key-chain name, include-tcp-options)` against the
    /// policy-driven snapshot, at `now`. Picks the lowest key-id of the
    /// keys `now` is in the lifetime of. Returns `None` if the chain is
    /// missing, has no key, or the chosen key lacks an algorithm BGP can
    /// speak, SendID or RecvID.
    pub fn resolve(
        &self,
        key_chains: &std::collections::BTreeMap<String, crate::policy::KeyChain>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<ResolvedAoKey> {
        let chain = key_chains.get(&self.key_chain)?;
        let (_, key) = *chain.send_keys(now).first()?;
        self.of(key)
    }

    /// [`Self::resolve`], with the keys to accept. The policy actor sends
    /// the chain again when either changes, and an open connection then
    /// follows ([`rollover`]).
    pub fn keys(
        &self,
        key_chains: &std::collections::BTreeMap<String, crate::policy::KeyChain>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<AoKeys> {
        let key = self.resolve(key_chains, now)?;
        let accept = key_chains.get(&self.key_chain)?.accept_keys(now);
        Some(AoKeys {
            key,
            accept: accept.iter().filter_map(|(_, key)| self.of(key)).collect(),
        })
    }

    /// `key` as TCP-AO uses it.
    fn of(&self, key: &crate::policy::Key) -> Option<ResolvedAoKey> {
        Some(ResolvedAoKey {
            alg_name: tcp_ao_alg_from_policy(key.algo?)?,
            key_material: key.key_material.clone(),
            send_id: key.send_id?,
            recv_id: key.recv_id?,
            include_tcp_options: self.include_tcp_options,
        })
    }
}

#[cfg(target_os = "linux")]
const TCP_AO_GET_KEYS: libc::c_int = 41;
#[cfg(target_os = "linux")]
const TCP_AO_GET_CURRENT: u16 = 1 << 0;
#[cfg(target_os = "linux")]
const TCP_AO_GET_RNEXT: u16 = 1 << 1;
#[cfg(target_os = "linux")]
const TCP_AO_GET_ALL: u16 = 1 << 2;

// struct tcp_ao_getsockopt from <linux/tcp.h>.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct TcpAoGet {
    addr: libc::sockaddr_storage,
    alg_name: [u8; TCP_AO_ALG_NAME_MAX],
    key: [u8; TCP_AO_MAXKEYLEN],
    nkeys: u32,
    flags: u16,
    sndid: u8,
    rcvid: u8,
    prefix: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    ifindex: i32,
    pkt_good: u64,
    pkt_bad: u64,
}

#[cfg(target_os = "linux")]
impl TcpAoGet {
    /// Whether the two are one key, wherever each is put.
    fn is(&self, other: &Self) -> bool {
        let of = |k: &Self| (k.sndid, k.rcvid, k.keyflags, k.maclen, k.keylen);
        self.alg_name == other.alg_name && self.key == other.key && of(self) == of(other)
    }
}

/// The TCP-AO keys of the socket `fd`. `ENOENT` when it is not under
/// TCP-AO.
#[cfg(target_os = "linux")]
fn ao_keys(fd: RawFd) -> io::Result<Vec<TcpAoGet>> {
    let mut room = 8;
    loop {
        let mut keys: Vec<TcpAoGet> = vec![unsafe { mem::zeroed() }; room];
        keys[0].nkeys = room as u32;
        keys[0].flags = TCP_AO_GET_ALL;
        // The length is that of one entry; `nkeys` has how many there are.
        let mut len = mem::size_of::<TcpAoGet>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_AO_GET_KEYS,
                keys.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        let found = keys[0].nkeys as usize;
        if found <= room {
            keys.truncate(found);
            return Ok(keys);
        }
        room = found;
    }
}

/// `key` as the kernel tells of it, which is not as it was given: an
/// algorithm can have another name there (`cmac(aes128)` is `cmac(aes)`),
/// and a key for AES-CMAC that is not of 16 octets is the one derived from
/// it (RFC 5926 §3.1.1.2). So give it to a socket that is not used for
/// anything else, and read it back.
#[cfg(target_os = "linux")]
fn as_held(key: &ResolvedAoKey) -> io::Result<TcpAoGet> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    set_tcp_ao_key(
        socket.as_raw_fd(),
        std::net::Ipv4Addr::LOCALHOST.into(),
        key.alg_name,
        &key.key_material,
        key.send_id,
        key.recv_id,
        key.include_tcp_options,
    )?;
    let held = ao_keys(socket.as_raw_fd())?;
    held.into_iter()
        .next()
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Hold the accepted connection `fd` to `key`: an error unless it was made
/// under that key, and no other can be used on it from here on.
///
/// The kernel takes a SYN that is not signed when the listener has no key
/// for the address it is from, and one signed with any of the keys that
/// it has for it, all of which the accepted socket is given. The global
/// listener has one key for an address, that of a neighbor or of the listen
/// range (`reconcile_listener_ao`), but for two neighbors with one
/// link-local address; this does not rely on it.
#[cfg(target_os = "linux")]
pub fn hold_to_key(fd: RawFd, key: &ResolvedAoKey) -> io::Result<()> {
    let key = as_held(key)?;
    let (own, others): (Vec<_>, Vec<_>) = ao_keys(fd)?.into_iter().partition(|held| held.is(&key));
    // RNext_key is the one the SYN was signed with, and Current_key the
    // one it asked to be answered with.
    let used = |flag| own.iter().any(|held| held.flags & flag != 0);
    let another = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the connection is under another TCP-AO key",
        )
    };
    if !used(TCP_AO_GET_RNEXT) || !used(TCP_AO_GET_CURRENT) {
        return Err(another());
    }
    for other in &others {
        del_ao_of(
            fd,
            other.addr,
            other.prefix,
            other.sndid,
            other.rcvid,
            false,
        )?;
    }
    // What came in under one of them before it was taken off.
    if others.iter().any(|other| other.pkt_good != 0) {
        return Err(another());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn hold_to_key(_fd: i32, _key: &ResolvedAoKey) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Have the listener `fd` hold `want` for the SYNs of `addr`, and no key
/// that was there before. `installed` is what it holds. For the listener
/// of a VRF: the global one has `reconcile_listener_ao`.
///
/// The kernel knows a key by (address, SendID, RecvID) and refuses a
/// second one (EEXIST), so the old one goes first, also where only its
/// material changed.
pub fn sync_listener_ao(
    fd: i32,
    addr: IpAddr,
    installed: &mut Option<ResolvedAoKey>,
    want: Option<&ResolvedAoKey>,
) {
    if installed.as_ref() == want {
        return;
    }
    if let Some(old) = installed.take()
        && let Err(e) = del_tcp_ao_key(fd, addr, old.send_id, old.recv_id)
    {
        tracing::warn!(
            peer = %addr,
            send_id = old.send_id,
            recv_id = old.recv_id,
            error = %e,
            "TCP-AO del on listener failed; entry may be stale",
        );
    }
    let Some(key) = want else {
        return;
    };
    match set_tcp_ao_key(
        fd,
        addr,
        key.alg_name,
        &key.key_material,
        key.send_id,
        key.recv_id,
        key.include_tcp_options,
    ) {
        Ok(()) => *installed = Some(key.clone()),
        Err(e) => tracing::warn!(
            peer = %addr,
            error = %e,
            "TCP-AO setsockopt on listener failed; no connection this peer opens is taken"
        ),
    }
}

/// What a new TCP-AO key, or the loss of one, asks of a neighbor's
/// session ([`adopt_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AoAdopted {
    /// Nothing: the key is the same, the session goes over to it, or the
    /// next connection takes it.
    Nothing,
    /// `Event::Start`: the neighbor waited for a key and now has one.
    Start,
    /// A reset: what connection there is has another key, or none, and
    /// cannot go over to this one.
    Reset,
}

/// Have the connections of `peer` made under the key of `keys`, and the
/// session that is there go over to it. One that is still being set up is
/// made again instead.
pub fn adopt_key(peer: &mut super::peer::Peer, keys: Option<AoKeys>) -> AoAdopted {
    use super::peer::State;
    let waited = peer.ao_key_pending() && peer.state == State::Active;
    let key = keys.as_ref().map(|keys| keys.key.clone());
    let changed = peer.config.transport.resolved_ao_key != key;
    let had = std::mem::replace(&mut peer.config.transport.resolved_ao_key, key);
    let pending = peer.ao_key_pending();
    if peer.state == State::Established
        && let (Some(had), Some(keys)) = (&had, &keys)
        && can_follow(had, &keys.key)
    {
        peer.ao_keys.send_if_modified(|sent| {
            let news = sent.as_ref() != Some(keys);
            if news {
                *sent = Some(keys.clone());
            }
            news
        });
        return AoAdopted::Nothing;
    }
    if changed && pending {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: the tcp-ao key-chain has no usable key any more; the neighbor has no session until it has one",
        );
    }
    match peer.state {
        State::Idle => AoAdopted::Nothing,
        // Parked in Active, with no connection.
        State::Active if waited && pending => AoAdopted::Nothing,
        State::Active if waited && peer.active && !peer.is_passive() => AoAdopted::Start,
        State::Active if waited => AoAdopted::Nothing,
        // `tcp-ao` that came to a neighbor with a connection: the key has
        // not changed, there was none and there is none.
        _ if changed || pending => AoAdopted::Reset,
        _ => AoAdopted::Nothing,
    }
}

#[cfg(test)]
#[path = "tests/tcp_ao_key.rs"]
mod tcp_ao_key_tests;

#[cfg(all(test, target_os = "linux"))]
mod md5_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn peer() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    /// What the rule rests on: the kernel answers ENOENT to the removal
    /// of a key the socket does not have, before one was installed and
    /// after it was removed.
    #[test]
    fn the_removal_of_a_key_that_is_not_there_is_nothing_to_remove() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = listener.as_raw_fd();

        let err = set_tcp_md5_key(fd, peer(), b"").expect_err("no key to remove");
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(md5_nothing_to_remove(b"", &err));

        set_tcp_md5_key(fd, peer(), b"s3cret").expect("a key is installed");
        set_tcp_md5_key(fd, peer(), b"").expect("a key that is there is removed");
        let err = set_tcp_md5_key(fd, peer(), b"").expect_err("removed already");
        assert!(md5_nothing_to_remove(b"", &err));
    }

    /// A failed install is a failure whatever the kernel answers, and so
    /// is a removal that fails any other way.
    #[test]
    fn any_other_failure_stays_one() {
        let not_found = io::Error::from(io::ErrorKind::NotFound);
        assert!(!md5_nothing_to_remove(b"s3cret", &not_found));

        // No socket at all behind the descriptor.
        let err = set_tcp_md5_key(-1, peer(), b"").expect_err("not a descriptor");
        assert_ne!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(!md5_nothing_to_remove(b"", &err));
    }
}
