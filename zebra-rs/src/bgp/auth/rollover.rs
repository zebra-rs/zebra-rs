//! The change of the TCP-AO key of an open connection (RFC 5925 §6.1,
//! RNextKeyID).
//!
//! An end that is to use another key puts it on the connection beside the
//! one in use, and asks for it: each segment it sends from then on names
//! that key as the one to answer with. The other end changes what it signs
//! with when it reads that, if it has the key, and goes on as it was if it
//! has not. Each end asks at its own time, so nothing is lost when one is
//! later than the other. The old key is taken off when this end signs with
//! the new one, which is when the other end asked for it, and has heard the
//! other end sign with it. TCP keepalive probes see to it that each end
//! hears from the other, which has nothing to do with the timers of what
//! runs on the connection.
//!
//! Until then the connection goes on under the old key for as long as the
//! key chain accepts it, and [`GRACE`] longer: the other end's clock may be
//! behind, or its key chain changed by hand after this one. Then the
//! connection is given up.

use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::ResolvedAoKey;

/// How long a connection stays under a key that is no longer accepted.
pub const GRACE: Duration = Duration::from_secs(180);

/// How often the kernel is asked how far a change has come.
const POLL: Duration = Duration::from_secs(1);

/// The keys a key chain has for a connection at some time.
#[derive(Clone, PartialEq, Eq)]
pub struct AoKeys {
    /// The one to use.
    pub key: ResolvedAoKey,
    /// Those to accept.
    pub accept: Vec<ResolvedAoKey>,
}

/// Without the material: this is in messages that have a `Debug`.
impl std::fmt::Debug for AoKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AoKeys({})", ids(&self.key))
    }
}

/// Whether a connection under `old` can go over to `new`. The kernel, as
/// RFC 5925 §3.1, has no two keys with the same SendID or RecvID on one.
pub fn can_follow(old: &ResolvedAoKey, new: &ResolvedAoKey) -> bool {
    old == new || (old.send_id != new.send_id && old.recv_id != new.recv_id)
}

fn ids(key: &ResolvedAoKey) -> String {
    format!("send-id {}, recv-id {}", key.send_id, key.recv_id)
}

/// The key a connection is still under while it is to change to another,
/// as `show` has it: read there, written where the socket is.
#[derive(Debug, Default, Clone)]
pub struct StillUnder(Arc<AtomicU32>);

impl StillUnder {
    const SOME: u32 = 1 << 16;

    /// (SendID, RecvID)
    pub fn get(&self) -> Option<(u8, u8)> {
        let ids = self.0.load(Ordering::Relaxed);
        (ids & Self::SOME != 0).then_some(((ids >> 8) as u8, ids as u8))
    }

    fn set(&self, ids: Option<(u8, u8)>) {
        let ids = ids.map_or(0, |(send, recv)| {
            Self::SOME | u32::from(send) << 8 | u32::from(recv)
        });
        self.0.store(ids, Ordering::Relaxed);
    }
}

/// A key the connection is to leave.
struct Old {
    key: ResolvedAoKey,
    /// Since when the key chain does not accept it.
    refused: Option<Instant>,
}

/// The keys on one open connection. Whoever owns the socket has it, and
/// passes the descriptor in.
pub struct Rollover {
    /// The neighbor or the cache, for the log.
    name: String,
    remote: IpAddr,
    /// The key the connection is under, or is to go over to.
    key: ResolvedAoKey,
    /// The keys it is to leave: none but during a change.
    old: Vec<Old>,
    /// How many segments had come in under `key` when it was asked for.
    heard: u64,
    since: Instant,
    next_poll: Instant,
    warned: bool,
    /// The keepalive the socket had before the change.
    keepalive: Option<sock::Keepalive>,
    still_under: StillUnder,
    grace: Duration,
}

impl Rollover {
    /// Of a connection to `remote` that was made under `key`.
    pub fn new(name: String, remote: IpAddr, key: ResolvedAoKey, still_under: StillUnder) -> Self {
        still_under.set(None);
        let now = Instant::now();
        Self {
            name,
            remote,
            key,
            old: Vec::new(),
            heard: 0,
            since: now,
            next_poll: now,
            warned: false,
            keepalive: None,
            still_under,
            grace: GRACE,
        }
    }

    /// The key chain has `keys` now. An error when the connection cannot
    /// go on with them.
    pub fn want(&mut self, fd: RawFd, keys: AoKeys) -> Result<(), String> {
        if self.key != keys.key {
            self.change_to(fd, keys.key)?;
        }
        let now = Instant::now();
        for old in &mut self.old {
            old.refused = match keys.accept.contains(&old.key) {
                true => None,
                false => old.refused.or(Some(now)),
            };
        }
        Ok(())
    }

    fn change_to(&mut self, fd: RawFd, key: ResolvedAoKey) -> Result<(), String> {
        let failed = |e: io::Error| format!("the tcp-ao key ({}) cannot be used: {e}", ids(&key));
        // One it was to leave is there still.
        match self.old.iter().position(|old| old.key == key) {
            Some(at) => drop(self.old.remove(at)),
            None => super::set_tcp_ao_key(
                fd,
                self.remote,
                key.alg_name,
                &key.key_material,
                key.send_id,
                key.recv_id,
                key.include_tcp_options,
            )
            .map_err(failed)?,
        }
        let held = sock::keys(fd).map_err(failed)?;
        self.heard = held
            .iter()
            .find(|held| held.is(&key))
            .map_or(0, |held| held.heard);
        sock::ask_for(fd, key.recv_id).map_err(failed)?;
        let under = held.iter().find(|held| held.current && !held.is(&key));
        self.still_under
            .set(under.map(|held| (held.send_id, held.recv_id)));
        let old = std::mem::replace(&mut self.key, key);
        self.old.push(Old {
            key: old,
            refused: None,
        });
        if self.keepalive.is_none() {
            self.keepalive = sock::probe(fd).ok();
        }
        self.since = Instant::now();
        self.next_poll = self.since + POLL;
        self.warned = false;
        Ok(())
    }

    /// Wait until [`Self::poll`] is due, which is never when no change is
    /// under way. Can be dropped and called again at any time.
    pub async fn due(&mut self) {
        if self.old.is_empty() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep_until(self.next_poll).await;
        self.next_poll = Instant::now() + POLL;
    }

    /// See how far the change has come. An error when the other end has
    /// not made it in time.
    pub fn poll(&mut self, fd: RawFd) -> Result<(), String> {
        let held = sock::keys(fd).map_err(|e| format!("the tcp-ao keys cannot be read: {e}"))?;
        let current = held.iter().find(|held| held.current);
        let moved = current.is_some_and(|held| held.is(&self.key) && held.heard > self.heard);
        self.still_under.set(
            current
                .filter(|held| !held.is(&self.key))
                .map(|held| (held.send_id, held.recv_id)),
        );
        let now = Instant::now();
        let mut left = Vec::new();
        for old in std::mem::take(&mut self.old) {
            let over = old.refused.is_some_and(|at| now - at >= self.grace);
            if !moved && !over {
                left.push(old);
                continue;
            }
            let Some(held) = held.iter().find(|held| held.is(&old.key)) else {
                continue;
            };
            if held.current {
                return Err(format!(
                    "the other end has not changed from the tcp-ao key ({}) to ({})",
                    ids(&old.key),
                    ids(&self.key),
                ));
            }
            // Refused when the other end has just asked for it again: the
            // next poll sees to it.
            if held.take_off(fd).is_err() {
                left.push(old);
            }
        }
        self.old = left;
        if self.old.is_empty()
            && let Some(keepalive) = self.keepalive.take()
        {
            keepalive.restore(fd);
        }
        if moved && self.old.is_empty() {
            tracing::info!(
                peer = self.name,
                "the connection has changed to the tcp-ao key ({})",
                ids(&self.key),
            );
        } else if !self.warned && !self.old.is_empty() && now - self.since >= self.grace {
            self.warned = true;
            tracing::warn!(
                peer = self.name,
                "the other end has not changed to the tcp-ao key ({}) yet; the connection goes on under the old one while that is accepted",
                ids(&self.key),
            );
        }
        Ok(())
    }
}

/// The [`Rollover`] of a connection whose keys come over a channel.
pub struct Follow {
    pub rollover: Rollover,
    pub keys: watch::Receiver<Option<AoKeys>>,
}

impl Follow {
    /// Follow the key chain, until the connection cannot and why. Can be
    /// dropped and called again at any time: what it does between two
    /// waits it does at once.
    pub async fn run(&mut self, fd: RawFd) -> String {
        loop {
            let done = tokio::select! {
                changed = self.keys.changed() => {
                    if changed.is_err() {
                        // The neighbor is going, and its connection with it.
                        std::future::pending::<()>().await;
                    }
                    let keys = self.keys.borrow_and_update().clone();
                    keys.map_or(Ok(()), |keys| self.rollover.want(fd, keys))
                }
                () = self.rollover.due() => self.rollover.poll(fd),
            };
            if let Err(why) = done {
                return why;
            }
        }
    }
}

/// What is asked of the socket.
#[cfg(target_os = "linux")]
mod sock {
    use super::super::{TCP_AO_GET_CURRENT, TcpAoGet, ao_keys, del_ao_of, io, mem};
    use super::{RawFd, ResolvedAoKey};
    use nix::sys::socket::{getsockopt, setsockopt, sockopt};
    use std::os::fd::BorrowedFd;

    /// The TCP keepalive of a socket: whether there is one, the seconds
    /// before the first probe and between two, and how many go unanswered
    /// before the connection is given up.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Keepalive(bool, u32, u32, u32);

    /// Have a quiet connection probed every few seconds. Returns what there
    /// was. It is not given up sooner than it would have been: 127 probes
    /// without an answer take ten minutes.
    pub fn probe(fd: RawFd) -> io::Result<Keepalive> {
        let was = Keepalive::of(fd)?;
        Keepalive(true, 5, 5, 127).put(fd)?;
        Ok(was)
    }

    impl Keepalive {
        pub(super) fn of(fd: RawFd) -> io::Result<Self> {
            // SAFETY: the caller has the socket.
            let fd = unsafe { BorrowedFd::borrow_raw(fd) };
            Ok(Self(
                getsockopt(&fd, sockopt::KeepAlive)?,
                getsockopt(&fd, sockopt::TcpKeepIdle)?,
                getsockopt(&fd, sockopt::TcpKeepInterval)?,
                getsockopt(&fd, sockopt::TcpKeepCount)?,
            ))
        }

        fn put(&self, fd: RawFd) -> io::Result<()> {
            // SAFETY: the caller has the socket.
            let fd = unsafe { BorrowedFd::borrow_raw(fd) };
            setsockopt(&fd, sockopt::TcpKeepIdle, &self.1)?;
            setsockopt(&fd, sockopt::TcpKeepInterval, &self.2)?;
            setsockopt(&fd, sockopt::TcpKeepCount, &self.3)?;
            setsockopt(&fd, sockopt::KeepAlive, &self.0)?;
            Ok(())
        }

        pub fn restore(self, fd: RawFd) {
            let _ = self.put(fd);
        }
    }

    /// A key on a connection.
    pub struct Held {
        pub send_id: u8,
        pub recv_id: u8,
        /// This end signs with it.
        pub current: bool,
        /// How many good segments came in under it.
        pub heard: u64,
        entry: TcpAoGet,
    }

    impl Held {
        /// The IDs tell: a connection has no two keys with one of them.
        pub fn is(&self, key: &ResolvedAoKey) -> bool {
            (self.send_id, self.recv_id) == (key.send_id, key.recv_id)
        }

        pub fn take_off(&self, fd: RawFd) -> io::Result<()> {
            // By the address it was put there with: the key of a listen
            // range is there for the range.
            let (addr, prefix) = (self.entry.addr, self.entry.prefix);
            del_ao_of(fd, addr, prefix, self.send_id, self.recv_id, false)
        }
    }

    pub fn keys(fd: RawFd) -> io::Result<Vec<Held>> {
        let held = ao_keys(fd)?.into_iter().map(|entry| Held {
            send_id: entry.sndid,
            recv_id: entry.rcvid,
            current: entry.flags & TCP_AO_GET_CURRENT != 0,
            heard: entry.pkt_good,
            entry,
        });
        Ok(held.collect())
    }

    const TCP_AO_INFO: libc::c_int = 40;
    const TCP_AO_INFO_SET_RNEXT: u32 = 1 << 1;

    // struct tcp_ao_info_opt from <linux/tcp.h>.
    #[repr(C, align(8))]
    struct TcpAoInfo {
        flags: u32,
        reserved2: u16,
        current_key: u8,
        rnext: u8,
        counters: [u64; 5],
    }

    /// Have each segment sent on `fd` ask for the key with this RecvID.
    pub fn ask_for(fd: RawFd, recv_id: u8) -> io::Result<()> {
        let info = TcpAoInfo {
            flags: TCP_AO_INFO_SET_RNEXT,
            reserved2: 0,
            current_key: 0,
            rnext: recv_id,
            counters: [0; 5],
        };
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_AO_INFO,
                &info as *const TcpAoInfo as *const libc::c_void,
                mem::size_of::<TcpAoInfo>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod sock {
    use super::{RawFd, ResolvedAoKey, io};

    pub struct Keepalive;

    impl Keepalive {
        pub fn restore(self, _fd: RawFd) {}
    }

    pub fn probe(_fd: RawFd) -> io::Result<Keepalive> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub struct Held {
        pub send_id: u8,
        pub recv_id: u8,
        pub current: bool,
        pub heard: u64,
    }

    impl Held {
        pub fn is(&self, _key: &ResolvedAoKey) -> bool {
            false
        }

        pub fn take_off(&self, _fd: RawFd) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    pub fn keys(_fd: RawFd) -> io::Result<Vec<Held>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn ask_for(_fd: RawFd, _recv_id: u8) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/rollover.rs"]
mod rollover_tests;
