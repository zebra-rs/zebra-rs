use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};

/// RFC 8177 `crypto-algorithm` identityref values that have an actual
/// consumer in zebra-rs today. Union of OSPFv2 (RFC 5709 + keyed-MD5)
/// and BGP TCP-AO (RFC 5926). Protocols filter to their supported
/// subset at resolve time — selecting an unsupported algorithm yields
/// a runtime "no usable key" rather than a config-time error so that
/// a shared chain can carry algorithms used by only one daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoAlgorithm {
    /// Keyed-MD5 (RFC 2328 §D.4 for OSPF; not used by BGP's TCP-AO
    /// kernel path — BGP MD5 takes a flat password).
    Md5,
    /// HMAC-SHA-1-96. RFC 5926 MUST-implement for TCP-AO; RFC 5709
    /// for OSPFv2.
    HmacSha1,
    /// HMAC-SHA-256.
    HmacSha256,
    /// HMAC-SHA-384.
    HmacSha384,
    /// HMAC-SHA-512.
    HmacSha512,
    /// AES-128-CMAC-96. RFC 5926 MUST-implement for TCP-AO.
    AesCmacPrf128,
}

impl CryptoAlgorithm {
    /// Parse the IETF `crypto-algorithm` identityref. Accepts both
    /// bare (`"hmac-sha-1"`) and prefixed (`"ietf-key-chain:hmac-sha-1"`)
    /// forms — the libyang dispatch may deliver either depending on
    /// how the user typed it.
    pub fn from_identity(name: &str) -> Option<Self> {
        let bare = name.rsplit(':').next().unwrap_or(name);
        match bare {
            "md5" => Some(Self::Md5),
            "hmac-sha-1" => Some(Self::HmacSha1),
            "hmac-sha-256" => Some(Self::HmacSha256),
            "hmac-sha-384" => Some(Self::HmacSha384),
            "hmac-sha-512" => Some(Self::HmacSha512),
            "aes-cmac-prf-128" => Some(Self::AesCmacPrf128),
            _ => None,
        }
    }
}

/// When a lifetime that has a start ends.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum LifetimeEnd {
    /// Never.
    #[default]
    NoEnd,
    /// `duration` (seconds from start).
    Duration(u32),
    /// `end-date-time` — explicit absolute end.
    EndAt(DateTime<Utc>),
}

/// Send-lifetime / accept-lifetime of a key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Lifetime {
    /// No lifetime is configured: the key is valid at all times.
    #[default]
    Always,
    Window {
        start: DateTime<Utc>,
        end: LifetimeEnd,
    },
}

impl Lifetime {
    /// Is `now` inside this lifetime window?
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        match self {
            Self::Always => true,
            Self::Window { start, .. } => *start <= now && self.end().is_none_or(|end| now < end),
        }
    }

    /// The time it ends at, if it does.
    pub fn end(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Always => None,
            Self::Window { start, end } => match end {
                LifetimeEnd::NoEnd => None,
                LifetimeEnd::EndAt(end) => Some(*end),
                LifetimeEnd::Duration(secs) => {
                    start.checked_add_signed(Duration::seconds(i64::from(*secs)))
                }
            },
        }
    }

    /// The next time after `now` it begins or ends.
    fn next_change(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = match self {
            Self::Always => None,
            Self::Window { start, .. } => Some(*start),
        };
        [start, self.end()]
            .into_iter()
            .flatten()
            .filter(|at| *at > now)
            .min()
    }
}

/// The leaves of `lifetime send-accept-lifetime`, each as configured. A
/// commit sets and deletes them one by one and in any order, so the
/// lifetime is made from all of them each time one changes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LifetimeLeaves {
    pub start: Option<DateTime<Utc>>,
    pub duration: Option<u32>,
    pub end: Option<DateTime<Utc>>,
}

impl LifetimeLeaves {
    /// The commit check refuses an end without a start; a startup config
    /// that has one is warned about, and such a key has no lifetime.
    fn lifetime(&self) -> Lifetime {
        let Some(start) = self.start else {
            return Lifetime::Always;
        };
        let end = match (self.end, self.duration) {
            (Some(end), _) => LifetimeEnd::EndAt(end),
            (None, Some(secs)) => LifetimeEnd::Duration(secs),
            (None, None) => LifetimeEnd::NoEnd,
        };
        Lifetime::Window { start, end }
    }
}

/// One key inside a chain. `algo` is `Option` because the YANG
/// `crypto-algorithm` leaf is set incrementally — a key may exist
/// transiently with `key-string` written but no algorithm yet, and
/// protocol-side resolution should treat algorithm-less keys as
/// unusable rather than crashing on `unwrap`.
///
/// `send_id`/`recv_id` are RFC 5925 §3.1 (TCP-AO) / RFC 5310 §3.1
/// (IS-IS generic-crypto) Key IDs. OSPFv2 carries an 8-bit key-id
/// in the cryptographic-auth header that doubles as both send and
/// receive identifier, so it ignores these fields and uses the
/// chain-level key-id key directly.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Key {
    pub algo: Option<CryptoAlgorithm>,
    /// Raw key bytes. ASCII when the YANG leaf is `keystring`,
    /// hex-decoded when it's `hexadecimal-string`. Empty until set.
    pub key_material: Vec<u8>,
    pub send_id: Option<u8>,
    pub recv_id: Option<u8>,
    pub send_lifetime: Lifetime,
    pub accept_lifetime: Lifetime,
    pub lifetime_leaves: LifetimeLeaves,
}

impl Key {
    /// RFC 8177: a key with no algorithm or no material is in the middle
    /// of being configured, and is not used.
    pub fn is_complete(&self) -> bool {
        self.algo.is_some() && !self.key_material.is_empty()
    }

    /// Change a leaf of the lifetime, and the lifetimes with it.
    pub fn set_lifetime(&mut self, change: impl FnOnce(&mut LifetimeLeaves)) {
        change(&mut self.lifetime_leaves);
        self.send_lifetime = self.lifetime_leaves.lifetime();
        self.accept_lifetime = self.send_lifetime.clone();
    }
}

/// Named RFC 8177 key chain. Keys are ordered by key-id (YANG-typed
/// as `uint64`; individual protocols narrow to u8/u16 at resolve
/// time).
///
/// `delete` is the cache-pattern flag inherited from the prefix-set /
/// community-set modules: the commit step inspects it to decide
/// whether to remove or insert the entry into the canonical map.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyChain {
    pub description: Option<String>,
    pub keys: BTreeMap<u64, Key>,
    pub delete: bool,
}

impl KeyChain {
    /// The keys that can be sent with at `now`, lowest key-id first. The
    /// first one is the one a protocol sends with.
    pub fn send_keys(&self, now: DateTime<Utc>) -> Vec<(u64, &Key)> {
        self.in_use(now, |key| &key.send_lifetime)
    }

    /// The keys to accept at `now`, lowest key-id first.
    pub fn accept_keys(&self, now: DateTime<Utc>) -> Vec<(u64, &Key)> {
        self.in_use(now, |key| &key.accept_lifetime)
    }

    /// The key `id`, if it is one to accept at `now`.
    pub fn accept_key(&self, id: u64, now: DateTime<Utc>) -> Option<&Key> {
        self.accept_keys(now)
            .into_iter()
            .find_map(|(key_id, key)| (key_id == id).then_some(key))
    }

    /// The complete keys that `now` is in the lifetime of. When there is
    /// none, the one that ran out last goes on being used: RFC 5709 §3.2
    /// has it that when the last key expires "it is unacceptable to
    /// revert to an unauthenticated condition, and not advisable to
    /// disrupt routing". A key whose time has not come is never used.
    fn in_use(&self, now: DateTime<Utc>, lifetime: impl Fn(&Key) -> &Lifetime) -> Vec<(u64, &Key)> {
        let complete = || {
            self.keys
                .iter()
                .filter(|(_, key)| key.is_complete())
                .map(|(id, key)| (*id, key))
        };
        let active: Vec<_> = complete()
            .filter(|(_, key)| lifetime(key).is_active(now))
            .collect();
        if !active.is_empty() {
            return active;
        }
        let ended = |key: &Key| lifetime(key).end().filter(|end| *end <= now);
        let last = complete().filter_map(|(_, key)| ended(key)).max();
        complete()
            .filter(|(_, key)| last.is_some() && ended(key) == last)
            .take(1)
            .collect()
    }

    /// The next time after `now` a key of it begins or ends.
    pub fn next_change(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.keys
            .values()
            .flat_map(|key| [&key.send_lifetime, &key.accept_lifetime])
            .filter_map(|lifetime| lifetime.next_change(now))
            .min()
    }

    /// Which keys are used at `now`, to compare with another time.
    pub fn used(&self, now: DateTime<Utc>) -> KeysUsed {
        let ids = |keys: Vec<(u64, &Key)>| keys.into_iter().map(|(id, _)| id).collect();
        let send = self.send_keys(now);
        let ran_out = send
            .first()
            .is_some_and(|(_, key)| !key.send_lifetime.is_active(now));
        KeysUsed {
            send: ids(send),
            accept: ids(self.accept_keys(now)),
            ran_out,
        }
    }
}

/// The keys of a chain that are used at some time ([`KeyChain::used`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeysUsed {
    pub send: Vec<u64>,
    pub accept: Vec<u64>,
    /// The last key has run out and is used for want of another.
    pub ran_out: bool,
}

#[cfg(test)]
#[path = "tests/lifetime.rs"]
mod lifetime_tests;
