//! The lifetimes of the keys of a key chain, from the configuration to
//! what the protocols are sent and when.

use super::*;
use crate::config::test_support::{self, commit, edit, run};
use crate::policy::keychain::LifetimeEnd;

const KEY: &str = "key-chains key-chain K key 1";

/// A daemon's configuration with the policy actor subscribed to it, and a
/// protocol watching key chain `K`.
struct Daemon {
    cm: crate::config::ConfigManager,
    policy: Policy,
    rx: UnboundedReceiver<PolicyRx>,
}

impl Daemon {
    async fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zebra-rs-key-lifetime-{name}-{}",
            std::process::id()
        ));
        let cm = test_support::manager(&path, Vec::new(), Default::default());
        let mut policy = Policy::new();
        cm.subscribe("policy", policy.cm.tx.clone());
        let (tx, rx) = mpsc::unbounded_channel();
        let proto = "ospf".to_string();
        policy
            .process_msg(Message::Subscribe {
                proto: proto.clone(),
                tx,
            })
            .await;
        policy
            .process_msg(Message::Register {
                proto,
                name: "K".to_string(),
                ident: 1,
                policy_type: PolicyType::KeyChain(KeyChainScope::OspfInterface),
            })
            .await;
        let mut daemon = Self { cm, policy, rx };
        daemon
            .commit(&[
                &format!("set {KEY} crypto-algorithm hmac-sha-256"),
                &format!("set {KEY} key-string keystring secret"),
            ])
            .await;
        daemon
    }

    async fn commit(&mut self, lines: &[&str]) {
        commit(&self.cm, lines);
        while let Ok(msg) = self.policy.cm.rx.try_recv() {
            self.policy.process_cm_msg(msg).await;
        }
    }

    fn lifetime(&self) -> Lifetime {
        let key = &self.policy.key_chain_config.config["K"].keys[&1];
        assert_eq!(key.send_lifetime, key.accept_lifetime);
        key.send_lifetime.clone()
    }

    /// How many times the protocol was sent the chain.
    fn sent(&mut self) -> usize {
        std::iter::from_fn(|| self.rx.try_recv().ok()).count()
    }

    /// What a commit of `line` is refused with, by the line itself or by
    /// the commit.
    fn refused(&self, line: &str) -> String {
        edit(&self.cm, line);
        let why = run(&self.cm, "commit");
        run(&self.cm, "discard");
        why
    }
}

fn utc(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn leaf(name: &str) -> String {
    format!("{KEY} lifetime send-accept-lifetime {name}")
}

const JAN: &str = "2027-01-01T00:00:00Z";
const FEB: &str = "2027-02-01T09:00:00+09:00";

/// A commit sets and deletes the leaves one by one, in the order of their
/// names and not of their meaning. What comes of it is the lifetime they
/// say.
#[tokio::test]
async fn the_lifetime_is_what_the_leaves_say() {
    let mut daemon = Daemon::new("leaves").await;
    assert_eq!(daemon.lifetime(), Lifetime::Always);
    let window = |start: &str, end| Lifetime::Window {
        start: utc(start),
        end,
    };
    let start = leaf("start-date-time");
    let end = leaf("end-date-time");
    let duration = leaf("duration");

    daemon
        .commit(&[&format!("set {start} {JAN}"), &format!("set {end} {FEB}")])
        .await;
    let feb = LifetimeEnd::EndAt(utc("2027-02-01T00:00:00Z"));
    assert_eq!(daemon.lifetime(), window(JAN, feb.clone()));

    // Another start, and the end stays.
    let new = "2027-01-02T00:00:00Z";
    daemon.commit(&[&format!("set {start} {new}")]).await;
    assert_eq!(daemon.lifetime(), window(new, feb));

    // A duration takes the place of the end: they are one choice.
    daemon.commit(&[&format!("set {duration} 3600")]).await;
    assert_eq!(daemon.lifetime(), window(new, LifetimeEnd::Duration(3600)));
    assert!(!test_support::running(&daemon.cm).contains("end-date-time"));

    daemon.commit(&[&format!("delete {duration}")]).await;
    assert_eq!(daemon.lifetime(), window(new, LifetimeEnd::NoEnd));

    // The whole of it, and the key is used at all times again.
    daemon.commit(&[&format!("set {duration} 60")]).await;
    daemon.commit(&[&format!("delete {KEY} lifetime")]).await;
    assert_eq!(daemon.lifetime(), Lifetime::Always);
}

#[tokio::test]
async fn a_lifetime_that_is_none_is_refused() {
    let mut daemon = Daemon::new("refused").await;
    let set = |name: &str, value: &str| format!("set {} {value}", leaf(name));
    for value in ["tomorrow", "2027-01-01", "2027-13-01T00:00:00Z"] {
        for name in ["start-date-time", "end-date-time"] {
            let why = daemon.refused(&set(name, value));
            assert!(why.contains("not a date and time"), "{value}: {why}");
        }
    }
    let why = daemon.refused(&set("end-date-time", FEB));
    assert!(
        why.contains("K key 1: end-date-time needs a start"),
        "{why}"
    );
    let why = daemon.refused(&set("duration", "60"));
    assert!(why.contains("K key 1: duration needs a start"), "{why}");

    daemon.commit(&[&set("start-date-time", FEB)]).await;
    for end in [JAN, "2027-02-01T00:00:00Z"] {
        let why = daemon.refused(&set("end-date-time", end));
        assert!(why.contains("is not after start-date-time"), "{end}: {why}");
    }
    daemon
        .commit(&[&set("end-date-time", "2027-02-01T00:00:01Z")])
        .await;
}

/// A protocol is sent the chain again when other keys are used, which is
/// at the begin and the end of a lifetime and not between them.
#[tokio::test]
async fn the_chain_is_sent_again_when_other_keys_are_used() {
    let mut daemon = Daemon::new("tick").await;
    let now = Utc::now();
    assert_eq!(daemon.sent(), 1, "by the commit");
    assert_eq!(daemon.policy.key_chain_wait(now), None, "no lifetime");

    let in_secs = |secs| now + chrono::Duration::seconds(secs);
    let text = |secs| in_secs(secs).to_rfc3339();
    daemon
        .commit(&[
            &format!("set {} {}", leaf("start-date-time"), text(-100)),
            &format!("set {} {}", leaf("end-date-time"), text(20)),
            "set key-chains key-chain K key 2 crypto-algorithm hmac-sha-256",
            "set key-chains key-chain K key 2 key-string keystring another",
            &format!(
                "set key-chains key-chain K key 2 lifetime send-accept-lifetime \
                 start-date-time {}",
                text(10)
            ),
        ])
        .await;
    assert_eq!(daemon.sent(), 1, "by the commit");

    // It looks when the next key begins, and now and then until it does.
    let wait = daemon.policy.key_chain_wait(now).unwrap();
    assert!(wait > Duration::from_secs(9) && wait <= Duration::from_secs(11));
    let wait = daemon.policy.key_chain_wait(in_secs(-60));
    assert_eq!(wait, Some(KEY_CHAIN_TICK_MAX));

    for (secs, sent) in [(5, 0), (11, 1), (15, 0), (21, 1), (25, 0)] {
        daemon.policy.key_chain_tick(in_secs(secs));
        assert_eq!(daemon.sent(), sent, "{secs} seconds on");
    }
    // The clock is set back.
    daemon.policy.key_chain_tick(in_secs(5));
    assert_eq!(daemon.sent(), 1);
}

/// The actor does so by itself: a key that begins in a moment is used
/// with nobody asking.
#[tokio::test]
async fn the_actor_follows_the_clock() {
    let mut daemon = Daemon::new("clock").await;
    let soon = (Utc::now() + chrono::Duration::milliseconds(700))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    daemon
        .commit(&[&format!("set {} {soon}", leaf("start-date-time"))])
        .await;
    daemon.sent();
    let Daemon {
        mut policy, mut rx, ..
    } = daemon;
    assert!(policy.key_chain_used["K"].send.is_empty());
    let actor = tokio::spawn(async move { policy.event_loop().await });
    let msg = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
    actor.abort();
    let Ok(Some(PolicyRx::KeyChain { key_chain, .. })) = msg else {
        panic!("{msg:?}");
    };
    assert_eq!(key_chain.unwrap().used(Utc::now()).send, [1]);
}

/// A key that began while the actor was at something else is not missed:
/// the time to wait is counted from now, and that one is in the past.
#[tokio::test]
async fn a_change_that_has_passed_is_not_missed() {
    let mut daemon = Daemon::new("passed").await;
    let soon = (Utc::now() + chrono::Duration::milliseconds(700))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    daemon
        .commit(&[&format!("set {} {soon}", leaf("start-date-time"))])
        .await;
    daemon.sent();
    let Daemon {
        mut policy, mut rx, ..
    } = daemon;
    assert!(policy.key_chain_used["K"].send.is_empty());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let actor = tokio::spawn(async move { policy.event_loop().await });
    let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    actor.abort();
    assert!(
        matches!(msg, Ok(Some(PolicyRx::KeyChain { .. }))),
        "{msg:?}"
    );
}
