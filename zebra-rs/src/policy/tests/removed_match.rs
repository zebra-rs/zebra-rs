//! A `match` on a named set that is taken out of a policy entry ends with
//! the commit: the entry matches without it from then on.

use super::*;

const MATCHES: [&str; 5] = [
    "prefix-set",
    "community",
    "ext-community",
    "large-community",
    "as-path",
];

fn args(items: &[&str]) -> Args {
    Args(items.iter().map(|s| s.to_string()).collect())
}

fn exec(policy: &mut Policy, path: &str, items: &[&str], op: ConfigOp) {
    let path = format!("/policy{path}");
    policy.policy_config.exec(path, args(items), op).unwrap();
}

async fn commit(policy: &mut Policy) {
    let end = ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd);
    policy.process_cm_msg(end).await;
}

/// A daemon that has a set `S` of each kind, and BGP that watches the
/// policy `name`.
async fn watched(name: &str) -> (Policy, UnboundedReceiver<PolicyRx>) {
    let mut policy = Policy::new();
    let s = || "S".to_string();
    policy.prefix_config.config.insert(s(), Default::default());
    policy
        .community_config
        .config
        .insert(s(), Default::default());
    policy
        .ext_community_config
        .config
        .insert(s(), Default::default());
    policy
        .large_community_config
        .config
        .insert(s(), Default::default());
    policy.as_path_config.config.insert(s(), Default::default());
    let (tx, mut rx) = mpsc::unbounded_channel::<PolicyRx>();
    let proto = || "bgp".to_string();
    let subscribe = Message::Subscribe { proto: proto(), tx };
    policy.process_msg(subscribe).await;
    let register = Message::Register {
        proto: proto(),
        name: name.to_string(),
        ident: 1,
        policy_type: PolicyType::PolicyListIn,
    };
    policy.process_msg(register).await;
    while rx.try_recv().is_ok() {}
    (policy, rx)
}

/// The policy BGP was sent last.
fn received(rx: &mut UnboundedReceiver<PolicyRx>) -> PolicyList {
    let mut last = None;
    while let Ok(msg) = rx.try_recv() {
        if let PolicyRx::PolicyList { policy_list, .. } = msg {
            last = policy_list;
        }
    }
    last.expect("BGP is sent the policy")
}

/// Which matches of entry 10 are resolved to a set, in the order of
/// [`MATCHES`].
fn resolved(list: &PolicyList) -> [bool; 5] {
    let entry = &list.entry[&10];
    [
        entry.prefix_set.is_some(),
        entry.community_set.is_some(),
        entry.ext_community_set.is_some(),
        entry.large_community_set.is_some(),
        entry.as_path_set.is_some(),
    ]
}

/// Each one is taken out of an entry that has all five: it alone goes.
#[tokio::test]
async fn a_match_taken_out_of_an_entry_is_gone_after_the_commit() {
    for (i, removed) in MATCHES.into_iter().enumerate() {
        let (mut policy, mut rx) = watched("P").await;
        for name in MATCHES {
            let path = format!("/entry/match/{name}");
            exec(&mut policy, &path, &["P", "10", "S"], ConfigOp::Set);
        }
        commit(&mut policy).await;
        assert_eq!(resolved(&received(&mut rx)), [true; 5]);

        let path = format!("/entry/match/{removed}");
        exec(&mut policy, &path, &["P", "10", "S"], ConfigOp::Delete);
        commit(&mut policy).await;
        let mut want = [true; 5];
        want[i] = false;
        assert_eq!(resolved(&received(&mut rx)), want, "{removed}");
    }
}

/// A policy that calls the changed one is sent with the callee as it is
/// now.
#[tokio::test]
async fn a_caller_gets_the_callee_without_the_match() {
    for removed in MATCHES {
        let (mut policy, mut rx) = watched("CALLER").await;
        let path = format!("/entry/match/{removed}");
        exec(&mut policy, &path, &["P", "10", "S"], ConfigOp::Set);
        let call = ["CALLER", "10", "P"];
        exec(&mut policy, "/entry/call", &call, ConfigOp::Set);
        commit(&mut policy).await;
        let callee = |list: PolicyList| list.entry[&10].call_policy.clone().unwrap();
        let before = resolved(&callee(received(&mut rx)));
        assert_eq!(before.iter().filter(|r| **r).count(), 1, "{removed}");

        exec(&mut policy, &path, &["P", "10", "S"], ConfigOp::Delete);
        commit(&mut policy).await;
        let after = resolved(&callee(received(&mut rx)));
        assert_eq!(after, [false; 5], "{removed}");
    }
}

/// A name that is not defined stays a match, on a set that is not there:
/// it is the name that says whether the entry has one.
#[tokio::test]
async fn a_match_on_an_undefined_set_keeps_its_name() {
    let (mut policy, mut rx) = watched("P").await;
    let path = "/entry/match/as-path";
    exec(&mut policy, path, &["P", "10", "S"], ConfigOp::Set);
    commit(&mut policy).await;
    assert_eq!(
        resolved(&received(&mut rx)),
        [false, false, false, false, true]
    );
    exec(&mut policy, path, &["P", "10", "NONE"], ConfigOp::Set);
    commit(&mut policy).await;
    let list = received(&mut rx);
    assert_eq!(resolved(&list), [false; 5]);
    assert_eq!(list.entry[&10].as_path_set_name.as_deref(), Some("NONE"));
}
