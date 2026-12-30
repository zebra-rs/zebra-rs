//! An edit of a named set reaches every policy that uses the set, and every
//! policy that calls one of these.

use super::*;

/// Each way an entry uses a set, with what it takes to configure it: the
/// path of the use, the path of the set's members, and two members.
const USES: [(&str, &str, [&str; 2]); 8] = [
    ("match/prefix-set", PREFIX, ["10.0.0.0/24", "10.0.1.0/24"]),
    ("match/community", COMMUNITY, ["65001:1", "65001:2"]),
    ("match/ext-community", EXT, ["rt:65001:1", "rt:65001:2"]),
    ("match/large-community", LARGE, ["65001:1:1", "65001:1:2"]),
    ("match/as-path", AS_PATH, ["^65001$", "^65002$"]),
    ("set/community/name", COMMUNITY, ["65001:1", "65001:2"]),
    ("set/ext-community/name", EXT, ["rt:65001:1", "rt:65001:2"]),
    (
        "set/large-community/name",
        LARGE,
        ["65001:1:1", "65001:1:2"],
    ),
];
const PREFIX: &str = "/prefix-set/prefixes";
const COMMUNITY: &str = "/community-set/members";
const EXT: &str = "/ext-community-set/members";
const LARGE: &str = "/large-community-set/members";
const AS_PATH: &str = "/as-path-set/members";

fn exec(policy: &mut Policy, path: &str, items: &[&str], op: ConfigOp) {
    let args = Args(items.iter().map(|s| s.to_string()).collect());
    let to = path.to_string();
    match path.split('/').nth(1).unwrap() {
        "policy" => policy.policy_config.exec(to, args, op),
        "prefix-set" => policy.prefix_config.exec(to, args, op),
        "community-set" => policy.community_config.exec(to, args, op),
        "ext-community-set" => policy.ext_community_config.exec(to, args, op),
        "large-community-set" => policy.large_community_config.exec(to, args, op),
        "as-path-set" => policy.as_path_config.exec(to, args, op),
        other => panic!("{other}"),
    }
    .unwrap();
}

async fn commit(policy: &mut Policy) {
    let end = ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd);
    policy.process_cm_msg(end).await;
}

/// A daemon with TOP, which calls MIDDLE, which calls USER, which uses the
/// set S; and BGP that watches `name`.
async fn daemon(
    name: &str,
    (used, members, [first, _]): (&str, &str, [&str; 2]),
) -> (Policy, UnboundedReceiver<PolicyRx>) {
    let mut policy = Policy::new();
    exec(&mut policy, members, &["S", first], ConfigOp::Set);
    let used = format!("/policy/entry/{used}");
    exec(&mut policy, &used, &["USER", "10", "S"], ConfigOp::Set);
    for (caller, callee) in [("TOP", "MIDDLE"), ("MIDDLE", "USER")] {
        let call = [caller, "10", callee];
        exec(&mut policy, "/policy/entry/call", &call, ConfigOp::Set);
    }
    exec(
        &mut policy,
        "/policy/entry",
        &["OTHER", "10"],
        ConfigOp::Set,
    );
    commit(&mut policy).await;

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
    assert_eq!(received(&mut rx), [members_in_use(&policy, name)]);
    (policy, rx)
}

/// How many members the sets have that the entry, or a policy it calls,
/// uses.
fn members_of(list: &PolicyList) -> usize {
    let entry = &list.entry[&10];
    let set = entry.set_community.as_ref();
    let set_ext = entry.set_ext_community.as_ref();
    let set_large = entry.set_large_community.as_ref();
    let vals = [
        entry.prefix_set.as_ref().map(|s| s.iter().count()),
        entry.community_set.as_ref().map(|s| s.vals.len()),
        entry.ext_community_set.as_ref().map(|s| s.vals.len()),
        entry.large_community_set.as_ref().map(|s| s.vals.len()),
        entry.as_path_set.as_ref().map(|s| s.vals.len()),
        set.and_then(|c| c.resolved.as_ref()).map(|s| s.vals.len()),
        set_ext
            .and_then(|c| c.resolved.as_ref())
            .map(|s| s.vals.len()),
        set_large
            .and_then(|c| c.resolved.as_ref())
            .map(|s| s.vals.len()),
        entry.call_policy.as_ref().map(|callee| members_of(callee)),
    ];
    vals.into_iter().flatten().sum()
}

fn members_in_use(policy: &Policy, name: &str) -> usize {
    members_of(&policy.policy_config.config[name])
}

/// [`members_of`] each policy that BGP has been sent.
fn received(rx: &mut UnboundedReceiver<PolicyRx>) -> Vec<usize> {
    let mut lists = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let PolicyRx::PolicyList { policy_list, .. } = msg {
            lists.push(members_of(&policy_list.unwrap()));
        }
    }
    lists
}

/// The policy that uses the set, its caller and the caller of that one are
/// each sent once, with the set as it is now. A policy that has nothing to
/// do with it is not sent.
#[tokio::test]
async fn an_edited_set_reaches_its_users_and_their_callers() {
    for case in USES {
        let (used, members, [first, second]) = case;
        for name in ["USER", "MIDDLE", "TOP"] {
            let (mut policy, mut rx) = daemon(name, case).await;
            exec(&mut policy, members, &["S", second], ConfigOp::Set);
            commit(&mut policy).await;
            assert_eq!(received(&mut rx), [2], "{used}, {name}: added");
            for member in [first, second] {
                exec(&mut policy, members, &["S", member], ConfigOp::Delete);
            }
            commit(&mut policy).await;
            assert_eq!(received(&mut rx), [0], "{used}, {name}: removed");
        }
        let (mut policy, mut rx) = daemon("OTHER", case).await;
        exec(&mut policy, members, &["S", second], ConfigOp::Set);
        commit(&mut policy).await;
        assert!(received(&mut rx).is_empty(), "{used}");
    }
}

/// The caller is edited in the commit that edits the set: it is not sent
/// with the callee of before.
#[tokio::test]
async fn a_caller_edited_with_the_set_gets_the_callee_of_now() {
    for case in USES {
        let (used, members, [_, second]) = case;
        let (mut policy, mut rx) = daemon("MIDDLE", case).await;
        exec(&mut policy, members, &["S", second], ConfigOp::Set);
        let tag = ["MIDDLE", "10", "7"];
        exec(&mut policy, "/policy/entry/set/tag", &tag, ConfigOp::Set);
        commit(&mut policy).await;
        assert_eq!(received(&mut rx), [2], "{used}");
    }
}
