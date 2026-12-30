//! `set {community|ext-community|large-community} { name N; additive|delete; }`:
//! the mode survives whatever order a commit brings the leaves in.

use super::*;

const KINDS: [&str; 3] = ["community", "ext-community", "large-community"];

/// The commit lines of `policy P entry 10 set <kind>`, `+` or `-` first as
/// the configuration manager's diff has them, through the handlers they reach.
fn commit(policy: &mut PolicyConfig, kind: &str, lines: &[&str]) {
    for line in lines {
        let (op, line) = line.split_at(1);
        let op = if op == "+" {
            ConfigOp::Set
        } else {
            ConfigOp::Delete
        };
        let mut words = line.split(' ');
        let path = match words.next().unwrap() {
            "" => format!("/policy/entry/set/{kind}"),
            leaf => format!("/policy/entry/set/{kind}/{leaf}"),
        };
        let args = ["P", "10"].into_iter().chain(words);
        let args = Args(args.map(|s| s.to_string()).collect());
        policy.exec(path, args, op).unwrap();
    }
}

/// The action the entry has now: the set's name and the mode.
fn action(policy: &PolicyConfig, kind: &str) -> Option<(String, SetCommunityMode)> {
    let entry = &policy.cache["P"].entry[&10];
    match kind {
        "community" => entry.set_community.clone().map(|c| (c.name, c.mode)),
        "ext-community" => entry.set_ext_community.clone().map(|c| (c.name, c.mode)),
        _ => entry.set_large_community.clone().map(|c| (c.name, c.mode)),
    }
}

/// Commit each of `steps` in turn, for all three attributes.
fn check(steps: &[&[&str]], want: Option<(&str, SetCommunityMode)>) {
    for kind in KINDS {
        let mut policy = PolicyConfig::new();
        for lines in steps {
            commit(&mut policy, kind, lines);
        }
        let want = want.map(|(name, mode)| (name.to_string(), mode));
        assert_eq!(action(&policy, kind), want, "{kind}: {steps:?}");
    }
}

/// A commit has the leaves in alphabetical order, so `additive` and
/// `delete` come before `name`. The mode used to be dropped, and the
/// action replaced the whole attribute.
#[test]
fn the_mode_may_come_before_the_name() {
    use SetCommunityMode::*;
    check(&[&["+additive", "+name A"]], Some(("A", Additive)));
    check(&[&["+delete", "+name A"]], Some(("A", Delete)));
    check(&[&["+name A", "+additive"]], Some(("A", Additive)));
    check(&[&["+name A"]], Some(("A", Replace)));
}

/// Another set under the same mode is a delete and a set of `name` alone.
#[test]
fn a_change_of_the_name_keeps_the_mode() {
    use SetCommunityMode::*;
    let rename: &[&str] = &["-name A", "+name B"];
    check(
        &[&["+name A"], &["+additive"], rename],
        Some(("B", Additive)),
    );
    check(&[&["+name A"], &["+delete"], rename], Some(("B", Delete)));
    check(&[&["+name A"], rename], Some(("B", Replace)));
}

#[test]
fn the_mode_changes_under_the_same_name() {
    use SetCommunityMode::*;
    let additive: &[&str] = &["+name A", "+additive"];
    check(&[additive, &["-additive"]], Some(("A", Replace)));
    check(&[additive, &["-additive", "+delete"]], Some(("A", Delete)));
    check(&[additive, &["+delete", "-additive"]], Some(("A", Delete)));
}

/// With its leaves gone, in either order, or the container, the action is.
/// A commit that deletes the container deletes its leaves after it.
#[test]
fn a_deleted_action_leaves_nothing() {
    let additive: &[&str] = &["+name A", "+additive"];
    check(&[additive, &["-additive", "-name A"]], None);
    check(&[additive, &["-name A", "-additive"]], None);
    check(&[additive, &["-", "-additive", "-name A"]], None);
    check(&[&["+name A"], &["-name A"]], None);
}
