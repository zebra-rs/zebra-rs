//! `set as-path-prepend { asn N; repeat M; }`: the count survives whatever
//! order a commit brings the leaves in.

use super::*;

/// Commit the lines of `policy P entry 10 set as-path-prepend`, each step
/// one commit, `+` or `-` first as the configuration manager's diff has
/// them, through the handlers they reach. Returns the ASN and the count.
fn commit(steps: &[&[&str]]) -> Option<(u32, u8)> {
    let mut policy = PolicyConfig::new();
    for line in steps.iter().copied().flatten() {
        let (op, line) = line.split_at(1);
        let op = if op == "+" {
            ConfigOp::Set
        } else {
            ConfigOp::Delete
        };
        let mut words = line.split(' ');
        let path = match words.next().unwrap() {
            "" => "/policy/entry/set/as-path-prepend".to_string(),
            leaf => format!("/policy/entry/set/as-path-prepend/{leaf}"),
        };
        let args = ["P", "10"].into_iter().chain(words);
        let args = Args(args.map(|s| s.to_string()).collect());
        policy.exec(path, args, op).unwrap();
    }
    let prepend = policy.cache["P"].entry[&10].set_as_path_prepend.as_ref();
    prepend.map(|p| (p.asn, p.repeat))
}

const PREPEND: &[&str] = &["+asn 65001", "+repeat 3"];

/// Another ASN with the same count is a delete and a set of `asn` alone.
/// The count used to go back to 1.
#[test]
fn a_change_of_the_asn_keeps_the_count() {
    let asn: &[&str] = &["-asn 65001", "+asn 65002"];
    assert_eq!(commit(&[PREPEND, asn]), Some((65002, 3)));
    assert_eq!(commit(&[&["+asn 65001"], asn]), Some((65002, 1)));
    let both: &[&str] = &["-asn 65001", "-repeat 3", "+asn 65002", "+repeat 2"];
    assert_eq!(commit(&[PREPEND, both]), Some((65002, 2)));
}

#[test]
fn the_leaves_come_in_either_order() {
    assert_eq!(commit(&[PREPEND]), Some((65001, 3)));
    assert_eq!(commit(&[&["+repeat 3", "+asn 65001"]]), Some((65001, 3)));
}

#[test]
fn the_count_changes_under_the_same_asn() {
    let count: &[&str] = &["-repeat 3", "+repeat 5"];
    assert_eq!(commit(&[PREPEND, count]), Some((65001, 5)));
    assert_eq!(commit(&[PREPEND, &["-repeat 3"]]), Some((65001, 1)));
}

/// A deleted action leaves no count behind for the next one. A commit that
/// deletes the container deletes its leaves after it.
#[test]
fn a_deleted_action_leaves_nothing() {
    for gone in [
        &["-asn 65001", "-repeat 3"][..],
        &["-repeat 3", "-asn 65001"],
        &["-", "-asn 65001", "-repeat 3"],
        &["-"],
    ] {
        assert_eq!(commit(&[PREPEND, gone]), None, "{gone:?}");
        let again = commit(&[PREPEND, gone, &["+asn 65002"]]);
        assert_eq!(again, Some((65002, 1)), "{gone:?}");
    }
}
