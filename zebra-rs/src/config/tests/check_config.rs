use super::*;

const YANG: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/yang");

fn check(text: &str) -> Vec<CheckProblem> {
    check_text(YANG.to_string(), &[], text).expect("schema loads")
}

fn messages(text: &str) -> String {
    check(text)
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every config the playsets ship is one the daemon takes as it is.
#[test]
fn every_playset_config_is_valid() {
    let playset = concat!(env!("CARGO_MANIFEST_DIR"), "/../playset");
    let cm = manager(YANG.to_string(), &[], None).expect("schema loads");
    let mut checked = 0;
    for lab in std::fs::read_dir(playset).expect("playset dir") {
        let lab = lab.unwrap().path();
        if !lab.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(&lab).unwrap() {
            let file = file.unwrap().path();
            if file.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let problems = cm.check_document(&text);
            assert!(problems.is_empty(), "{}: {problems:?}", file.display());
            checked += 1;
        }
    }
    assert!(checked > 20, "only {checked} playset configs found");
}

#[test]
fn an_empty_document_is_valid() {
    assert!(check("").is_empty());
    assert!(check("# nothing\n").is_empty());
}

#[test]
fn an_unknown_key_has_its_line() {
    let problems = check("system:\n  hostname: s\n  hostnam: t\n");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].line, Some(3));
    assert!(
        problems[0].message.contains("unknown key `hostnam`"),
        "{problems:?}"
    );
}

#[test]
fn a_list_entry_needs_its_key() {
    let out = messages("interface:\n- ipv4:\n    address: 10.0.0.1/32\n");
    assert!(out.contains("missing its key `if-name`"), "{out}");
}

#[test]
fn a_value_out_of_its_type_is_refused() {
    let out = messages(
        "router:\n  isis:\n    net: 49.0000.0000.0000.0001.00\n    interface:\n    - if-name: lo\n      metric: foo\n",
    );
    assert!(out.contains("rejected by the schema"), "{out}");
    assert!(out.contains("metric foo"), "{out}");
}

#[test]
fn a_commit_rule_is_checked() {
    let out = messages(
        "interface:\n- if-name: eth0\n  ipv4:\n    address:\n    - dhcp\n    - 10.0.0.1/24\n",
    );
    assert!(out.to_lowercase().contains("dhcp"), "{out}");
}

/// One manager checks one document after another, each on its own.
#[test]
fn a_manager_checks_documents_independently() {
    let cm = manager(YANG.to_string(), &[], None).expect("schema loads");
    let bad = "interface:\n- if-name: eth0\n  ipv4:\n    address:\n    - dhcp\n    - 10.0.0.1/24\n";
    assert!(!cm.check_document(bad).is_empty());
    let good = "interface:\n- if-name: eth0\n  ipv4:\n    address: 10.0.0.1/24\n";
    assert_eq!(cm.check_document(good), Vec::new());
}

/// Any other command of configure mode is a problem of the document, and
/// does not run: a `save` writes no file, a `commit` changes no running
/// config, and a `discard` does not take the lines before it from the
/// check.
#[test]
fn only_set_and_delete_lines_are_taken() {
    let path = std::env::temp_dir().join(format!("zebra-rs-check-save-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let cm = manager(
        YANG.to_string(),
        &[],
        Some(path.to_string_lossy().into_owned()),
    )
    .expect("schema loads");
    for line in [
        "save",
        "commit",
        "discard",
        "load",
        "rollback 0",
        "show running-config",
    ] {
        let problems = cm.check_document(&format!("set system hostname a\n{line}\n"));
        assert_eq!(problems.len(), 1, "{line}: {problems:?}");
        assert_eq!(problems[0].command.as_deref(), Some(line));
        // The line before it is still in the candidate, and only there.
        let mut candidate = String::new();
        cm.store.candidate.borrow().list(&mut candidate);
        assert_eq!(candidate, "system hostname a\n", "{line}");
        assert!(cm.store.running.borrow().configs.borrow().is_empty());
        assert!(!path.exists(), "{line} wrote the config file");
    }
    // `save` is a command here, not a word the schema refuses.
    let out = messages("set system hostname a\nsave\n");
    assert!(out.contains("only `set` and `delete`"), "{out}");
}

#[test]
fn set_and_delete_lines_are_checked() {
    assert!(check("set system hostname a\ndelete system hostname\n").is_empty());
    // Shortened as a session may type it, and as the daemon loads it.
    assert!(check("set system hostname a\ndel system hostname\n").is_empty());
    let out = messages("set system hostname a\ndelete interface eth0\n");
    assert!(
        out.contains("rejected by the schema: delete interface eth0"),
        "{out}"
    );
}

/// The path a check gives the manager is one that nothing can be saved
/// to, for root either.
#[test]
fn a_check_has_no_file_to_save_to() {
    let cm = manager(YANG.to_string(), &[], None).expect("schema loads");
    let parent = cm.config_path.parent().expect("a parent");
    assert!(parent.exists() && !parent.is_dir(), "{parent:?}");
}

#[test]
fn a_block_file_is_checked_for_its_structure() {
    assert!(check("system {\n  hostname r1;\n}\n").is_empty());
    let problems = check("system {\n  hostname r1");
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems[1].message.contains("`system` is not closed"),
        "{problems:?}"
    );
    assert!(check("system {\n  hostname \"r1\";\n}\n").is_empty());
    let problems = check("system {\n  hostname \"r1;\n}\n");
    assert_eq!(problems[0].line, Some(2), "{problems:?}");
}

/// An empty block comes to no line, so what it names is looked at here.
#[test]
fn an_empty_block_is_checked() {
    let problems = check("system {\n  hostname r1;\n}\nrooter {\n}\n");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].line, Some(4));
    assert_eq!(
        problems[0].message, "rejected by the schema: set rooter",
        "{problems:?}"
    );
    // The daemon would make no VRF of this one.
    let out = messages("vrf N3 {\n}\n");
    assert!(out.contains("write `vrf N3;`"), "{out}");
    assert!(check("vrf N3;\n").is_empty());
    // A container is nothing without its content.
    assert!(check("system {\n}\n").is_empty());
}

/// A `--feature` that the schema does not have is not a schema to check
/// against; one under its old name is.
#[test]
fn a_feature_that_is_not_there_is_an_error() {
    let with = |feature: &str| schema_manager(YANG.to_string(), &[feature.to_string()]);
    assert!(with("insomnia").is_ok());
    assert!(with("iso").is_ok());
    let refused = |feature| with(feature).err().expect("refused").to_string();
    assert!(refused("insomia").contains("declares no feature \"insomia\""));
    assert!(refused("nowhere:x").contains("no loaded YANG module"));
    // The feature is declared, and its models are not in the YANG path.
    assert!(refused("sonic").contains("no `sonic` directory"));
    crate::config::sonic::set_enabled(false);
}

#[test]
fn a_yang_path_that_is_given_is_there() {
    assert!(yang_path_given("").is_ok());
    assert!(yang_path_given(YANG).is_ok());
    let missing = format!("{YANG}/yagn");
    let e = yang_path_given(&missing).expect_err("refused").to_string();
    assert!(e.contains(&missing), "{e}");
    // A file is no path to load from.
    assert!(yang_path_given(&format!("{YANG}/configure.yang")).is_err());
}
