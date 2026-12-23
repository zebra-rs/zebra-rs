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
