//! A value is the same after a save and a start, whatever characters it
//! holds and whichever format the file is in.

use super::test_support::{self, commit, running};
use super::*;

fn config_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "zebra-rs-save-values-{name}-{}",
        std::process::id()
    ))
}

fn manager(path: &std::path::Path, features: &[&str]) -> ConfigManager {
    let features = features.iter().map(|f| f.to_string()).collect();
    test_support::manager(path, features, Default::default())
}

/// The running config, one line for each thing set, of a daemon that
/// starts with `file` as its config file.
fn started_with(name: &str, file: &str) -> String {
    started_with_features(name, file, &[])
}

fn started_with_features(name: &str, file: &str, features: &[&str]) -> String {
    let path = config_path(name);
    std::fs::write(&path, file).unwrap();
    let cm = manager(&path, features);
    cm.load_config();
    let _ = std::fs::remove_file(&path);
    running(&cm)
}

const PATTERNS: &[&str] = &[
    "^$",
    "^65002_",
    "_65003_",
    "_65001$",
    "^65002 65001$",
    "^65002 .* 65001$",
    "^(65002|65003)_[0-9]+$",
    "^[0-9]{5}$",
    r"_\{65010,65011\}_",
    r"\b65001\b",
    r"^\d+( \d+)?$",
    "#65001",
    "65001 #x",
    "\"65001\"",
    "65001;65002",
    "65004",
];

/// Save the values in `format`, start with the file, and compare: with
/// `--feature sonic`, which reads the block format and the values in its
/// own way, as well as without.
fn survives(format: ConfigFormat) {
    survives_with(&[], format);
    survives_with(&["sonic"], format);
}

fn survives_with(features: &[&str], format: ConfigFormat) {
    let name = format!("{}{}", format.keyword(), features.concat());
    let path = config_path(&format!("source-{name}"));
    let cm = manager(&path, features);
    assert_eq!(crate::config::sonic::enabled(), !features.is_empty());
    let mut lines: Vec<String> = PATTERNS
        .iter()
        .map(|p| format!("set as-path-set PATHS members {p}"))
        .collect();
    lines.push("set community-set COMMS members ^65001:[0-9]+$".to_string());
    lines.push("set key-chains key-chain K key 1 crypto-algorithm md5".to_string());
    lines.push(
        r##"set key-chains key-chain K key 1 key-string keystring p@s{s};\"#1,"##.to_string(),
    );
    commit(&cm, &lines.iter().map(String::as_str).collect::<Vec<_>>());
    let set = running(&cm);
    for pattern in PATTERNS {
        assert!(
            set.contains(&format!("as-path-set PATHS members {pattern}\n")),
            "`{pattern}` is not in\n{set}"
        );
    }

    let file = cm.serialize_running(format);
    assert_eq!(started_with_features(&name, &file, features), set, "{file}");
    assert_eq!(cm.check_document(&file), [], "{file}");
}

#[test]
fn a_value_survives_a_save_in_the_block_format() {
    survives(ConfigFormat::Cli);
}

#[test]
fn a_value_survives_a_save_as_set_lines() {
    survives(ConfigFormat::SetDelete);
}

#[test]
fn a_value_survives_a_save_as_json() {
    survives(ConfigFormat::Json);
}

#[test]
fn a_value_survives_a_save_as_yaml() {
    survives(ConfigFormat::Yaml);
}

/// An AS-path pattern with a space in it is one pattern, typed or from a
/// document, and is deleted as one.
#[test]
fn a_pattern_with_a_space_is_one_member() {
    let typed = started_with(
        "space-set",
        "set as-path-set EXACT members ^65002 65001$\nset as-path-set EXACT members _65003_\n",
    );
    let yaml = started_with(
        "space-yaml",
        "as-path-set:\n- name: EXACT\n  members:\n  - \"^65002 65001$\"\n  - _65003_\n",
    );
    assert_eq!(typed, yaml);
    assert_eq!(
        typed,
        "as-path-set EXACT\n\
         as-path-set EXACT members ^65002 65001$\n\
         as-path-set EXACT members _65003_\n"
    );

    let path = config_path("space-delete");
    let cm = test_support::manager(&path, Vec::new(), Default::default());
    commit(
        &cm,
        &[
            "set as-path-set EXACT members ^65002 65001$",
            "set as-path-set EXACT members _65003_",
        ],
    );
    commit(&cm, &["delete as-path-set EXACT members ^65002 65001$"]);
    assert_eq!(
        running(&cm),
        "as-path-set EXACT\nas-path-set EXACT members _65003_\n"
    );
}
