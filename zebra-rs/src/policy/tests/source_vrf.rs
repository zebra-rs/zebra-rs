use super::*;

#[test]
fn source_vrf_edits_and_show_output() {
    let mut cfg = PolicyConfig::new();
    let path = "/policy/entry/match/source-vrf";
    for (op, name) in [
        (ConfigOp::Set, "red"),
        (ConfigOp::Set, "blue"),
        (ConfigOp::Delete, "blue"),
    ] {
        let args = Args(["P".into(), "10".into(), name.into()].into());
        cfg.exec(path.to_owned(), args, op).unwrap();
        let entry = &cfg.cache["P"].entry[&10];
        let json = entry_to_json(10, entry);
        let mut text = String::new();
        write_entry(&mut text, 10, entry);
        if matches!(op, ConfigOp::Set) {
            assert_eq!(json["match"]["source_vrf"], name);
            assert!(text.contains(&format!("match: source-vrf {name}")));
        } else {
            assert!(json["match"].get("source_vrf").is_none());
            assert!(!text.contains("source-vrf"));
        }
    }
}
