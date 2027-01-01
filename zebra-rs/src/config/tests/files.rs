//! What the loader of the block format skips, and that it says so.

use super::*;

/// The problems of `input`, one to a line, as `LINE: message`.
fn problems(input: &str) -> Vec<String> {
    read_config_file(input)
        .errors
        .iter()
        .map(|e| format!("{}: {}", e.line.expect("a line"), e.message))
        .collect()
}

#[test]
fn a_whole_file_has_no_problems() {
    let file = read_config_file(
        "# a comment\nvrf N3;\nsystem {\n  hostname r1; # its name\n}\n\
         interface eth0 {\n  ipv4 {\n    address {\n      10.0.0.1/24;\n    };\n  }\n}\n",
    );
    assert!(file.errors.is_empty(), "{:?}", file.errors);
    assert!(file.empty_blocks.is_empty(), "{:?}", file.empty_blocks);
    assert_eq!(
        file.cmds,
        [
            "set vrf N3",
            "set system hostname r1",
            "set interface eth0 ipv4 address 10.0.0.1/24"
        ]
    );
}

#[test]
fn a_truncated_file() {
    assert_eq!(
        problems("system {\n  hostname r1"),
        [
            "2: statement `hostname r1` is not ended by a `;`",
            "1: block `system` is not closed by a `}`"
        ]
    );
    assert_eq!(
        problems("interface eth0 {\n  ipv4 {\n    mtu 1500;\n  }\n"),
        ["1: block `interface eth0` is not closed by a `}`"]
    );
    assert_eq!(
        problems("vrf N3;\nvrf N4"),
        ["2: statement `vrf N4` is not ended by a `;`"]
    );
}

/// The words are said once, not again at every `}` after them.
#[test]
fn a_statement_without_its_end_in_a_block() {
    assert_eq!(
        problems("a {\n  b {\n    c 1\n  }\n}\n"),
        ["3: statement `c 1` is not ended by a `;`"]
    );
    // The comment takes the `;` with it.
    assert_eq!(
        problems("a {\n  b c #3;\n}\n"),
        ["2: statement `b c` is not ended by a `;`"]
    );
}

#[test]
fn a_brace_that_matches_nothing() {
    assert_eq!(
        problems("a {\n  b 1;\n}\n}\n"),
        ["4: `}` without a block to close"]
    );
    assert_eq!(
        problems("a {\n  {\n    b 1;\n  }\n}\n"),
        ["2: a block without a name before its `{`"]
    );
}

/// A quote that nothing closes is said, and costs no more than itself: a
/// file saved before there were quotes can hold one, and what comes after
/// it is loaded.
#[test]
fn a_quote_without_its_end() {
    let input = "a {\n  b 1;\n  c \"r1;\n  d 2;\n}\n";
    assert_eq!(
        problems(input),
        ["3: a `\"` that no other on the line closes"]
    );
    assert_eq!(
        read_config_file(input).cmds,
        ["set a b 1", "set a c \"r1", "set a d 2"]
    );
}

/// Whatever characters a value holds, they are part of it. Quotes around
/// one are not. A `#` inside a statement is, with `--feature sonic`.
#[test]
fn a_value_is_whole() {
    let input = "a {\n  b x+*y;\n  c \"r1\";\n  d [e];\n  f \"#3\";\n}\n";
    let cmds = ["set a b x+*y", "set a c r1", "set a d [e]", "set a f #3"];
    let file = read_config_file(input);
    assert!(file.errors.is_empty(), "{:?}", file.errors);
    assert_eq!(file.cmds, cmds);

    crate::config::sonic::set_enabled(true);
    let file = read_config_file(input);
    let unquoted = read_config_file("a {\n  b port #3;\n  # c\n}\n");
    crate::config::sonic::set_enabled(false);
    assert!(file.errors.is_empty(), "{:?}", file.errors);
    assert_eq!(file.cmds, cmds);
    assert!(unquoted.errors.is_empty(), "{:?}", unquoted.errors);
    assert_eq!(unquoted.cmds, ["set a b port #3"]);
}

/// A block is empty when nothing is in it: not its parent, which has it,
/// and not one whose statement lacks its end, which is said already.
#[test]
fn the_empty_blocks() {
    let empty = |input| read_config_file(input).empty_blocks;
    assert_eq!(
        empty("a {\n  b c {\n  }\n}\nd {\n  ;\n}\n"),
        [(2, "set a b c".to_string()), (5, "set d".to_string())]
    );
    assert!(empty("a {\n  b 1\n}\n").is_empty());
}
