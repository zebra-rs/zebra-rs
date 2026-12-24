use super::json::DocError;
use super::token::{Token, tokens_at};

fn flatten(stack: &[Vec<String>]) -> String {
    let mut flat: Vec<String> = Vec::new();
    for s in stack.iter() {
        for a in s.iter() {
            flat.push(a.clone());
        }
    }
    let mut cmd = String::from("set");
    for f in flat.iter() {
        cmd.push(' ');
        cmd.push_str(f);
    }
    cmd
}

/// The `set` lines of a config file in the block format. What does not
/// read as the format is skipped without a word: see [`read_config_file`].
pub fn load_config_file(input: String) -> Vec<String> {
    read_config_file(&input).cmds
}

/// A config file in the block format, as it was read.
#[derive(Debug, Default)]
pub struct ConfigFile {
    /// Its statements, as `set` lines.
    pub cmds: Vec<String>,
    /// What the loader does not take as it is written: a block or a
    /// statement without its end, characters that are skipped.
    pub errors: Vec<DocError>,
    /// The blocks with nothing in them: the line each begins on, and its
    /// path as a `set` line. They come to no statement, so nothing else
    /// says that they are there.
    pub empty_blocks: Vec<(usize, String)>,
}

/// A block that is open: where it began, and whether it holds anything.
struct Block {
    line: usize,
    holds: bool,
}

pub fn read_config_file(input: &str) -> ConfigFile {
    let mut file = ConfigFile::default();
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut cmds: Vec<String> = Vec::new();
    // The line the words in `cmds` begin on, until they are ended or are
    // reported for not being.
    let mut begun: Option<usize> = None;

    let (mut line, mut counted) = (1, 0);
    for (at, token) in tokens_at(input) {
        line += input[counted..at].matches('\n').count();
        counted = at;
        match token {
            Token::String(m) => {
                if cmds.is_empty() {
                    begun = Some(line);
                }
                cmds.push(m);
            }
            Token::LeftBrace => {
                if cmds.is_empty() {
                    file.error(line, "a block without a name before its `{`".to_string());
                }
                if let Some(parent) = blocks.last_mut() {
                    parent.holds = true;
                }
                blocks.push(Block { line, holds: false });
                stack.push(std::mem::take(&mut cmds));
                begun = None;
            }
            Token::RightBrace => {
                let unended = begun.take();
                if let Some(begun) = unended {
                    file.unended(begun, &cmds);
                }
                match blocks.pop() {
                    Some(block) if !block.holds && unended.is_none() => {
                        file.empty_blocks.push((block.line, flatten(&stack)));
                    }
                    Some(_) => {}
                    None => file.error(line, "`}` without a block to close".to_string()),
                }
                stack.pop();
            }
            Token::SemiColon => {
                // An empty statement — a `;` directly after `{`, `}`, or
                // another `;` — names nothing and must not become a command.
                // Configs saved before the writer fix closed every leaf-list
                // block with `};`, and that stray `;` flattened into a bare
                // parent-path `set` (e.g. `set interface eth0 ipv4`) that the
                // schema rejected on every boot.
                if cmds.is_empty() {
                    continue;
                }
                if let Some(block) = blocks.last_mut() {
                    block.holds = true;
                }
                stack.push(std::mem::take(&mut cmds));
                begun = None;
                file.cmds.push(flatten(&stack));
                stack.pop();
            }
            // Nothing is written in brackets: one in a file is a
            // character of a value, which is loaded without it.
            Token::LeftBracket => file.skipped(line, "["),
            Token::RightBracket => file.skipped(line, "]"),
            Token::Dropped(text) => file.skipped(line, &text),
            Token::Comment(_) => {}
        }
    }
    if let Some(begun) = begun {
        file.unended(begun, &cmds);
    }
    for (block, name) in blocks.iter().zip(&stack) {
        let name = name.join(" ");
        file.error(
            block.line,
            format!("block `{name}` is not closed by a `}}`"),
        );
    }
    file
}

impl ConfigFile {
    fn error(&mut self, line: usize, message: String) {
        self.errors.push(DocError::new(Some(line), message));
    }

    fn unended(&mut self, line: usize, words: &[String]) {
        let words = words.join(" ");
        self.error(line, format!("statement `{words}` is not ended by a `;`"));
    }

    fn skipped(&mut self, line: usize, text: &str) {
        self.error(line, format!("{text:?} cannot be read in this format"));
    }
}

#[cfg(test)]
#[path = "tests/files.rs"]
mod files_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leaf_list_multiline_format() {
        let config = r#"
prefix-test {
    member {
      10.0.0.1/32;
      10.0.0.1/32;
      10.0.0.2/32;
    }
}
"#;
        let commands = load_config_file(config.to_string());
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0], "set prefix-test member 10.0.0.1/32");
        assert_eq!(commands[1], "set prefix-test member 10.0.0.1/32");
        assert_eq!(commands[2], "set prefix-test member 10.0.0.2/32");
    }

    #[test]
    fn test_user_segment_routing_round_trip() {
        // Reproduces a user-reported save/load round-trip bug: after
        // saving a config containing both /router/isis/segment-routing
        // and /segment-routing, the loader is supposed to reproduce
        // both `set` lines. This test pins the parser output so we can
        // tell whether the bug is in tokenization (no `set` line emitted)
        // or downstream in parse / dispatch (line emitted but dropped).
        let config = r#"
router {
  isis {
    segment-routing {
      srv6 {
        locator LOC;
      }
    }
  }
}
segment-routing {
  locator LOC {
    prefix 2001:db8:a:1::/64;
  }
}
"#;
        let cmds = load_config_file(config.to_string());
        let dump = cmds.join("\n");
        assert!(
            cmds.iter()
                .any(|c| c == "set router isis segment-routing srv6 locator LOC"),
            "missing isis srv6 locator set line; got:\n{}",
            dump
        );
        assert!(
            cmds.iter()
                .any(|c| c == "set segment-routing locator LOC prefix 2001:db8:a:1::/64"),
            "missing global locator prefix set line; got:\n{}",
            dump
        );
    }

    #[test]
    fn test_static_ipv6_default_route_survives_load() {
        // Regression: a user-reported bug where a startup-config with a
        // default IPv6 static route was loaded with the default route
        // missing. Root cause was in token.rs (':' wasn't accepted as
        // the first character of a String token, so `::/0` was silently
        // truncated to `0`). Pin the full loader pipeline so a similar
        // tokenizer-vs-loader regression is caught here even if the
        // tokenizer's own unit test is moved or rewritten.
        let config = r#"
static {
  ipv6 {
    route 2001:db8:ff00:5::/64 {
      segments {
        fcbb:bbbb:3:fe00::;
      }
    }
    route ::/0 {
      nexthop 2001:db8:ff00:10::2;
    }
  }
}
"#;
        let cmds = load_config_file(config.to_string());
        let dump = cmds.join("\n");
        assert!(
            cmds.iter()
                .any(|c| c == "set static ipv6 route ::/0 nexthop 2001:db8:ff00:10::2"),
            "default-route nexthop set line missing; got:\n{dump}"
        );
        assert!(
            cmds.iter()
                .any(|c| c
                    == "set static ipv6 route 2001:db8:ff00:5::/64 segments fcbb:bbbb:3:fe00::"),
            "specific-prefix segments set line missing; got:\n{dump}"
        );
    }

    #[test]
    fn test_stray_semicolon_after_leaf_list_brace() {
        // The exact shape the pre-fix writer saved for every leaf-list —
        // `};` closing the address block. The stray `;` used to flatten
        // into a phantom bare-path command (`set interface enp0s6 ipv4`)
        // that the schema rejected on every boot. Old configs on disk
        // still carry it, so the loader must treat it as an empty
        // statement and emit only the real address command.
        let config = r#"
interface enp0s6 {
  ipv4 {
    address {
      192.168.10.1/24;
    };
  }
  ipv6 {
    address {
      2001:db8:ff00:10::1/64;
    };
  }
}
"#;
        let cmds = load_config_file(config.to_string());
        assert_eq!(
            cmds,
            vec![
                "set interface enp0s6 ipv4 address 192.168.10.1/24",
                "set interface enp0s6 ipv6 address 2001:db8:ff00:10::1/64",
            ]
        );
    }

    #[test]
    fn test_leaf_list_old_format() {
        // Test that old single-line format would have been parsed differently
        let config = r#"
prefix-test {
    member 10.0.0.1/32 10.0.0.1/32 10.0.0.2/32;
}
"#;
        let commands = load_config_file(config.to_string());
        // Old format would produce a single command with all values
        assert_eq!(commands.len(), 1);
        assert_eq!(
            commands[0],
            "set prefix-test member 10.0.0.1/32 10.0.0.1/32 10.0.0.2/32"
        );
    }
}
