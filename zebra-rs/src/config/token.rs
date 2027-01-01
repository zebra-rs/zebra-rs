use std::borrow::Cow;
use std::iter::{self, from_fn};

#[derive(Debug, PartialEq)]
pub enum Token {
    String(String),
    Comment(String),
    LeftBrace,
    RightBrace,
    SemiColon,
    /// A `"` that begins a word and has no other on its line to end it.
    /// The word follows, with the `"` a character of it.
    UnclosedQuote,
}

#[cfg(test)]
fn tokenizer(input: String) -> Vec<Token> {
    tokens_at(&input)
        .into_iter()
        .map(|(_, token)| token)
        .collect()
}

/// A name or a value as the writer of the block format puts it down: as
/// it is, or in quotes where [`tokens_at`] would not read it back.
/// That is one with a character that ends a statement or a block, one of
/// whose words begins with a quote or as a comment does, and one whose
/// words are not a single space apart.
pub fn block_word(value: &str) -> Cow<'_, str> {
    let words: Vec<&str> = value.split_whitespace().collect();
    let plain = !value.contains([';', '{', '}'])
        && !words.iter().any(|word| word.starts_with(['"', '#']))
        && words.join(" ") == value;
    if plain {
        return Cow::Borrowed(value);
    }
    let escaped = value.replace('\\', r"\\").replace('"', "\\\"");
    Cow::Owned(format!("\"{escaped}\""))
}

/// Split the block format into its tokens, each with the byte of `input`
/// it begins at.
///
/// A word is everything up to whitespace or the `;`, `{` or `}` that ends
/// a statement: the `^` and `$` of an AS-path pattern, the `@` of a
/// password, the leading `::` of an IPv6 prefix and the leading `/` of a
/// path are part of it. One that begins with `"` goes to the next `"`,
/// whatever is between them; `\"` and `\\` in it are a quote and a
/// backslash, and any other backslash is itself. With no other `"` on the
/// line it is a word like any other: no value has a line break in it, and
/// a file saved before there were quotes can hold such a word. A `#` is a
/// comment where a word would begin, and a character like any other
/// inside one.
///
/// With `--feature sonic` a `#` is a comment only where a statement would
/// begin: there were no quotes with it once, and a file saved then has
/// `description port #3;`.
pub fn tokens_at(input: &str) -> Vec<(usize, Token)> {
    let sonic = super::sonic::enabled();
    let mut tokens = Vec::<(usize, Token)>::new();
    let mut chars = input.char_indices().peekable();

    while let Some((at, ch)) = chars.next() {
        if ch == '"' {
            if let Some((value, len)) = quoted(&input[at + 1..]) {
                while chars.next_if(|(pos, _)| *pos <= at + len).is_some() {}
                tokens.push((at, Token::String(value)));
                continue;
            }
            tokens.push((at, Token::UnclosedQuote));
        }
        let token = match ch {
            ch if ch.is_whitespace() => continue,
            '{' => Token::LeftBrace,
            '}' => Token::RightBrace,
            ';' => Token::SemiColon,
            '#' if !sonic || !matches!(tokens.last(), Some((_, Token::String(_)))) => {
                Token::Comment(
                    chars
                        .by_ref()
                        .map(|(_, c)| c)
                        .take_while(|c| c != &'\n')
                        .collect(),
                )
            }
            _ => Token::String(
                iter::once(ch)
                    .chain(from_fn(|| {
                        chars
                            .next_if(|(_, c)| !c.is_whitespace() && !matches!(c, ';' | '{' | '}'))
                            .map(|(_, c)| c)
                    }))
                    .collect(),
            ),
        };
        tokens.push((at, token));
    }
    tokens
}

/// The value of a quoted word, from what follows its first `"`, and the
/// bytes it takes with its last. `None` with no other `"` on the line.
fn quoted(input: &str) -> Option<(String, usize)> {
    let mut value = String::new();
    let mut chars = input.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        match ch {
            '"' => return Some((value, at + 1)),
            '\n' => return None,
            '\\' => value.push(
                chars
                    .next_if(|(_, c)| matches!(c, '"' | '\\'))
                    .map_or('\\', |(_, c)| c),
            ),
            _ => value.push(ch),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(input: &str) -> Vec<String> {
        tokenizer(input.to_string())
            .into_iter()
            .filter_map(|t| match t {
                Token::String(s) => Some(s),
                _ => None,
            })
            .collect()
    }

    /// A word is whole, but for a `#` that begins one, and a quoted one is
    /// what is between the quotes.
    #[test]
    fn a_word_is_whole() {
        assert!(!crate::config::sonic::enabled());
        assert_eq!(words("members ^65002_;"), ["members", "^65002_"]);
        assert_eq!(words("lanes 1,2,3,4;"), ["lanes", "1,2,3,4"]);
        assert_eq!(words("member [a];"), ["member", "[a]"]);
        assert_eq!(words("route ::/0 {"), ["route", "::/0"]);
        assert_eq!(words("key a#b;"), ["key", "a#b"]);
        assert_eq!(
            words("description port #3;\nmtu 9100;"),
            ["description", "port", "mtu", "9100"]
        );
        assert_eq!(words(r#"x "a  {b}; #c" y;"#), ["x", "a  {b}; #c", "y"]);
        assert_eq!(words(r#"x "\"\\\d\b";"#), ["x", r#""\\d\b"#]);
        assert_eq!(
            tokenizer("x \"a;\ny \"é\"z;".to_string()),
            [
                Token::String("x".into()),
                Token::UnclosedQuote,
                Token::String("\"a".into()),
                Token::SemiColon,
                Token::String("y".into()),
                Token::String("é".into()),
                Token::String("z".into()),
                Token::SemiColon,
            ]
        );
    }

    /// Only a value that would not be read back as it is gets quotes, and
    /// every one is read back.
    #[test]
    fn a_value_is_written_in_quotes_only_where_it_has_to_be() {
        quotes_only_where_needed();
        crate::config::sonic::set_enabled(true);
        quotes_only_where_needed();
    }

    fn quotes_only_where_needed() {
        for plain in [
            "^65002_",
            "^65002 65001$",
            r"\b65001\b",
            "a#b",
            "a\"b",
            "[0-9]+:100",
            "10.0.0.0/8",
        ] {
            assert_eq!(block_word(plain), plain);
        }
        for (value, written) in [
            ("^[0-9]{5}$", r#""^[0-9]{5}$""#),
            (r"_\{1,2\}_", r#""_\\{1,2\\}_""#),
            ("a;b", r#""a;b""#),
            ("a #b", r##""a #b""##),
            ("\"a\"", r#""\"a\"""#),
            ("a  b", r#""a  b""#),
            (" a", r#"" a""#),
        ] {
            assert_eq!(block_word(value), written);
            assert_eq!(words(&format!("{written};")), [value]);
        }
    }

    #[test]
    fn test_tokenizer_keeps_a_value_whole() {
        // With `--feature sonic`; without it, see above.
        crate::config::sonic::set_enabled(true);
        assert_eq!(words("lanes 1,2,3,4;"), ["lanes", "1,2,3,4"]);
        assert_eq!(words("offset -10;"), ["offset", "-10"]);
        assert_eq!(
            words("contact noc@example.com;"),
            ["contact", "noc@example.com"]
        );
        assert_eq!(words("pattern (a|b)*c+;"), ["pattern", "(a|b)*c+"]);
        assert_eq!(words("route ::/0 {"), ["route", "::/0"]);
        assert_eq!(words("a{b;}"), ["a", "b"]);
        // A `#` inside a statement is part of a value. One where a
        // statement would begin is a comment, to the end of its line.
        assert_eq!(
            words("description port #3 [spare] \"x;y\";\n# a comment; here\nmtu 9100;"),
            ["description", "port", "#3", "[spare]", "x;y", "mtu", "9100"]
        );
        // A statement that begins with a quote or a bracket is a value
        // too: a member of a leaf-list, in its block.
        assert_eq!(
            words("member {\n  [0-9]+:100;\n  ]x;\n  \"#3\";\n  plain;\n}"),
            ["member", "[0-9]+:100", "]x", "#3", "plain"]
        );
        assert_eq!(
            tokenizer("x 1,2;".to_string()),
            [
                Token::String("x".into()),
                Token::String("1,2".into()),
                Token::SemiColon
            ]
        );
    }

    #[test]
    fn test_tokenizer_accepts_uppercase_and_underscore() {
        // Operator-chosen identifiers like locator names commonly use
        // uppercase + underscores. Earlier the tokenizer only accepted
        // lowercase / digit starts, so a key like `LOC_N1` was silently
        // dropped on the way to load — the bug we're guarding against.
        let tokens = tokenizer("locator LOC_N1;".to_string());
        let strings: Vec<String> = tokens
            .iter()
            .filter_map(|t| match t {
                Token::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(strings, vec!["locator".to_string(), "LOC_N1".to_string()]);
    }

    #[test]
    fn test_tokenizer() {
        let config: &str = r#"
router {
    bgp {
        global {
            as 100;
        }
        neighbors {
            neighbor 10.0.0.1 {
                remote-as 100;
            }
        }
    }
}
"#;
        let tokens = tokenizer(config.to_string());
        assert_eq!(tokens.len(), 22);
        assert_eq!(
            tokens.get(10).unwrap(),
            &Token::String("neighbors".to_string())
        );
        assert_eq!(tokens.get(11).unwrap(), &Token::LeftBrace);
    }

    #[test]
    fn test_tokenizer_ipv6_double_colon_prefix_kept_intact() {
        // Regression: the tokenizer used to require the first character
        // of a String token to be alphanumeric, which silently dropped
        // the leading `:` of an IPv6 prefix written in double-colon
        // shorthand. `::/0` ended up as the bare token "0", and the
        // file loader then emitted `set ... route 0 nexthop ...` which
        // libyang rejected — so a startup-config carrying a default
        // IPv6 route lost it. Pin all four shorthand shapes so we
        // notice if the leader rule is ever tightened again.
        let cases = [
            ("::/0;", vec!["::/0"]),
            ("::1/128;", vec!["::1/128"]),
            ("::ffff:1.2.3.4/128;", vec!["::ffff:1.2.3.4/128"]),
            ("nexthop ::1;", vec!["nexthop", "::1"]),
        ];
        for (input, expected) in cases {
            let strings: Vec<String> = tokenizer(input.to_string())
                .into_iter()
                .filter_map(|t| match t {
                    Token::String(s) => Some(s),
                    _ => None,
                })
                .collect();
            assert_eq!(strings, expected, "input was {input:?}");
        }
    }

    #[test]
    fn test_tokenizer_absolute_path_leading_slash_kept_intact() {
        // Regression: a leaf value that is an absolute filesystem path
        // (e.g. `source-path /etc/zebra-rs/lua/sgt.json` for `lua-map` /
        // `lua-script`). '/' was a valid continuation char but not a valid
        // leader, so the tokenizer silently dropped the leading slash and
        // emitted the relative `etc/zebra-rs/lua/sgt.json`, which failed to
        // open. Pin a few shapes so the leader rule isn't tightened again.
        let cases = [
            (
                "source-path /etc/zebra-rs/lua/sgt.json;",
                vec!["source-path", "/etc/zebra-rs/lua/sgt.json"],
            ),
            ("/usr/bin/zebra-rs;", vec!["/usr/bin/zebra-rs"]),
        ];
        for (input, expected) in cases {
            let strings: Vec<String> = tokenizer(input.to_string())
                .into_iter()
                .filter_map(|t| match t {
                    Token::String(s) => Some(s),
                    _ => None,
                })
                .collect();
            assert_eq!(strings, expected, "input was {input:?}");
        }
    }
}
