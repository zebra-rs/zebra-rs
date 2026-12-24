//! What the binary does without starting the daemon: `--dump-schema`
//! and `--check-config`. Both build a [`ConfigManager`] for its schema
//! alone; the far ends of its channels are dropped, and nothing is
//! committed, so no protocol, socket or netlink handle is opened.

use std::io::Write;

use tokio::sync::mpsc;

use super::manager::{CheckProblem, ConfigManager};
use super::schema::schema_json;

/// How `--check-config` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CheckFormat {
    /// One `FILE:LINE: message` per problem, on standard error.
    Text,
    /// `{"file", "valid", "problems": [{"line", "command", "message"}]}`
    /// on standard output.
    Json,
}

/// Exit status: the document is valid.
pub const EXIT_VALID: i32 = 0;
/// Exit status: the document has problems.
pub const EXIT_INVALID: i32 = 1;
/// Exit status: nothing was checked (no schema, or not the one asked for;
/// unreadable file).
pub const EXIT_ERROR: i32 = 2;

pub(crate) fn manager(
    yang_path: String,
    features: &[String],
    config_file: Option<String>,
) -> anyhow::Result<ConfigManager> {
    let (rib_tx, _rib_rx) = mpsc::unbounded_channel();
    let (rib_inbound_tx, _rib_inbound_rx) = mpsc::unbounded_channel();
    let (policy_tx, _policy_rx) = mpsc::unbounded_channel();
    ConfigManager::new(
        yang_path,
        features.to_vec(),
        // Never read or written here; a path that cannot exist keeps a
        // mistake from ever saving over anything. Not `/dev/null`: a save
        // renames a new file over its path, which root may do there.
        Some(config_file.unwrap_or_else(|| "/dev/null/zebra-rs.conf".to_string())),
        rib_tx,
        rib_inbound_tx,
        policy_tx,
        Default::default(),
    )
}

/// Whether `--yang-path` as it was given, empty when it was not, is a
/// directory. The daemon goes on to the installed schema when it is not;
/// here that would be an answer about another schema than the one asked
/// about.
pub fn yang_path_given(given: &str) -> anyhow::Result<()> {
    if !given.is_empty() && !std::path::Path::new(given).is_dir() {
        anyhow::bail!("--yang-path {given}: no such directory");
    }
    Ok(())
}

/// A [`manager`] whose schema is the one asked for. What the daemon would
/// log of the schema is said on standard error, as there is no log here,
/// and a `--feature` that is not in it is an error.
fn schema_manager(yang_path: String, features: &[String]) -> anyhow::Result<ConfigManager> {
    let cm = manager(yang_path, features, None)?;
    let (absent, warnings): (Vec<_>, Vec<_>) = cm.schema_warnings.iter().partition(|w| w.absent);
    for warning in warnings {
        eprintln!("zebra-rs: warning: {}", warning.message);
    }
    if !absent.is_empty() {
        let absent: Vec<&str> = absent.iter().map(|w| w.message.as_str()).collect();
        anyhow::bail!(absent.join("\n"));
    }
    Ok(cm)
}

/// `--dump-schema`: the schema document on standard output.
pub fn dump_schema(yang_path: String, features: &[String]) -> i32 {
    let cm = match schema_manager(yang_path, features) {
        Ok(cm) => cm,
        Err(e) => {
            eprintln!("zebra-rs: {e:#}");
            return EXIT_ERROR;
        }
    };
    let Some(set) = cm.set_entry() else {
        eprintln!("zebra-rs: the schema has no `set` tree");
        return EXIT_ERROR;
    };
    let doc = schema_json(&set, features);
    let mut text = match serde_json::to_string_pretty(&doc) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("zebra-rs: {e}");
            return EXIT_ERROR;
        }
    };
    text.push('\n');
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Ok(()) => EXIT_VALID,
        Err(e) => {
            eprintln!("zebra-rs: {e}");
            EXIT_ERROR
        }
    }
}

/// The problems of the config document `text`, on the schema at
/// `yang_path` with `features` enabled.
pub fn check_text(
    yang_path: String,
    features: &[String],
    text: &str,
) -> anyhow::Result<Vec<CheckProblem>> {
    let cm = schema_manager(yang_path, features)?;
    Ok(cm.check_document(text))
}

/// `--check-config FILE`: check `file` (`-` for standard input) and say
/// what is wrong with it in `format`.
pub fn check_config(
    yang_path: String,
    features: &[String],
    file: &str,
    format: CheckFormat,
) -> i32 {
    let text = if file == "-" {
        std::io::read_to_string(std::io::stdin())
    } else {
        std::fs::read_to_string(file)
    };
    let text = match text {
        Ok(text) => text,
        Err(e) => {
            eprintln!("zebra-rs: {file}: {e}");
            return EXIT_ERROR;
        }
    };
    let problems = match check_text(yang_path, features, &text) {
        Ok(problems) => problems,
        Err(e) => {
            eprintln!("zebra-rs: {e:#}");
            return EXIT_ERROR;
        }
    };
    match format {
        CheckFormat::Text => {
            for p in &problems {
                match p.line {
                    Some(line) => eprintln!("{file}:{line}: {}", p.message),
                    None => eprintln!("{file}: {}", p.message),
                }
            }
        }
        CheckFormat::Json => {
            let doc = serde_json::json!({
                "file": file,
                "valid": problems.is_empty(),
                "problems": problems,
            });
            println!("{doc}");
        }
    }
    if problems.is_empty() {
        EXIT_VALID
    } else {
        EXIT_INVALID
    }
}

#[cfg(test)]
#[path = "tests/check_config.rs"]
mod check_config_tests;
