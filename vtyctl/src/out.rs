//! Standard output that takes a closed pipe for what it is.
//!
//! `print!` panics when the write fails, and the usual way for it to
//! fail is the reader having gone: `vtyctl show -j 'show ip route' |
//! less` left with `q`, or `| head -1`. Short output never showed it,
//! since it fits in the pipe's buffer whoever reads it; a long JSON
//! document did, with a panic message and a backtrace hint.
//!
//! A reader that has what it wanted is not an error. The process ends
//! quietly with the status a shell reports for a command killed by
//! SIGPIPE, 141, which is what `cat` gives in the same place.
//!
//! The signal is not simply set back to its default: vtyctl also writes
//! to the daemon's socket, and with SIGPIPE at its default a daemon that
//! goes away mid-request would kill vtyctl without a word instead of
//! being reported.

use std::io::{ErrorKind, Write};

/// The status of a process ended by SIGPIPE, as a shell reports it.
const SIGPIPE_STATUS: i32 = 128 + 13;

/// Write `text` to standard output and flush it.
pub fn write(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(err) = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if err.kind() == ErrorKind::BrokenPipe {
            std::process::exit(SIGPIPE_STATUS);
        }
        eprintln!("vtyctl: can't write to standard output: {err}");
        std::process::exit(1);
    }
}

/// `print!` to standard output, through [`write`].
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::out::write(&format!($($arg)*))
    };
}

/// `println!` to standard output, through [`write`].
#[macro_export]
macro_rules! outln {
    () => {
        $crate::out::write("\n")
    };
    ($($arg:tt)*) => {
        $crate::out::write(&format!("{}\n", format_args!($($arg)*)))
    };
}
