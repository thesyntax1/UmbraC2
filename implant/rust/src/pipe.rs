//! The named-pipe channel of the peer link.
//!
//! A pivot has two halves: the listener (the server's, or a peer beacon's TCP
//! port) and the client (the beacon that is *behind* the pivot and dials it).
//! On Windows a client does not have to dial TCP: a named pipe is a stream
//! that lives in the object namespace of the host, and only a process on the
//! host can open it.  That makes a pipe the quiet half of a pivot -- no port
//! appears in a scan of the host, and the firewall has no rule to look at,
//! because nothing crossed a network boundary.
//!
//! This module is the client.  It opens `\\.\pipe\<name>`, hands the resulting
//! handle to the same `Read + Write` code the TCP peer link uses, and the peer
//! handshake, the session keys and the frames above it are unchanged: a pipe
//! link and a TCP link are the same link over a different stream.
//!
//! On the other systems the pipe is a lie the caller is told about: a target
//! that is not Windows has no `\\.\pipe\` to open, and pretending otherwise
//! would produce a pivot that reports success and carries nothing.

use std::io::{self, Read, Write};
use std::time::Duration;

/// The prefix every Windows named pipe lives under.
pub const PIPE_PREFIX: &str = r"\\.\pipe\";

/// The longest name a pipe is allowed to have.
///
/// `MAX_PATH` is 260 on Windows and the prefix takes nine of it; a name past
/// this bound is one `CreateFileW` refuses, so the limit is checked here where
/// the error can say which name and why.
pub const MAX_PIPE_NAME: usize = 200;

/// Turn an operator's name into a full pipe path.
///
/// `umbra-1`, `\\.\pipe\umbra-1` and `\\?\pipe\umbra-1` are the same pipe; the
/// third form is what a caller who read Microsoft's documentation writes, and
/// refusing it would be refusing a correct name.
pub fn pipe_path(name: &str) -> Result<String, String> {
    let clean = name.trim();
    if clean.is_empty() {
        return Err("the named pipe needs a name".to_string());
    }
    // a bare name is the common case: it gets the prefix, and the operator does
    // not have to remember that a pipe path is a UNC path
    let path = if let Some(rest) = clean.strip_prefix(r"\\.\pipe\") {
        format!("{PIPE_PREFIX}{rest}")
    } else if let Some(rest) = clean.strip_prefix(r"\\?\pipe\") {
        format!("{PIPE_PREFIX}{rest}")
    } else if let Some(rest) = clean.strip_prefix(r"\\") {
        // any other UNC path is not a pipe this channel can open: a beacon
        // that "opened" `\\server\share` would be reading a file, not talking
        // to a peer
        if rest.is_empty() {
            return Err(format!("{clean:?} is not a pipe name"));
        }
        return Err(format!(
            "{clean:?} is a UNC path, not a named pipe: a pipe starts with {PIPE_PREFIX}"
        ));
    } else {
        // a relative name may carry its own separators; they would make a
        // nested path that the object manager does not accept inside one pipe
        if clean.contains('/') || clean.contains('\\') {
            return Err(format!(
                "{clean:?} is not a pipe name: it carries a path separator"
            ));
        }
        format!("{PIPE_PREFIX}{clean}")
    };
    if path.len() > PIPE_PREFIX.len() + MAX_PIPE_NAME {
        return Err(format!(
            "the pipe name is {} bytes, and the limit is {MAX_PIPE_NAME}",
            path.len() - PIPE_PREFIX.len()
        ));
    }
    Ok(path)
}

/// The error a non-Windows target reports.
pub const UNSUPPORTED: &str = "a named pipe exists only on Windows";

/// A stream a peer link can run on.
///
/// It is spelled out rather than using `TcpStream` because a pipe is not one.
/// Everything above this line -- the peer hello, the session, the frames -- is
/// generic over it already, which is the whole argument for a pipe in the
/// first place: the transport is a stream, and what the stream is does not
/// reach the protocol.
///
/// The deadline methods are the one thing the protocol above genuinely needs
/// from the operating system: a link that never times out is a thread that
/// never comes back.  A pipe has no `SO_RCVTIMEO`, so its implementation is a
/// no-op and the peer link's own polling covers it -- what matters is that the
/// caller can *ask*, so the code above is written once.
pub trait ReadWrite: Read + Write + Send {
    /// Bound a blocking read, when the stream supports it.
    fn set_read_deadline(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    /// Bound a blocking write, when the stream supports it.
    fn set_write_deadline(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// A pipe handle has no `SO_RCVTIMEO`: the defaults of the trait are what it
/// gets, and the peer link's polling is what bounds it.
impl ReadWrite for std::fs::File {}

impl ReadWrite for std::net::TcpStream {
    fn set_read_deadline(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }
    fn set_write_deadline(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

/// Apply the peer link's deadline to a stream, ignoring what cannot be set.
///
/// The ignoring is deliberate and is in one place: a stream that cannot be
/// bounded is still a usable stream, and the peer link sleeps between reads.
/// What is *not* acceptable is each call site deciding that for itself.
pub fn arm_deadlines<S: ReadWrite>(stream: &S, timeout: Duration) -> bool {
    let read = stream.set_read_deadline(Some(timeout)).is_ok();
    let write = stream.set_write_deadline(Some(timeout)).is_ok();
    read && write
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod platform {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    /// A connected pipe is a file in the object namespace, so it is opened
    /// like one.
    ///
    /// The share mode matters: two views of one pipe are how the operator
    /// side connects when the beacon is the listener, and a handle opened
    /// exclusively would refuse the second view of a pipe that is meant to be
    /// shared.
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;

    /// The stream a pipe pivot runs on.
    ///
    /// A `File` over a `\\.\pipe\…` handle already reads and writes, and it
    /// is `Send`, so it satisfies `ReadWrite` through the empty impl below.
    /// What it does not have is a receive timeout; the trait's default is a
    /// no-op for exactly that reason, and the peer link's own polling is what
    /// bounds a read.
    pub type PipeStream = std::fs::File;

    /// Open a pipe for the peer link.
    ///
    /// The path is already a full `\\.\pipe\…` path; `pipe_path` is what makes
    /// it one, and it is called from here so a caller cannot open a pipe by
    /// handing this function a bare name.
    pub fn open(name: &str) -> Result<PipeStream, String> {
        let path = super::pipe_path(name)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(FILE_SHARE_READ_WRITE)
            .open(Path::new(&path))
            .map_err(|e| format!("open {path}: {e}"))?;
        Ok(file)
    }

    /// An open pipe's name, for the line the operator reads.
    pub fn describe(name: &str) -> Result<String, String> {
        Ok(format!("{} (named pipe)", super::pipe_path(name)?))
    }
}

#[cfg(not(windows))]
mod platform {
    /// The type a caller on a system without pipes would have got.
    pub type PipeStream = std::fs::File;

    pub fn open(_name: &str) -> Result<PipeStream, String> {
        Err(super::UNSUPPORTED.to_string())
    }

    pub fn describe(name: &str) -> Result<String, String> {
        Ok(format!(
            "{} (named pipe, not available here)",
            super::pipe_path(name)?
        ))
    }
}

pub use platform::{describe, open, PipeStream};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_gets_the_prefix() {
        assert_eq!(pipe_path("umbra-1").unwrap(), r"\\.\pipe\umbra-1");
    }

    #[test]
    fn all_three_ways_of_writing_a_pipe_are_the_same_pipe() {
        for name in ["umbra-1", r"\\.\pipe\umbra-1", r"\\?\pipe\umbra-1"] {
            assert_eq!(pipe_path(name).unwrap(), r"\\.\pipe\umbra-1", "{name}");
        }
    }

    #[test]
    fn an_empty_name_is_refused() {
        assert!(pipe_path("   ").is_err());
    }

    #[test]
    fn a_unc_share_is_not_a_pipe() {
        // `\\server\share` is a file share: opening it would read a file
        // instead of talking to a peer, and the error has to say so
        let error = pipe_path(r"\\server\share\thing").unwrap_err();
        assert!(error.contains("UNC path"), "{error}");
    }

    #[test]
    fn a_name_with_a_separator_is_refused() {
        assert!(pipe_path("a/b").is_err());
        assert!(pipe_path(r"a\b").is_err());
    }

    #[test]
    fn a_name_past_the_limit_is_refused_by_a_message_that_says_the_limit() {
        let long = "a".repeat(MAX_PIPE_NAME + 1);
        let error = pipe_path(&long).unwrap_err();
        assert!(error.contains(&MAX_PIPE_NAME.to_string()), "{error}");
    }

    #[test]
    fn the_limit_itself_is_accepted() {
        let longest = "a".repeat(MAX_PIPE_NAME);
        assert!(pipe_path(&longest).is_ok());
    }

    #[test]
    fn on_a_target_without_pipes_the_error_says_why() {
        // This is a Unix test process, so the non-Windows arm is the one that
        // runs -- and the point of the test is that the arm exists and
        // explains itself instead of failing with a system error number.
        if cfg!(windows) {
            return;
        }
        assert_eq!(open("umbra-1").unwrap_err(), UNSUPPORTED);
    }

    #[test]
    fn the_description_names_the_path_it_opened() {
        let said = describe("umbra-1").unwrap();
        assert!(said.contains(r"\\.\pipe\umbra-1"), "{said}");
        assert!(said.contains("named pipe"), "{said}");
    }

    /// A stream that can do nothing, for the trait's default methods.
    struct NullStream;

    impl std::io::Read for NullStream {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl std::io::Write for NullStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl ReadWrite for NullStream {}

    #[test]
    fn a_stream_without_deadlines_is_armed_by_the_default() {
        // A pipe cannot be given a receive timeout, so the trait's default is
        // what it gets -- and the default has to *succeed*, or the peer link
        // would treat "this stream cannot be bounded" as "this stream is
        // broken".  The test uses a stream that is not a socket at all: that
        // is the case a pipe is.
        let stream = NullStream;
        assert!(arm_deadlines(&stream, Duration::from_secs(5)));
    }
}
