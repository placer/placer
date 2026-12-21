//! placer sources are untrusted, low-privileged subcommands that interact
//! with the network to obtain updated file packs, which they deliver to
//! the placer process over pipes (i.e. stdout). All packs are encrypted
//! and digitally signed to ensure authenticity.

use placer_pack::MAX_PACK_SIZE;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use users::{Groups, Users, UsersCache};

use super::PLACER_PATH;
use crate::config::SourceConfig;
use crate::error::Error;

/// All placer source executable names start with this prefix
pub const PLACER_SOURCE_PREFIX: &str = "placer-source-";

/// Greetings from sources start with this string
pub const GREETING_PREFIX: &str = "OK ";

/// Maximum length of a source greeting or frame header, including its newline.
const MAX_LINE_LENGTH: u64 = 8192;

/// Source wraps an untrusted, low-privilege subprocess which fetches data
/// from the network.
pub struct Source {
    /// Name of this source (with "placer-source-" prefix)
    pub name: String,

    /// Greeting returned on initial handshake
    pub greeting: String,

    /// Child process, retained so it can be terminated and reaped on exit.
    child: Child,

    /// Unbuffered writer to child's STDIN
    stdin: ChildStdin,

    /// A buffered reader for consuming STDOUT
    stdout: BufReader<ChildStdout>,

    /// Mapping of resource URIs to their pack names
    resources: BTreeMap<String, String>,
}

impl Source {
    /// Resolve the configured source account without starting a child process.
    pub fn validate(config: &SourceConfig, users_cache: &UsersCache) -> Result<(), Error> {
        users_cache
            .get_user_by_name(&config.user)
            .ok_or_else(|| err!(Config, "invalid user: {}", &config.user))?;
        users_cache
            .get_group_by_name(&config.group)
            .ok_or_else(|| err!(Config, "invalid group: {}", &config.group))?;
        Ok(())
    }

    /// Spawn the source subcommand and request the packs from the source config
    pub fn new(
        source_name: &str,
        config: &SourceConfig,
        users_cache: &mut UsersCache,
    ) -> Result<Self, Error> {
        let user = users_cache
            .get_user_by_name(&config.user)
            .ok_or_else(|| err!(Config, "invalid user: {}", &config.user))?;

        let group = users_cache
            .get_group_by_name(&config.group)
            .ok_or_else(|| err!(Config, "invalid group: {}", &config.group))?;

        // Create a reverse mapping of URLs back to their pack names
        let mut resources = BTreeMap::new();

        for (label, resource) in &config.packs {
            if let Some(other) = resources.insert(resource.clone(), label.clone()) {
                fail!(
                    Config,
                    "packs \"{}\" and \"{}\" have duplicate URL: {}",
                    label,
                    other,
                    resource
                );
            }
        }

        // Source command MUST be in the same directory as the placer executable
        let source_cmd_path = PLACER_PATH
            .parent()
            .unwrap()
            .join(format!("{}{}", PLACER_SOURCE_PREFIX, source_name));

        if !source_cmd_path.exists() {
            fail!(
                Config,
                "[{}] can't find source executable: {}",
                source_name,
                source_cmd_path.to_string_lossy()
            );
        }

        // Change the child's user and group before it executes the source worker.
        let mut source_child = Command::new(&source_cmd_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .uid(user.uid())
            .gid(group.gid())
            .spawn()
            .map_err(|e| {
                err!(
                    Source,
                    "[{}] couldn't start {} ({})",
                    source_name,
                    source_cmd_path.to_string_lossy(),
                    e
                )
            })?;

        let stdin = source_child.stdin.take().expect("piped child stdin");
        let stdout = BufReader::new(source_child.stdout.take().expect("piped child stdout"));

        let mut result = Self {
            name: source_name.to_owned(),
            greeting: String::new(),
            child: source_child,
            stdin,
            stdout,
            resources,
        };

        result.greeting = read_greeting(&mut result.stdout)?;

        // Issue the request to fetch the configured pack resources
        result.request_resources(config.packs.values())?;

        Ok(result)
    }

    /// Read the next file the source has fetched, blocking until it's available
    pub fn next_file(&mut self) -> Result<(String, Vec<u8>), Error> {
        read_frame(&mut self.stdout, &self.name, &self.resources)
    }

    /// Send the source command (via STDIN) the list of resource URLs to fetch.
    fn request_resources<'a, I>(&mut self, resources: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = &'a String>,
    {
        for resource in resources {
            writeln!(&mut self.stdin, "{}", resource)?;
        }

        // A blank line terminates the request list while the pipe remains open.
        writeln!(&mut self.stdin)?;
        self.stdin.flush()?;
        Ok(())
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read a complete bounded frame from the source's existing pipe protocol.
fn read_frame(
    reader: &mut impl BufRead,
    source_name: &str,
    resources: &BTreeMap<String, String>,
) -> Result<(String, Vec<u8>), Error> {
    let line = read_line(reader)?;

    let line_parts: Vec<&str> = line.split_whitespace().collect();

    if line_parts.len() != 2 {
        fail!(Source, "[{}] bad pack header: {:?}", source_name, line);
    }

    let length: u32 = line_parts[0]
        .parse()
        .map_err(|e| err!(Source, "[{}] bad length in pack header: {}", source_name, e))?;

    let resource = line_parts[1];

    if length > MAX_PACK_SIZE as u32 {
        fail!(
            Source,
            "[{}] Resource too large ({} bytes): {}",
            source_name,
            length,
            resource
        );
    }

    let pack_label = resources.get(resource).ok_or_else(|| {
        err!(
            Source,
            "[{}] I never asked for this: {}",
            source_name,
            resource
        )
    })?;

    let mut pack_data = vec![0u8; length as usize];
    reader.read_exact(&mut pack_data)?;

    let mut marker = [0];
    reader.read_exact(&mut marker)?;
    if marker[0] != b'\n' {
        fail!(Source, "[{}] bad EOF marker", source_name);
    }

    Ok((pack_label.clone(), pack_data))
}

/// Read the greeting from the source
fn read_greeting(stdout: &mut impl BufRead) -> Result<String, Error> {
    let mut greeting = read_line(stdout)?;

    // All greetings need to start with OK
    if !greeting.starts_with(GREETING_PREFIX) {
        fail!(Source, "bad greeting: {:?}", greeting)
    }

    // Remove leading prefix and trailing newline
    greeting = greeting.split_off(GREETING_PREFIX.len());
    let greeting_len = greeting.trim_end().len();
    greeting.truncate(greeting_len);

    Ok(greeting)
}

/// Limit line allocation and require the delimiter before parsing a record.
fn read_line(reader: &mut impl BufRead) -> Result<String, Error> {
    let mut line = String::new();
    reader.take(MAX_LINE_LENGTH + 1).read_line(&mut line)?;
    ensure!(
        line.len() <= MAX_LINE_LENGTH as usize && line.ends_with('\n'),
        Source,
        "source line is too long, incomplete, or the source has exited"
    );
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::{MAX_LINE_LENGTH, read_frame, read_greeting};
    use std::collections::BTreeMap;
    use std::io::Cursor;

    #[test]
    fn binary_frames_remain_separate() {
        let resources = BTreeMap::from([("https://example.test/a".to_owned(), "base".to_owned())]);
        let mut input =
            Cursor::new(b"3 https://example.test/a\na\0b\n1 https://example.test/a\nz\n");
        assert_eq!(
            read_frame(&mut input, "http", &resources).unwrap(),
            ("base".to_owned(), b"a\0b".to_vec())
        );
        assert_eq!(read_frame(&mut input, "http", &resources).unwrap().1, b"z");
    }

    #[test]
    fn incomplete_and_oversized_records_return_errors() {
        let resources = BTreeMap::from([("url".to_owned(), "base".to_owned())]);
        for input in [
            b"3 url\nab".as_slice(),
            b"1 url\na!",
            b"1048577 url\n",
            b"1 unknown\n",
        ] {
            assert!(read_frame(&mut Cursor::new(input), "http", &resources).is_err());
        }
        let oversized = vec![b'x'; MAX_LINE_LENGTH as usize + 1];
        assert!(read_greeting(&mut Cursor::new(oversized)).is_err());
        assert!(read_greeting(&mut Cursor::new(b"OK incomplete")).is_err());
        assert_eq!(
            read_greeting(&mut Cursor::new(b"OK ready\n")).unwrap(),
            "ready"
        );
    }
}
