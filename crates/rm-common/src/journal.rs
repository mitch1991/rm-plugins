//! Append-only journal of network changes (DESIGN §8). Each change is recorded *before* it is applied, so teardown
//! can undo exactly what was done, also after a daemon crash. The entry type belongs to the daemon; undo steps
//! must tolerate "already gone", because a crash during teardown replays the whole journal.
//!
//! Format: one JSON entry per line.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// A complete line (1-based) that is not a valid entry: the journal was edited or the format changed.
    Corrupt {
        line: usize,
    },
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "state journal: {e}"),
            Error::Corrupt { line } => write!(f, "state journal: line {line} is not a valid entry"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Corrupt { .. } => None,
        }
    }
}

pub struct Journal {
    file: File,
}

impl Journal {
    /// Opens the journal for appending, creating it (`0600`, parent directory `0700`) if needed. Existing entries
    /// are kept, so a restarted daemon still undoes what the crashed one did.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(dir) = path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        // Cut a record torn by a crash, or the next entry would be glued onto it and corrupt both.
        let data = fs::read(path)?;
        if data.last().is_some_and(|&b| b != b'\n') {
            let keep = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            file.set_len(keep as u64)?;
        }
        Ok(Journal { file })
    }

    /// Appends one entry and syncs it to disk. Apply the change only after this returns `Ok`.
    pub fn record<T: Serialize>(&mut self, entry: &T) -> Result<(), Error> {
        let mut line = serde_json::to_vec(entry).map_err(io::Error::from)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// Entries newest first, the order in which to undo them. A missing journal has no entries. A final line without
/// a newline is a record cut short by a crash; its change was never applied, so it is skipped.
pub fn read_for_undo<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, Error> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let complete = match data.iter().rposition(|&b| b == b'\n') {
        Some(end) => &data[..end],
        None => return Ok(Vec::new()),
    };
    let mut entries = complete
        .split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, line)| serde_json::from_slice(line).map_err(|_| Error::Corrupt { line: i + 1 }))
        .collect::<Result<Vec<T>, Error>>()?;
    entries.reverse();
    Ok(entries)
}

/// Removes the journal once every entry has been undone. A missing journal is not an error.
pub fn clear(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;
    use serde::Deserialize;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    enum Change {
        Route { dst: String },
        Dns { ifindex: u32 },
    }

    fn route(dst: &str) -> Change {
        Change::Route { dst: dst.into() }
    }

    #[test]
    fn undo_order_is_newest_first_across_reopen() {
        let tmp = TempDir::new("journal-order");
        let path = tmp.0.join("run/journal");
        let mut j = Journal::open(&path).unwrap();
        j.record(&route("0.0.0.0/1")).unwrap();
        j.record(&route("128.0.0.0/1")).unwrap();
        drop(j);
        // A restarted daemon appends to what the previous one wrote.
        Journal::open(&path)
            .unwrap()
            .record(&Change::Dns { ifindex: 5 })
            .unwrap();
        assert_eq!(
            read_for_undo::<Change>(&path).unwrap(),
            vec![
                Change::Dns { ifindex: 5 },
                route("128.0.0.0/1"),
                route("0.0.0.0/1")
            ]
        );
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);

        clear(&path).unwrap();
        assert!(read_for_undo::<Change>(&path).unwrap().is_empty());
        clear(&path).unwrap();
    }

    #[test]
    fn torn_last_line_is_skipped_but_corruption_is_an_error() {
        let tmp = TempDir::new("journal-torn");
        let path = tmp.0.join("journal");
        fs::write(
            &path,
            "{\"Route\":{\"dst\":\"0.0.0.0/1\"}}\n{\"Route\":{\"d",
        )
        .unwrap();
        assert_eq!(
            read_for_undo::<Change>(&path).unwrap(),
            vec![route("0.0.0.0/1")]
        );
        // Reopening after the crash drops the torn record before appending.
        Journal::open(&path)
            .unwrap()
            .record(&Change::Dns { ifindex: 7 })
            .unwrap();
        assert_eq!(
            read_for_undo::<Change>(&path).unwrap(),
            vec![Change::Dns { ifindex: 7 }, route("0.0.0.0/1")]
        );
        fs::write(&path, "{\"Route\":{\"d").unwrap();
        assert!(read_for_undo::<Change>(&path).unwrap().is_empty());

        fs::write(
            &path,
            "{\"Dns\":{\"ifindex\":1}}\ngarbage\n{\"Dns\":{\"ifindex\":2}}\n",
        )
        .unwrap();
        let e = read_for_undo::<Change>(&path).unwrap_err();
        assert!(matches!(e, Error::Corrupt { line: 2 }), "{e:?}");
        assert_eq!(e.to_string(), "state journal: line 2 is not a valid entry");
    }
}
