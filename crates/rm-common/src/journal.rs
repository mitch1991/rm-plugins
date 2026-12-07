//! Append-only journal of network changes (DESIGN §8). Each change is recorded *before* it is applied, so teardown
//! can undo exactly what was done, also after a daemon crash. The entry type belongs to the daemon; undo steps
//! must tolerate "already gone", because a crash during teardown replays the whole journal.
//!
//! Format: one JSON entry per line.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Another process (a second daemon instance) has the journal open.
    Locked,
    /// An earlier failed write could not be rolled back, so the file may end in a partial line.
    Poisoned,
    /// The entry could not be encoded; nothing was written.
    Serialize(serde_json::Error),
    /// A complete line (1-based) that is not a valid entry: the journal was edited or the format changed.
    Corrupt {
        line: usize,
        source: serde_json::Error,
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
            Error::Locked => write!(f, "state journal: in use by another process"),
            Error::Poisoned => write!(
                f,
                "state journal: an earlier write failed and could not be rolled back"
            ),
            Error::Serialize(e) => write!(f, "state journal: cannot encode entry: {e}"),
            Error::Corrupt { line, .. } => {
                write!(f, "state journal: line {line} is not a valid entry")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Serialize(e) | Error::Corrupt { source: e, .. } => Some(e),
            Error::Locked | Error::Poisoned => None,
        }
    }
}

/// The open journal. It holds an exclusive lock on the file for its whole lifetime.
pub struct Journal {
    file: File,
    poisoned: bool,
}

impl Journal {
    /// Opens the journal for appending, creating it if needed. The parent directory belongs to the journal: it
    /// and the file are set to `0700`/`0600` even if they already existed, since creation modes are reduced by
    /// the umask and an existing path keeps its mode. Existing entries are kept, so a restarted daemon still
    /// undoes what the crashed one did.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(dir) = path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        // Before touching the content: a second instance must not cut a line the first one is writing.
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Locked,
            TryLockError::Error(e) => Error::Io(e),
        })?;
        // Cut a record torn by a crash, or the next entry would be glued onto it and corrupt both.
        let data = fs::read(path)?;
        if data.last().is_some_and(|&b| b != b'\n') {
            let keep = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            file.set_len(keep as u64)?;
        }
        Ok(Journal {
            file,
            poisoned: false,
        })
    }

    /// Appends one entry and syncs it to disk. Apply the change only after this returns `Ok`.
    pub fn record<T: Serialize>(&mut self, entry: &T) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let mut line = serde_json::to_vec(entry).map_err(Error::Serialize)?;
        line.push(b'\n');
        let len = self.file.metadata()?.len();
        if let Err(e) = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
        {
            // A partial line (ENOSPC on the /run tmpfs) would be glued to the next record and make the whole
            // journal unreadable, so cut it. If even that fails, refuse further records.
            if self.file.set_len(len).is_err() {
                self.poisoned = true;
            }
            return Err(e.into());
        }
        Ok(())
    }

    /// [`read_for_undo`] through this handle, so the entries undone are those of the journal that is then cleared.
    pub fn read_for_undo<T: DeserializeOwned>(&mut self) -> Result<Vec<T>, Error> {
        // Appends always go to the end, so moving the read position does not affect `record`.
        let mut data = Vec::new();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_to_end(&mut data)?;
        parse(&data)
    }

    /// Empties the journal once every entry has been undone. It truncates through this handle rather than
    /// unlinking the path, so later records go to the file `read_for_undo` reads, and the lock stays valid.
    pub fn clear(&mut self) -> Result<(), Error> {
        self.file.set_len(0)?;
        self.file.sync_all()?;
        self.poisoned = false;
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
    parse(&data)
}

fn parse<T: DeserializeOwned>(data: &[u8]) -> Result<Vec<T>, Error> {
    let complete = match data.iter().rposition(|&b| b == b'\n') {
        Some(end) => &data[..end],
        None => return Ok(Vec::new()),
    };
    let mut entries = complete
        .split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_slice(line).map_err(|source| Error::Corrupt {
                line: i + 1,
                source,
            })
        })
        .collect::<Result<Vec<T>, Error>>()?;
    entries.reverse();
    Ok(entries)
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
        let mut j = Journal::open(&path).unwrap();
        j.record(&Change::Dns { ifindex: 5 }).unwrap();
        let want = vec![
            Change::Dns { ifindex: 5 },
            route("128.0.0.0/1"),
            route("0.0.0.0/1"),
        ];
        assert_eq!(read_for_undo::<Change>(&path).unwrap(), want);
        assert_eq!(j.read_for_undo::<Change>().unwrap(), want);
        // Reading moved the handle's position; the next record must still be appended.
        j.record(&route("::/1")).unwrap();
        assert_eq!(j.read_for_undo::<Change>().unwrap()[0], route("::/1"));
    }

    #[test]
    fn locks_fixes_modes_and_clears_through_the_handle() {
        let tmp = TempDir::new("journal-lock");
        let dir = tmp.0.join("run");
        let path = dir.join("journal");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();

        let mut j = Journal::open(&path).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(matches!(Journal::open(&path), Err(Error::Locked)));

        j.record(&route("0.0.0.0/1")).unwrap();
        j.clear().unwrap();
        assert!(read_for_undo::<Change>(&path).unwrap().is_empty());
        // Records after a clear are still visible to the reader.
        j.record(&route("::/1")).unwrap();
        assert_eq!(read_for_undo::<Change>(&path).unwrap(), vec![route("::/1")]);
        drop(j);
        Journal::open(&path).unwrap();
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
        assert!(matches!(e, Error::Corrupt { line: 2, .. }), "{e:?}");
        assert!(std::error::Error::source(&e).is_some());
        assert_eq!(e.to_string(), "state journal: line 2 is not a valid entry");
    }
}
