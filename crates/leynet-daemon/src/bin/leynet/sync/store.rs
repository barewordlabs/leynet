//! Keeps the list of files across restarts, as one line of JSON per change.
//! The last line about a file counts. The whole list is written again only
//! when most of its lines are out of date.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::disk::{self, DiskStamp, Safe};
use super::entry::{SyncEntry, validate_entry};
use super::find::verify_root_unchanged;
use super::index::{Index, MAX_ENTRIES, Update};
use crate::{Failure, Result};

pub const STATE_FILE: &str = ".leynet-sync.json";
const FORMAT: u32 = 2;
/// The first format was one JSON object with every file.
const MAX_V1: u64 = 64 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;
/// Lines that may be out of date in any list, so that a short one is not
/// written again all the time.
const SLACK: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, First>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct First {
    entry: SyncEntry,
    #[serde(default)]
    disk: Option<DiskStamp>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    path: String,
    entry: SyncEntry,
    #[serde(default)]
    disk: Option<DiskStamp>,
}
#[derive(Serialize)]
struct Line<'a> {
    path: &'a str,
    entry: &'a SyncEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<DiskStamp>,
}

pub struct Store {
    root: PathBuf,
    path: PathBuf,
    /// What this program wrote. Another length means that somebody else did.
    bytes: u64,
    lines: usize,
}

impl Store {
    /// Reads the list of a folder, or starts one.
    pub fn open(root: &Path) -> Result<(Self, Index)> {
        verify_root_unchanged(root)?;
        let mut store = Self {
            root: root.to_owned(),
            path: root.join(STATE_FILE),
            bytes: 0,
            lines: 0,
        };
        disk::check_plain_file(&store.path)?;
        let mut index = Index::default();
        let whole = match disk::open_nofollow_read(&store.path) {
            Ok(file) => store.read(file, &mut index)?,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        index.prune();
        if index.len() > MAX_ENTRIES {
            return Err("The list of synced files is too long.".into());
        }
        if !whole {
            store.rewrite(&index, &[])?;
        }
        Ok((store, index))
    }

    /// Returns false if the file should be written again: it is in the old
    /// format, or a crash left a line that is not complete.
    fn read(&mut self, file: File, index: &mut Index) -> Result<bool> {
        if !file.metadata()?.is_file() {
            return Err("The list of synced files is not a file.".into());
        }
        let mut input = BufReader::with_capacity(256 * 1024, file);
        let mut line = Vec::new();
        self.bytes = Read::by_ref(&mut input)
            .take(MAX_V1)
            .read_until(b'\n', &mut line)? as u64;
        let header: Header = serde_json::from_slice(&line)?;
        let add = |index: &mut Index, path: String, entry, disk| {
            if validate_entry(&path, &entry) {
                index.put(Update {
                    path,
                    entry,
                    disk,
                    fresh: false,
                    from: None,
                });
            }
        };
        match header.format_version {
            1 => {
                for (path, first) in header.entries {
                    add(index, path, first.entry, first.disk);
                }
                return Ok(false);
            }
            FORMAT => {}
            _ => {
                return Err(format!("A newer leynet wrote {STATE_FILE}.")
                    .as_str()
                    .into());
            }
        }
        let mut whole = true;
        loop {
            line.clear();
            let part = Read::by_ref(&mut input)
                .take(MAX_LINE)
                .read_until(b'\n', &mut line)?;
            if part == 0 {
                return Ok(whole);
            }
            self.bytes += part as u64;
            self.lines += 1;
            // After a power cut any line that was not confirmed can be
            // damaged. The others stand on their own.
            match serde_json::from_slice::<Saved>(&line) {
                Ok(saved) if line.ends_with(b"\n") => {
                    add(index, saved.path, saved.entry, saved.disk);
                }
                _ => whole = false,
            }
        }
    }

    /// Whether the folder still is where the list was. An unmounted drive
    /// leaves an empty folder behind: its files are not deleted, and no other
    /// device may delete them.
    pub fn check(&self) -> Result<()> {
        match self.path.symlink_metadata() {
            Ok(meta) if meta.is_file() => Ok(()),
            _ => Err(gone()),
        }
    }

    /// Saves the new states of some files before anyone hears of them.
    pub fn append(&mut self, index: &Index, updates: &[&Update], safe: Safe) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        verify_root_unchanged(&self.root)?;
        self.check()?;
        let most = 2 * index.len() + SLACK;
        if self.lines + updates.len() > most {
            return self.rewrite(index, updates);
        }
        let mut options = OpenOptions::new();
        options.append(true);
        disk::nofollow(&mut options);
        let mut file = options.open(&self.path)?;
        if file.metadata()?.len() != self.bytes {
            return self.rewrite(index, updates);
        }
        let mut text = Vec::with_capacity(updates.len() * 384);
        for update in updates {
            write_line(&mut text, &update.path, &update.entry, update.disk)?;
        }
        if let Err(e) = file
            .write_all(&text)
            .and_then(|()| disk::settle(&file, safe))
        {
            // A full disk may have taken a part.
            let _ = file.set_len(self.bytes);
            return Err(e.into());
        }
        self.bytes += text.len() as u64;
        self.lines += updates.len();
        Ok(())
    }

    fn rewrite(&mut self, index: &Index, updates: &[&Update]) -> Result<()> {
        let newer: BTreeMap<&str, &Update> =
            updates.iter().map(|u| (u.path.as_str(), *u)).collect();
        disk::check_plain_file(&self.path)?;
        let next = self.path.with_extension("next");
        disk::check_plain_file(&next)?;
        let mut lines = 0;
        let written = crate::home::replace_with(&self.path, |file| {
            let mut out = BufWriter::with_capacity(256 * 1024, file);
            writeln!(out, "{{\"format_version\":{FORMAT}}}")?;
            for (path, record) in index.iter() {
                if !newer.contains_key(&**path) {
                    write_line(&mut out, path, &record.entry, record.disk)?;
                    lines += 1;
                }
            }
            for (path, update) in &newer {
                write_line(&mut out, path, &update.entry, update.disk)?;
                lines += 1;
            }
            out.flush()
        });
        if written.is_err() {
            let _ = fs::remove_file(&next);
        }
        self.bytes = written?;
        self.lines = lines;
        Ok(())
    }
}

fn gone() -> Failure {
    Failure::Message(format!(
        "{STATE_FILE} is gone. Reconnect the drive, or restart leynet up if you removed it."
    ))
}

fn write_line(
    out: &mut impl Write,
    path: &str,
    entry: &SyncEntry,
    disk: Option<DiskStamp>,
) -> std::io::Result<()> {
    serde_json::to_writer(&mut *out, &Line { path, entry, disk })?;
    out.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::super::entry::tests::{A, B, gone, live};
    use super::super::find::init_sync_root;
    use super::super::index::tests::update;
    use super::super::index::{MAX_FILES, MAX_TOMBSTONES};
    use super::*;

    fn open(dir: &tempfile::TempDir) -> Result<(Store, Index)> {
        Store::open(&init_sync_root(dir.path())?)
    }
    fn save(store: &mut Store, index: &mut Index, updates: Vec<Update>) -> Result<()> {
        store.append(index, &updates.iter().collect::<Vec<_>>(), Safe::InOrder)?;
        updates.into_iter().for_each(|u| index.put(u));
        Ok(())
    }
    fn list(index: &Index) -> Vec<(String, SyncEntry, Option<DiskStamp>)> {
        let all = index.iter();
        all.map(|(p, r)| (p.to_string(), r.entry.clone(), r.disk))
            .collect()
    }
    fn size(dir: &tempfile::TempDir) -> Result<u64> {
        Ok(fs::metadata(dir.path().join(STATE_FILE))?.len())
    }

    #[test]
    fn a_change_costs_one_line_and_survives_a_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut store, mut index) = open(&dir)?;
        let many = |n: u64| -> Vec<Update> {
            let entry = |i: u64| live(b"x", n, A, &[(A, i % 9 + n)]);
            (0..5000)
                .map(|i| update(&format!("folder/f{i}"), entry(i)))
                .collect()
        };
        save(&mut store, &mut index, many(1))?;
        let full = size(&dir)?;
        let mut one = update("folder/f1", gone(b"x", 5, B, &[(A, 2), (B, 1)]));
        one.disk = Some(DiskStamp::default());
        save(&mut store, &mut index, vec![one])?;
        assert!(size(&dir)? - full < 500);
        assert_eq!(list(&open(&dir)?.1), list(&index));

        // Changes to the same files do not make it grow without end.
        for n in 2..12 {
            save(&mut store, &mut index, many(n))?;
            assert!(size(&dir)? < 3 * full);
        }
        let (mut store, mut index) = open(&dir)?;
        assert_eq!((index.len(), index.live()), (5000, 5000));
        save(&mut store, &mut index, many(12))?;
        assert_eq!(list(&open(&dir)?.1), list(&index));
        Ok(())
    }

    #[test]
    fn a_damaged_line_costs_only_that_line() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        let entry = |data: &[u8]| live(data, 1, A, &[(A, 1)]);
        let (mut store, mut index) = open(&dir)?;
        for name in ["a", "b", "c"] {
            let one = vec![update(name, entry(name.as_bytes()))];
            save(&mut store, &mut index, one)?;
        }
        let whole = fs::read(&path)?;
        let third = whole.len() - (whole.len() - 21) / 3;
        // A crash can stop a write after any byte.
        for end in third..whole.len() {
            fs::write(&path, &whole[..end])?;
            let (mut store, mut index) = open(&dir)?;
            assert_eq!(index.len(), 2, "{end}");
            save(&mut store, &mut index, vec![update("d", entry(b"d"))])?;
            assert_eq!(list(&open(&dir)?.1), list(&index));
        }
        // A power cut can also leave a gap before later lines, and somebody
        // can write nonsense.
        for junk in [
            "\0\0\0\0\n",
            "{}\n",
            "\n",
            &format!("{}\n", "x".repeat(200_000)),
        ] {
            let mut text = whole[..third].to_vec();
            text.extend_from_slice(junk.as_bytes());
            text.extend_from_slice(&whole[third..]);
            fs::write(&path, &text)?;
            assert_eq!(list(&open(&dir)?.1), list(&index), "{junk:.9}");
            assert!(size(&dir)? < 2 * whole.len() as u64, "cleaned up");
        }
        let outside = String::from_utf8_lossy(&whole).replace("\"b\"", "\"../b\"");
        fs::write(&path, outside)?;
        assert_eq!(open(&dir)?.1.len(), 2);
        fs::write(&path, "{\"format_version\":3}\n")?;
        assert!(open(&dir).is_err());
        assert_eq!(fs::read(&path)?, b"{\"format_version\":3}\n");
        Ok(())
    }

    #[test]
    fn the_first_format_is_still_read() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let entry = live(b"x", 7, A, &[(A, 3), (B, 1)]);
        let json = serde_json::to_string(&entry)?;
        let disk = r#"{"size":1,"mtime_secs":2,"mtime_nanos":3}"#;
        let old = format!(
            r#"{{"format_version":1,"entries":{{"a/b.txt":{{"entry":{json},"disk":{disk}}},"c":{{"entry":{json}}}}}}}"#
        );
        fs::write(dir.path().join(STATE_FILE), old)?;
        for _ in 0..2 {
            let (_, index) = open(&dir)?;
            assert_eq!(index.len(), 2);
            let record = index.get("a/b.txt").ok_or("missing")?;
            assert_eq!(record.entry, entry);
            assert_eq!(record.disk, Some(serde_json::from_str(disk)?));
        }
        Ok(())
    }

    #[test]
    fn an_unmounted_folder_never_gets_a_new_list() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        let (mut store, mut index) = open(&dir)?;
        let one = |name: &str| vec![update(name, live(b"x", 1, A, &[(A, 1)]))];
        save(&mut store, &mut index, one("a"))?;
        let saved = fs::read(&path)?;
        fs::remove_file(&path)?;
        assert!(save(&mut store, &mut index, one("b")).is_err());
        assert!(!path.exists() && index.len() == 1);
        // Somebody else's list is replaced, not continued.
        fs::write(&path, b"{\"format_version\":2}\n")?;
        save(&mut store, &mut index, one("c"))?;
        assert_eq!(list(&open(&dir)?.1), list(&index));
        fs::write(&path, saved)?;
        assert_eq!(open(&dir)?.1.len(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_list_is_private_and_never_a_link() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        let (mut store, mut index) = open(&dir)?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let target = dir.path().join("mine");
        fs::write(&target, b"mine")?;
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(&target, &path)?;
        let one = vec![update("a", live(b"x", 1, A, &[(A, 1)]))];
        assert!(save(&mut store, &mut index, one).is_err());
        assert!(open(&dir).is_err());
        assert_eq!(fs::read(&target)?, b"mine");
        Ok(())
    }

    #[test]
    fn the_longest_list_survives_a_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut store, mut index) = open(&dir)?;
        let deep = "d".repeat(28);
        let deep = [deep.as_str(); 8].join("/");
        let name = |kind: &str, i: usize| format!("{deep}/{kind}{i}{}", "n".repeat(180));
        let live = live(b"x", 1, A, &[(A, 1)]);
        let gone = gone(b"x", 1, A, &[(A, 2)]);
        let some = (0..MAX_TOMBSTONES).map(|i| update(&name("gone", i), gone.clone()));
        save(&mut store, &mut index, some.collect())?;
        let some = (0..MAX_FILES).map(|i| update(&name("live", i), live.clone()));
        save(&mut store, &mut index, some.collect())?;
        assert_eq!(index.len(), MAX_ENTRIES);
        let (_, again) = open(&dir)?;
        assert!(again.iter().eq(index.iter()) || list(&again) == list(&index));
        Ok(())
    }
}
