//! Keeps the list of files across restarts, as one line of JSON per change.
//! The last line about a file counts. The whole list is written again only
//! when most of it is out of date.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::disk::{self, DiskStamp, Mark, Safe};
use super::entry::{Device, SyncEntry, validate_entry};
use super::find::verify_root_unchanged;
use super::index::{Index, MAX_ENTRIES, Update};
use crate::{Failure, Result};

pub const STATE_FILE: &str = ".leynet-sync.json";
const FORMAT: u32 = 2;
/// The first format was one JSON object with every file.
const MAX_V1: u64 = 64 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;
/// Bytes that may be out of date in any list, so that a short one is not
/// written again all the time.
const SLACK: usize = 512 * 1024;
/// What a usual line takes more than its entry could at most.
const LINE: usize = 48;
/// Longest time that writing the list may take. If its file changed later than
/// that, somebody has put another state of it there.
const SLOWEST_MS: u64 = 60_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format_version: u32,
    /// See [`Index::writer`].
    #[serde(default)]
    writers: Vec<Device>,
    /// The number of this file on its disk, which a copy does not have.
    #[serde(default)]
    file: u64,
    /// When this was written, by the clock of this device.
    #[serde(default)]
    at: u64,
    #[serde(default, skip_serializing)]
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
    /// Only the last of several lines has this.
    #[serde(default)]
    at: Option<u64>,
}
#[derive(Serialize)]
struct Line<'a> {
    path: &'a str,
    entry: &'a SyncEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<DiskStamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<u64>,
}

pub struct Store {
    root: PathBuf,
    path: PathBuf,
    /// The file as this program left it.
    mark: Mark,
    /// Its first line, which no other list has.
    header: Vec<u8>,
    /// The names in the file. The list gets a new one now and then.
    writers: Vec<Device>,
}

/// What is at the place of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    Ours,
    /// Nothing. An unmounted drive leaves an empty folder behind: its files are
    /// not deleted, and no other device may delete them.
    Gone,
    /// Another list, which describes other files. A drive can appear in a folder
    /// that was synced without it, or the reverse.
    Other,
}

impl Store {
    /// Reads the list of a folder, or starts one.
    pub fn open(root: &Path) -> Result<(Self, Index)> {
        verify_root_unchanged(root)?;
        let mut store = Self {
            root: root.to_owned(),
            path: root.join(STATE_FILE),
            mark: Mark::default(),
            header: Vec::new(),
            writers: Vec::new(),
        };
        disk::check_plain_file(&store.path)?;
        let mut index = Index::default();
        let continued = match disk::open_nofollow_read(&store.path) {
            Ok(file) => store.read(file, &mut index)?,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let pruned = index.prune();
        if index.len() > MAX_ENTRIES {
            return Err("The list of synced files is too long.".into());
        }
        if !continued {
            // Others may know of changes that this list has never heard of. The
            // next ones must not look like those.
            index.renew()?;
        }
        if !continued || pruned || store.mark.size() > most(&index) {
            store.rewrite(&index, &[])?;
        }
        Ok((store, index))
    }

    /// Returns false if this is not simply what the last run left: it is in the
    /// old format, a crash damaged a line, or it comes from a backup.
    fn read(&mut self, file: File, index: &mut Index) -> Result<bool> {
        if !file.metadata()?.is_file() {
            return Err("The list of synced files is not a file.".into());
        }
        let (mark, changed_ms) = disk::mark(&file)?;
        self.mark = mark;
        let mut input = BufReader::with_capacity(256 * 1024, file);
        let mut line = Vec::new();
        Read::by_ref(&mut input)
            .take(MAX_V1)
            .read_until(b'\n', &mut line)?;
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
        let known = !header.writers.is_empty() && header.file == mark.number();
        index.set_writers(header.writers.clone());
        self.writers = header.writers;
        self.header = std::mem::take(&mut line);
        let (mut whole, mut at) = (true, header.at);
        loop {
            line.clear();
            let part = Read::by_ref(&mut input)
                .take(MAX_LINE)
                .read_until(b'\n', &mut line)?;
            if part == 0 {
                return Ok(whole && known && changed_ms.abs_diff(at) <= SLOWEST_MS);
            }
            // After a power cut any line that was not confirmed can be
            // damaged. The others stand on their own.
            match serde_json::from_slice::<Saved>(&line) {
                Ok(saved) if line.ends_with(b"\n") => {
                    at = saved.at.unwrap_or(at);
                    add(index, saved.path, saved.entry, saved.disk);
                }
                _ => whole = false,
            }
        }
    }

    pub fn seen(&self) -> Seen {
        match disk::mark_at(&self.path) {
            Ok(mark) if self.is_ours(&mark) => Seen::Ours,
            Ok(_) => Seen::Other,
            Err(_) => Seen::Gone,
        }
    }

    /// Whether this is the file as this program left it. Some file systems give
    /// a file another number now and then. Then its first line tells: with the
    /// same length, everything that follows is the same as well.
    fn is_ours(&self, mark: &Mark) -> bool {
        let same_start = || {
            let mut start = vec![0; self.header.len()];
            let file = disk::open_nofollow_read(&self.path);
            let read = file.and_then(|mut file| file.read_exact(&mut start));
            read.is_ok() && !start.is_empty() && start == self.header
        };
        *mark == self.mark || mark.size() == self.mark.size() && same_start()
    }

    /// Whether the folder still is where the list was, with this very list.
    pub fn check(&self) -> Result<()> {
        match self.seen() {
            Seen::Ours => Ok(()),
            Seen::Gone => Err(gone()),
            Seen::Other => Err(other()),
        }
    }

    /// Saves the new states of some files before anyone hears of them.
    pub fn append(&mut self, index: &Index, updates: &[&Update], safe: Safe) -> Result<()> {
        let Some((last, rest)) = updates.split_last() else {
            return Ok(());
        };
        verify_root_unchanged(&self.root)?;
        self.check()?;
        if self.writers != index.writers() {
            return self.rewrite(index, updates);
        }
        let mut text = Vec::with_capacity(updates.len() * 384);
        for update in rest {
            write_line(&mut text, &update.path, &update.entry, update.disk, None)?;
        }
        let at = Some(disk::now_ms());
        write_line(&mut text, &last.path, &last.entry, last.disk, at)?;
        if self.mark.size() + text.len() as u64 > most(index) {
            return self.rewrite(index, updates);
        }
        let mut options = OpenOptions::new();
        options.append(true);
        disk::nofollow(&mut options);
        let mut file = options.open(&self.path)?;
        if !self.is_ours(&disk::mark(&file)?.0) {
            return Err(other());
        }
        if let Err(e) = file
            .write_all(&text)
            .and_then(|()| disk::settle(&file, safe))
        {
            // A full disk may have taken a part.
            let _ = file.set_len(self.mark.size());
            return Err(e.into());
        }
        self.mark.grow(text.len() as u64);
        Ok(())
    }

    /// Writes the whole list again, with some new states.
    pub fn rewrite(&mut self, index: &Index, updates: &[&Update]) -> Result<()> {
        let newer: BTreeMap<&str, &Update> =
            updates.iter().map(|u| (u.path.as_str(), *u)).collect();
        disk::check_plain_file(&self.path)?;
        let next = self.path.with_extension("next");
        disk::check_plain_file(&next)?;
        let mut first = Vec::new();
        let written = crate::home::replace_with(&self.path, |file| {
            // FAT and exFAT number a file only once there is something in it.
            file.write_all(b"{")?;
            let number = disk::mark(file)?.0.number();
            file.rewind()?;
            let header = Header {
                format_version: FORMAT,
                writers: index.writers().to_vec(),
                file: number,
                at: disk::now_ms(),
                entries: BTreeMap::new(),
            };
            first = serde_json::to_vec(&header)?;
            first.push(b'\n');
            let mut out = BufWriter::with_capacity(256 * 1024, file);
            out.write_all(&first)?;
            for (path, record) in index.iter() {
                if !newer.contains_key(&**path) {
                    write_line(&mut out, path, &record.entry, record.disk, None)?;
                }
            }
            for (path, update) in &newer {
                write_line(&mut out, path, &update.entry, update.disk, None)?;
            }
            out.flush()
        });
        if written.is_err() {
            let _ = fs::remove_file(&next);
        }
        written?;
        self.mark = disk::mark_at(&self.path)?;
        self.header = first;
        self.writers = index.writers().to_vec();
        Ok(())
    }
}

/// The size at which most of a list is out of date.
fn most(index: &Index) -> u64 {
    (2 * (index.weight() + index.len() * LINE) + SLACK) as u64
}

pub fn gone() -> Failure {
    Failure::Message(format!(
        "{STATE_FILE} is gone. Reconnect the drive, or restart leynet up if you removed it."
    ))
}

fn other() -> Failure {
    "Another list of synced files is in the folder now.".into()
}

fn write_line(
    out: &mut impl Write,
    path: &str,
    entry: &SyncEntry,
    disk: Option<DiskStamp>,
    at: Option<u64>,
) -> std::io::Result<()> {
    let line = Line {
        path,
        entry,
        disk,
        at,
    };
    serde_json::to_writer(&mut *out, &line)?;
    out.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::super::entry::tests::{A, B, gone, live};
    use super::super::find::init_sync_root;
    use super::super::index::tests::{long, update};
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
        let stamp = DiskStamp::of(&fs::metadata(dir.path().join(STATE_FILE))?);
        let many = |n: u64| -> Vec<Update> {
            let entry = |i: u64| live(b"x", n, A, &[(A, i % 9 + n)]);
            let many = (0..5000).map(|i| Update {
                disk: Some(stamp),
                ..update(&format!("folder/f{i}"), entry(i))
            });
            many.collect()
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

    /// Lines can have very different lengths. A short list with long ones must
    /// not grow without end either.
    #[test]
    fn a_long_history_does_not_fill_the_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut store, mut index) = open(&dir)?;
        let entry = |n: u64| long(live(b"x", n, A, &[]), 1000, n);
        for n in 1..300 {
            let one = (0..5).map(|i| update(&format!("f{i}"), entry(n)));
            save(&mut store, &mut index, one.collect())?;
        }
        let whole = 5 * entry(300).weight("f1") as u64;
        assert!(size(&dir)? < 3 * whole + SLACK as u64, "{}", size(&dir)?);
        assert_eq!(list(&open(&dir)?.1), list(&index));

        // An earlier version has let others fill it. This one forgets what is
        // too much, on the disk as well.
        let gone = long(gone(b"x", 1, A, &[]), 1024, u64::MAX);
        let many = (0..2500).map(|i| update(&format!("gone{i}"), gone.clone()));
        save(&mut store, &mut index, many.collect())?;
        let before = size(&dir)?;
        let (_, again) = open(&dir)?;
        assert!(again.live() == 5 && again.len() < 2000);
        assert!(size(&dir)? < before / 10 * 8);
        assert_eq!(open(&dir)?.1.len(), again.len());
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
        let header = 1 + whole.iter().position(|b| *b == b'\n').ok_or("header")?;
        // Only the last line of all says when it was written.
        let last = whole[..whole.len() - 1].iter().rposition(|b| *b == b'\n');
        let third = 1 + last.filter(|at| *at > header).ok_or("line")?;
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
        assert_eq!(store.seen(), Seen::Gone);
        // Somebody else's list describes other files. It stays as it is.
        let other = b"{\"format_version\":2}\n";
        fs::write(&path, other)?;
        assert_eq!(store.seen(), Seen::Other);
        assert!(save(&mut store, &mut index, one("c")).is_err());
        assert_eq!(fs::read(&path)?, other);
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

    #[test]
    fn a_list_that_was_copied_or_restored_counts_under_a_new_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        let (mut store, mut index) = open(&dir)?;
        let one = |name: &str| vec![update(name, live(b"x", 1, A, &[(A, 1)]))];
        save(&mut store, &mut index, one("a"))?;
        let name = index.writer();
        let backup = fs::read(&path)?;
        save(&mut store, &mut index, one("b"))?;
        // Nothing happened to this one.
        for _ in 0..2 {
            let (_, again) = open(&dir)?;
            assert_eq!((again.writer(), again.len()), (name, 2));
        }
        // An old state came back as a new file.
        fs::remove_file(&path)?;
        fs::write(
            dir.path().join("other"),
            b"takes the number of the old file",
        )?;
        fs::write(&path, &backup)?;
        let (_, old) = open(&dir)?;
        assert_eq!(old.len(), 1);
        assert!(old.writer() != name && old.writers().contains(&name));
        let (_, again) = open(&dir)?;
        assert_eq!(again.writers(), old.writers());

        // The new name is in the file before anybody hears of it.
        let (mut store, mut index) = open(&dir)?;
        index.renew()?;
        save(&mut store, &mut index, one("c"))?;
        assert_eq!(open(&dir)?.1.writers(), index.writers());
        // A lost list knows no old name.
        fs::remove_file(&path)?;
        let (_, new) = open(&dir)?;
        assert!(new.writers().len() == 1 && !index.writers().contains(&new.writer()));
        Ok(())
    }

    /// Some file systems give a file another number now and then.
    #[test]
    fn a_list_is_known_by_its_first_line_as_well() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(STATE_FILE);
        let (mut store, mut index) = open(&dir)?;
        let one = |name: &str| vec![update(name, live(b"x", 1, A, &[(A, 1)]))];
        save(&mut store, &mut index, one("a"))?;
        let copy = dir.path().join("copy");
        fs::copy(&path, &copy)?;
        fs::rename(&copy, &path)?;
        assert_eq!(store.seen(), Seen::Ours);
        save(&mut store, &mut index, one("b"))?;
        assert_eq!(list(&open(&dir)?.1), list(&index));
        // An older state of the same list is not what this program left.
        let (mut store, mut index) = open(&dir)?;
        let backup = fs::read(&path)?;
        save(&mut store, &mut index, one("c"))?;
        fs::write(&path, backup)?;
        assert_eq!(store.seen(), Seen::Other);
        Ok(())
    }
}
