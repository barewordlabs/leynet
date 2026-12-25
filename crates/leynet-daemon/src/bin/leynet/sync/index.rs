//! The list of a folder's files, and the order in which it changed.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::Arc;

use super::disk::DiskStamp;
use super::entry::{Device, Sha, Summary, SyncEntry};

pub const MAX_FILES: usize = 100_000;
/// Deleted files that a list remembers, so that they stay deleted elsewhere.
pub const MAX_TOMBSTONES: usize = 100_000;
pub const MAX_ENTRIES: usize = MAX_FILES + MAX_TOMBSTONES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub entry: SyncEntry,
    pub disk: Option<DiskStamp>,
    /// The file was still new when it was read. Its time may not show another
    /// change right afterwards, so it is read once more.
    pub fresh: bool,
    /// The device that sent this entry and need not hear about it.
    pub from: Option<Device>,
    pub revision: u64,
}

/// A new state of one file.
#[derive(Clone, Debug)]
pub struct Update {
    pub path: String,
    pub entry: SyncEntry,
    pub disk: Option<DiskStamp>,
    pub fresh: bool,
    pub from: Option<Device>,
}

#[derive(Debug, Default)]
pub struct Index {
    entries: BTreeMap<Arc<str>, Record>,
    order: BTreeMap<u64, Arc<str>>,
    /// One live file for each content, to copy it instead of asking for it.
    contents: HashMap<Sha, Arc<str>>,
    revision: u64,
    live: usize,
}

impl Index {
    pub fn get(&self, path: &str) -> Option<&Record> {
        self.entries.get(path)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Files that exist.
    pub fn live(&self) -> usize {
        self.live
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Arc<str>, &Record)> {
        self.entries.iter()
    }
    /// What changed after a revision, oldest first.
    pub fn since(&self, revision: u64) -> impl Iterator<Item = (&str, &Record)> {
        let changes = self
            .order
            .range((Bound::Excluded(revision), Bound::Unbounded));
        changes.filter_map(|(_, path)| Some((&**path, self.entries.get(path)?)))
    }
    /// A file here that has this content.
    pub fn copy_of(&self, content: &Sha) -> Option<(&str, &Record)> {
        let path = self.contents.get(content)?;
        Some((path, self.entries.get(path)?))
    }
    pub fn summary(&self) -> Summary {
        let mut sums = Summary::new();
        for (path, record) in &self.entries {
            sums.add(path, &record.entry);
        }
        sums
    }

    pub fn put(&mut self, update: Update) {
        let Update {
            path,
            entry,
            disk,
            fresh,
            from,
        } = update;
        if let Some(known) = self.entries.get_mut(path.as_str())
            && known.entry == entry
        {
            // Nothing that another device needs to hear.
            known.disk = disk;
            known.fresh = fresh;
            return;
        }
        let path: Arc<str> = match self.entries.get_key_value(path.as_str()) {
            Some((path, _)) => path.clone(),
            None => path.into(),
        };
        self.forget(&path);
        self.revision += 1;
        self.order.insert(self.revision, path.clone());
        if !entry.deleted {
            self.live += 1;
            self.contents.insert(entry.sha256, path.clone());
        }
        let record = Record {
            entry,
            disk,
            fresh,
            from,
            revision: self.revision,
        };
        self.entries.insert(path, record);
    }

    fn forget(&mut self, path: &str) {
        let Some(old) = self.entries.remove(path) else {
            return;
        };
        self.order.remove(&old.revision);
        if !old.entry.deleted {
            self.live -= 1;
            let content = old.entry.sha256;
            if self.contents.get(&content).is_some_and(|p| **p == *path) {
                self.contents.remove(&content);
            }
        }
    }

    /// Forgets the oldest deleted files when there are too many. It makes some
    /// room at once, because it reads the whole list.
    pub fn prune(&mut self) {
        let room = MAX_ENTRIES.saturating_sub(self.live).min(MAX_TOMBSTONES);
        let gone = self.entries.len() - self.live;
        if gone <= room {
            return;
        }
        let deleted = self.entries.iter().filter(|(_, r)| r.entry.deleted);
        let mut deleted: Vec<_> = deleted
            .map(|(path, r)| (r.entry.mtime_ms, path.clone()))
            .collect();
        deleted.sort_unstable();
        let excess = gone - room + room / 16;
        for (_, path) in deleted.into_iter().take(excess) {
            self.forget(&path);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::entry::tests::{A, B, gone, live};
    use super::*;

    pub fn update(path: &str, entry: SyncEntry) -> Update {
        Update {
            path: path.into(),
            entry,
            disk: None,
            fresh: false,
            from: None,
        }
    }
    pub fn index(entries: &[(&str, SyncEntry)]) -> Index {
        let mut index = Index::default();
        for (path, entry) in entries {
            index.put(update(path, entry.clone()));
        }
        index
    }

    #[test]
    fn changes_are_listed_once_in_the_order_they_happened() {
        let mut index = index(&[
            ("a", live(b"a", 1, A, &[(A, 1)])),
            ("b", live(b"b", 1, A, &[(A, 1)])),
            ("c", live(b"c", 1, A, &[(A, 1)])),
        ]);
        let list = |index: &Index, since| -> Vec<String> {
            index.since(since).map(|(p, _)| p.to_owned()).collect()
        };
        assert_eq!(list(&index, 0), ["a", "b", "c"]);
        let seen = index.revision();
        assert!(list(&index, seen).is_empty());
        index.put(update("a", live(b"a2", 2, A, &[(A, 2)])));
        assert_eq!(list(&index, 0), ["b", "c", "a"]);
        assert_eq!(list(&index, seen), ["a"]);
        // A file that was only touched is no news.
        let (seen, stamp) = (index.revision(), DiskStamp::default());
        let mut touched = update("b", live(b"b", 1, A, &[(A, 1)]));
        touched.disk = Some(stamp);
        index.put(touched);
        assert!(list(&index, seen).is_empty());
        assert_eq!(index.get("b").and_then(|r| r.disk), Some(stamp));
    }

    #[test]
    fn a_copy_is_found_only_while_it_exists() {
        let mut index = index(&[("a", live(b"same", 1, A, &[(A, 1)]))]);
        let content = Sha::of(b"same");
        index.put(update("b", live(b"same", 1, B, &[(B, 1)])));
        assert_eq!(index.copy_of(&content).map(|(p, _)| p), Some("b"));
        // The other file with that content does not take its place away.
        index.put(update("a", gone(b"same", 2, A, &[(A, 2)])));
        assert_eq!(index.copy_of(&content).map(|(p, _)| p), Some("b"));
        index.put(update("b", live(b"new", 2, B, &[(B, 2)])));
        assert!(index.copy_of(&content).is_none());
        assert_eq!((index.len(), index.live()), (2, 1));
    }

    #[test]
    fn the_oldest_deleted_files_are_forgotten_first() {
        let mut index = Index::default();
        for i in 0..MAX_TOMBSTONES + 25 {
            let entry = gone(b"x", i as u64 + 1, A, &[(A, 2)]);
            index.put(update(&format!("f{i}"), entry));
        }
        index.put(update("kept", live(b"y", 0, B, &[(B, 1)])));
        index.prune();
        assert!(index.len() <= MAX_TOMBSTONES + 1 && index.len() > MAX_TOMBSTONES / 2);
        assert!(index.get("f0").is_none() && index.get("f24").is_none());
        assert!(index.get(&format!("f{}", MAX_TOMBSTONES + 24)).is_some());
        assert!(index.get("kept").is_some());
        assert_eq!(index.since(0).count(), index.len());
    }
}
