//! The list of a folder's files, and the order in which it changed.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::Arc;

use super::disk::DiskStamp;
use super::entry::{Clock, Device, Sha, Summary, SyncEntry};
use super::names;
use crate::Result;

pub const MAX_FILES: usize = 100_000;
/// Deleted files that a list remembers, so that they stay deleted elsewhere.
pub const MAX_TOMBSTONES: usize = 100_000;
pub const MAX_ENTRIES: usize = MAX_FILES + MAX_TOMBSTONES;
/// Bytes that long paths and long histories may take in one list, beyond what
/// is usual for each file (see [`SyncEntry::bulk`]). Files made here always fit,
/// what comes from others only as long as there is room.
pub const MAX_BULK: usize = 32 << 20;
/// Names of its own that a list remembers.
const MAX_WRITERS: usize = 64;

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
    /// The names under which this list has counted changes made here, the one in
    /// use at the end. A list that starts over or goes back to an older state
    /// gets a new one. If it gave the same number twice, others would take new
    /// work for old.
    writers: Vec<Device>,
    /// Files whose names are not composed, by the composed form.
    odd: BTreeMap<String, Vec<Arc<str>>>,
    /// The sums over all entries of what they take.
    weight: usize,
    bulk: usize,
    most: Most,
}

/// Files that a list takes. Only tests have another limit.
#[derive(Clone, Copy, Debug)]
struct Most(usize);
impl Default for Most {
    fn default() -> Self {
        Self(MAX_FILES)
    }
}

/// What a list can still take.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub files: usize,
    pub bulk: usize,
}

impl Index {
    pub fn room(&self) -> Room {
        Room {
            files: self.most.0.saturating_sub(self.live),
            bulk: MAX_BULK.saturating_sub(self.bulk),
        }
    }
    /// Bytes of all entries as JSON.
    pub fn weight(&self) -> usize {
        self.weight
    }
    /// How much an entry adds to what is beyond the usual.
    pub fn more_bulk(&self, path: &str, entry: &SyncEntry) -> usize {
        match entry.bulk(path) {
            0 => 0,
            bulk => {
                let known = self.get(path).map_or(0, |record| record.entry.bulk(path));
                bulk.saturating_sub(known)
            }
        }
    }
    pub fn get(&self, path: &str) -> Option<&Record> {
        self.entries.get(path)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Files that exist.
    #[cfg(any(test, target_os = "macos"))]
    pub fn live(&self) -> usize {
        self.live
    }
    pub fn is_live(&self, path: &str) -> bool {
        self.get(path).is_some_and(|record| !record.entry.deleted)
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
    /// The files that exist below a folder, in whatever form their names are.
    pub fn live_below(&self, folder: &str) -> Vec<Arc<str>> {
        let mut found = Vec::new();
        self.each_below(folder, |path| {
            found.push(path.clone());
            true
        });
        found
    }
    /// Whether there is any such file.
    pub fn has_files(&self, folder: &str) -> bool {
        let mut any = false;
        self.each_below(folder, |_| {
            any = true;
            false
        });
        any
    }
    /// Goes on for as long as somebody wants more.
    fn each_below(&self, folder: &str, more: impl FnMut(&Arc<str>) -> bool) {
        let start = format!("{}/", names::composed(folder));
        let from = (Bound::Excluded(start.as_str()), Bound::Unbounded);
        let here = self.entries.range::<str, _>(from).map(|(path, _)| path);
        let here = here.take_while(|path| path.starts_with(&start));
        let odd = self.odd.range::<str, _>(from);
        let odd = odd.take_while(|(form, _)| form.starts_with(&start));
        let odd = odd.flat_map(|(_, paths)| paths);
        let mut all = here
            .chain(odd.filter(|path| !path.starts_with(&start)))
            .filter(|path| self.is_live(path));
        all.all(more);
    }
    /// Whether a file has ended below a folder. In a folder without others, that
    /// is what is left of its files when it gets another name.
    pub fn was_used(&self, folder: &str) -> bool {
        let start = format!("{folder}/");
        let from = (Bound::Excluded(start.as_str()), Bound::Unbounded);
        let below = self.entries.range::<str, _>(from);
        let mut below = below.take_while(|(path, _)| path.starts_with(&start));
        below.any(|(_, record)| record.entry.deleted)
    }
    /// How the list calls a file that has this name on the disk.
    pub fn name_of(&self, stored: &str) -> String {
        match self.is_live(stored) {
            true => stored.to_owned(),
            false => match self.other_form(stored) {
                Some(path) => path.to_string(),
                None => names::composed(stored).into_owned(),
            },
        }
    }
    /// A file that exists here under another form of this name.
    pub fn other_form(&self, path: &str) -> Option<Arc<str>> {
        if path.is_ascii() {
            return None;
        }
        let form = names::composed(path);
        let composed = self.entries.get_key_value(&*form).map(|(path, _)| path);
        let odd = self.odd.get(&*form).into_iter().flatten();
        let mut all = composed.into_iter().chain(odd);
        all.find(|other| ***other != *path && self.is_live(other))
            .cloned()
    }
    pub fn summary(&self) -> Summary {
        let mut sums = Summary::new();
        for (path, record) in &self.entries {
            sums.add(path, &record.entry);
        }
        sums
    }

    pub fn writers(&self) -> &[Device] {
        &self.writers
    }
    /// The name under which changes made here are counted.
    pub fn writer(&self) -> Device {
        self.writers.last().copied().unwrap_or_default()
    }
    pub fn set_writers(&mut self, writers: Vec<Device>) {
        self.writers = writers;
    }
    /// Counts under a new name from now on.
    pub fn renew(&mut self) -> Result<()> {
        if self.writers.len() >= MAX_WRITERS {
            self.writers.remove(0);
        }
        self.writers.push(Device::random()?);
        Ok(())
    }
    /// Whether another device knows of more changes that were made here than
    /// this list does. Then the list was lost or is an old one, and what it says
    /// is not just out of date: somebody may have worked with it since.
    pub fn forgot(&self, local: &Clock, remote: &Clock) -> bool {
        let more = |writer: &Device| remote.get(writer) > local.get(writer);
        self.writers.iter().any(more)
    }
    /// Whether this happened with the name in use, so that it needs a new one.
    pub fn is_stale(&self, path: &str, remote: &SyncEntry) -> bool {
        let writer = self.writer();
        let there = remote.version.get(&writer);
        let here = || self.get(path).map(|record| &record.entry);
        there > 0
            && here().is_none_or(|entry| {
                let known = entry.version.get(&writer);
                // The same number for two contents is a sign as well.
                there > known || entry.version == remote.version && !entry.same_content(remote)
            })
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
            None => {
                let path: Arc<str> = path.into();
                let form = names::composed(&path);
                if form != *path {
                    let same = self.odd.entry(form.into_owned()).or_default();
                    same.push(path.clone());
                }
                path
            }
        };
        self.forget(&path);
        self.weight += entry.weight(&path);
        self.bulk += entry.bulk(&path);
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
        self.weight -= old.entry.weight(path);
        self.bulk -= old.entry.bulk(path);
        if !old.entry.deleted {
            self.live -= 1;
            let content = old.entry.sha256;
            if self.contents.get(&content).is_some_and(|p| **p == *path) {
                self.contents.remove(&content);
            }
        }
    }

    /// Takes a file off the list, as if it had never been there. Nobody hears
    /// of this.
    pub fn leave(&mut self, path: &str) {
        self.forget(path);
        let form = names::composed(path);
        if form != path
            && let Some(same) = self.odd.get_mut(&*form)
        {
            same.retain(|other| **other != *path);
            if same.is_empty() {
                self.odd.remove(&*form);
            }
        }
    }

    /// Forgets deleted files when they take too much. At worst such a file comes
    /// back from a device that has not heard of its end. Returns whether there
    /// were any.
    pub fn prune(&mut self) -> bool {
        let before = self.entries.len();
        self.prune_longest();
        self.prune_oldest();
        self.entries.len() < before
    }

    fn prune_longest(&mut self) {
        if self.bulk <= MAX_BULK {
            return;
        }
        let deleted = self.entries.iter().filter(|(_, r)| r.entry.deleted);
        let long = deleted.map(|(path, r)| (r.entry.bulk(path), path.clone()));
        let mut long: Vec<_> = long.filter(|(bulk, _)| *bulk > 0).collect();
        long.sort_unstable();
        while self.bulk > MAX_BULK
            && let Some((_, path)) = long.pop()
        {
            self.leave(&path);
        }
    }

    /// It makes some room at once, because it reads the whole list.
    fn prune_oldest(&mut self) {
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
            self.leave(&path);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::entry::tests::{A, B, device, gone, live};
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
    pub fn set_most(index: &mut Index, files: usize) {
        index.most = Most(files);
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

    /// An entry with so many counts.
    pub fn long(entry: SyncEntry, counts: usize, count: u64) -> SyncEntry {
        let names = (0..counts).map(|i| format!("\"{i:016x}\":{count}"));
        let version = format!("{{{}}}", names.collect::<Vec<_>>().join(","));
        SyncEntry {
            version: serde_json::from_str(&version).expect("clock"),
            ..entry
        }
    }

    #[test]
    fn a_list_knows_what_it_takes_and_forgets_the_longest_deleted_files() {
        let mut index = Index::default();
        let entry = |n: usize| long(gone(b"x", 1, A, &[]), n, u64::MAX);
        for i in 0..2000 {
            index.put(update(&format!("long{i}"), entry(1024)));
            index.put(update(&format!("short{i}"), entry(2)));
        }
        index.put(update("live", long(live(b"x", 1, A, &[]), 1000, 1)));
        let sums = |index: &Index| {
            let all = index.iter().map(|(path, r)| (path, &r.entry));
            all.fold((0, 0), |(weight, bulk), (path, entry)| {
                (weight + entry.weight(path), bulk + entry.bulk(path))
            })
        };
        assert_eq!((index.weight(), index.bulk), sums(&index));
        assert!(index.bulk > MAX_BULK && index.room().bulk == 0);
        assert!(index.prune() && !index.prune());
        assert_eq!((index.weight(), index.bulk), sums(&index));
        assert!(index.bulk <= MAX_BULK && index.bulk > MAX_BULK / 10 * 9);
        let names = |start: &str| index.iter().filter(|(p, _)| p.starts_with(start)).count();
        assert_eq!((names("short"), names("live")), (2000, 1));
        // Every other change of a file that is long already costs next to nothing.
        let longer = long(live(b"x", 1, A, &[]), 1000, 1).removed(device(A), device(A), 2);
        assert!((1..99).contains(&index.more_bulk("live", &longer)));
        assert_eq!(index.more_bulk("new", &long(entry(1), 20, 3)), 0);

        for path in index
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>()
        {
            index.leave(&path);
        }
        assert_eq!((index.weight(), index.bulk), (0, 0));
    }

    /// Far more than people do: every file was changed by up to thirty lists,
    /// such as those of ten devices that all got a new name twice.
    #[test]
    fn a_large_network_takes_little_of_what_a_list_may_take() {
        let mut index = Index::default();
        for i in 0..MAX_FILES {
            let path = format!(
                "Documents/Projects/2026/some-customer/part-{}/report {i}.pdf",
                i % 97
            );
            index.put(update(&path, long(live(b"x", 1, A, &[]), 1 + i % 30, 3)));
        }
        assert!(index.bulk < MAX_BULK / 10, "{}", index.bulk);
        assert_eq!(index.room().files, 0);
    }

    #[test]
    fn files_below_a_folder_are_found_in_every_form_of_their_names() {
        let entry = || live(b"x", 1, A, &[(A, 1)]);
        let (composed, other) = ("Fotos \u{fc}", "Fotos u\u{308}");
        let mut index = index(&[
            (&format!("{composed}/a"), entry()),
            (&format!("{other}/b"), entry()),
            (&format!("{composed}/gone"), gone(b"x", 1, A, &[(A, 2)])),
            ("Fotos", entry()),
            ("Docs/a", entry()),
            ("Docs-old/a", entry()),
        ]);
        let below = |index: &Index, folder: &str| -> Vec<String> {
            let files = index.live_below(folder);
            files.iter().map(|path| path.to_string()).collect()
        };
        assert_eq!(below(&index, "Docs"), ["Docs/a"]);
        assert!(below(&index, "docs").is_empty() && below(&index, "Fotos").is_empty());
        let found = below(&index, composed);
        if cfg!(target_vendor = "apple") {
            assert_eq!(found, [format!("{composed}/a"), format!("{other}/b")]);
            assert_eq!(below(&index, other), found);
            let one = index.other_form(&format!("{composed}/b"));
            assert_eq!(one.as_deref(), Some(&*format!("{other}/b")));
            let one = index.other_form(&format!("{other}/a"));
            assert_eq!(one.as_deref(), Some(&*format!("{composed}/a")));
        } else {
            // Here they are different names.
            assert_eq!(found, [format!("{composed}/a")]);
            assert_eq!(index.other_form(&format!("{composed}/b")), None);
        }
        assert_eq!(index.other_form(&format!("{composed}/a")), None);
        assert_eq!(index.other_form(&format!("{other}/gone")), None);
        assert!(index.was_used(composed) && !index.was_used("Docs") && !index.was_used("Fot"));
        for name in ["Docs/a", "docs/a", &format!("{other}/b")] {
            assert_eq!(index.name_of(name), name);
        }

        // Nobody hears about a file that leaves the list.
        let seen = index.revision();
        index.leave(&format!("{other}/b"));
        index.leave("Docs/a");
        assert_eq!((index.len(), index.revision()), (4, seen));
        assert!(below(&index, "Docs").is_empty() && index.since(seen).next().is_none());
        assert_eq!(index.other_form(&format!("{composed}/b")), None);
    }
}
