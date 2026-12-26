//! Decides what a device has to do about the entries that another one sent.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::entry::{Clock, Device, Order, Sha, SyncEntry, validate_rel_path};
use super::index::{Index, MAX_ENTRIES};
use super::names;
use crate::transfers::file_name;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The content here is the right one already.
    Adopt { path: String, entry: SyncEntry },
    /// Get a file and put it in place, if the file there still has the content
    /// that this device knows. `None` means that there is no file.
    Pull {
        path: String,
        entry: SyncEntry,
        replaces: Option<Sha>,
        /// A file here that has the content and is to end. It moves to the new
        /// place.
        from: Option<Box<Ending>>,
        /// The file ended here, which the other device has not heard yet. It
        /// may have another name for it soon.
        unheard: bool,
        /// It has waited long enough for that.
        hurry: bool,
    },
    Delete {
        path: String,
        entry: SyncEntry,
        replaces: Option<Sha>,
    },
    /// Get the winning version. The one here moves to a second name.
    Yield {
        path: String,
        winner: SyncEntry,
        loser: Box<SyncEntry>,
        aside: String,
    },
    /// Keep the version here and get the other one under a second name.
    Keep {
        path: String,
        winner: SyncEntry,
        loser: Box<SyncEntry>,
        aside: String,
    },
}

impl Action {
    pub fn path(&self) -> &str {
        match self {
            Self::Adopt { path, .. }
            | Self::Pull { path, .. }
            | Self::Delete { path, .. }
            | Self::Yield { path, .. }
            | Self::Keep { path, .. } => path,
        }
    }
    /// Lets it wait no longer for what the other device may say.
    pub fn hurry(&mut self) {
        if let Self::Pull { hurry, .. } = self {
            *hurry = true;
        }
    }
    /// Whether the folder has one more file afterwards.
    pub fn adds(&self) -> bool {
        matches!(
            self,
            Self::Pull {
                replaces: None,
                from: None,
                ..
            }
        )
    }
    /// Whether it has one less.
    pub fn removes(&self) -> bool {
        matches!(
            self,
            Self::Delete {
                replaces: Some(_),
                ..
            }
        )
    }
    /// The file here that ends, and its content.
    pub fn ending(&self) -> Option<(&str, &Sha)> {
        match self {
            Self::Delete {
                path,
                replaces: Some(content),
                ..
            } => Some((path, content)),
            Self::Pull {
                entry,
                from: Some(old),
                ..
            } => Some((&old.0, &entry.sha256)),
            _ => None,
        }
    }
    /// The name of a new file, its content, and where it moves from.
    fn new_name(&mut self) -> Option<(&str, Sha, &mut Option<Box<Ending>>)> {
        match self {
            Self::Pull {
                path,
                entry,
                replaces: None,
                from,
                ..
            } => Some((path, entry.sha256, from)),
            _ => None,
        }
    }
    /// The old name of a file that only moves.
    pub fn old_name(&self) -> Option<&str> {
        match self {
            Self::Pull { from, .. } => from.as_ref().map(|old| old.0.as_str()),
            _ => None,
        }
    }
    /// Whether this saves just what the other device sent. Otherwise all others
    /// have to hear of it.
    pub fn is_as_sent(&self, sent: &BTreeMap<String, SyncEntry>) -> bool {
        let same = |path: &str, entry: &SyncEntry| sent.get(path) == Some(entry);
        match self {
            Self::Pull {
                path,
                entry,
                from: Some(old),
                ..
            } => same(path, entry) && same(&old.0, &old.1),
            Self::Adopt { path, entry }
            | Self::Pull { path, entry, .. }
            | Self::Delete { path, entry, .. } => same(path, entry),
            Self::Yield { path, winner, .. } | Self::Keep { path, winner, .. } => {
                same(path, winner)
            }
        }
    }
    /// The entries that the list gets in place of others.
    fn entries(&self) -> [Option<(&str, &SyncEntry)>; 2] {
        match self {
            Self::Pull {
                path, entry, from, ..
            } => {
                let old = from.as_ref().map(|old| (old.0.as_str(), &old.1));
                [Some((path, entry)), old]
            }
            Self::Adopt { path, entry } | Self::Delete { path, entry, .. } => {
                [Some((path, entry)), None]
            }
            // The second file starts a short history of its own.
            Self::Yield { path, winner, .. } | Self::Keep { path, winner, .. } => {
                [Some((path, winner)), None]
            }
        }
    }
    /// What it adds to the part of the list that is limited in bytes.
    pub fn bulk(&self, index: &Index) -> usize {
        let more = |(path, entry): (&str, &SyncEntry)| index.more_bulk(path, entry);
        self.entries().into_iter().flatten().map(more).sum()
    }
    /// The content that has to arrive first.
    pub fn wants(&self) -> Option<&SyncEntry> {
        match self {
            Self::Adopt { .. } | Self::Delete { .. } | Self::Pull { from: Some(_), .. } => None,
            Self::Pull { entry, .. } => Some(entry),
            Self::Yield { winner, .. } => Some(winner),
            Self::Keep { loser, .. } => Some(loser),
        }
    }
}

/// One of these is right for each entry.
#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // It is taken apart at once.
pub enum Verdict {
    /// The other device has nothing new.
    Settled,
    /// The folder is full.
    NoRoom,
    Do(Action),
}

/// Deterministic total order for resolving concurrent live edits.
/// Newer mtime wins; ties break deterministically by device ID, then SHA-256.
fn remote_wins(local: &SyncEntry, remote: &SyncEntry) -> bool {
    (remote.mtime_ms, remote.origin, remote.sha256) > (local.mtime_ms, local.origin, local.sha256)
}

/// Compares what another device says about a file with what is known here.
/// `room` is the number of files that the folder can still take.
///
/// The rights of a file have a history of their own. Whatever happens to its
/// content, the later ones count, so they never lead to a second file.
pub fn judge(index: &Index, path: &str, remote: &SyncEntry, room: usize) -> Verdict {
    let path = || path.to_owned();
    let pull_back = |entry: SyncEntry, replaces: Option<Sha>, unheard| {
        if replaces.is_none() && room == 0 {
            return Verdict::NoRoom;
        }
        Verdict::Do(Action::Pull {
            path: path(),
            entry,
            replaces,
            from: None,
            unheard,
            hurry: false,
        })
    };
    let pull = |entry: SyncEntry, replaces: Option<Sha>| pull_back(entry, replaces, false);
    let adopt = |entry: SyncEntry| {
        Verdict::Do(Action::Adopt {
            path: path(),
            entry,
        })
    };
    let Some(record) = index.get(&path()) else {
        return if remote.deleted {
            Verdict::Do(Action::Delete {
                path: path(),
                entry: remote.clone(),
                replaces: None,
            })
        } else {
            pull(remote.clone(), None)
        };
    };
    let rights = record.entry.rights.max(remote.rights);
    let agreed = |entry: &SyncEntry| SyncEntry {
        rights,
        ..entry.clone()
    };
    let local = &record.entry;
    // Nothing is left to do for the content.
    let settled = || match rights == local.rights {
        true => Verdict::Settled,
        false => adopt(agreed(local)),
    };
    let order = local.version.compare(&remote.version);
    if order == Order::LocalDominates || order == Order::Equal && local.same_content(remote) {
        return settled();
    }
    let (local, remote) = (&agreed(local), &agreed(remote));
    // This list has lost changes that were made here, for example because it
    // comes from a backup. So the file here need not be an older version of the
    // other one, even if its clock looks like that.
    let forgot = !local.deleted && index.forgot(&local.version, &remote.version);
    if order == Order::RemoteDominates && (!forgot || local.same_content(remote)) {
        return match (local.deleted, remote.deleted) {
            _ if local.same_content(remote) => adopt(remote.clone()),
            (true, _) => pull(remote.clone(), None),
            (false, false) => pull(remote.clone(), Some(local.sha256)),
            (false, true) => Verdict::Do(Action::Delete {
                path: path(),
                entry: remote.clone(),
                replaces: Some(local.sha256),
            }),
        };
    }

    // Both changed the file. An equal clock with different content means that
    // one device lost its latest state, for example to a restored backup.
    let remote_newer = remote_wins(local, remote);
    let winner = if remote_newer { remote } else { local };
    let merged = |entry: &SyncEntry| {
        let mut version = local.version.merged(&remote.version);
        match order {
            // Both devices find the same result.
            Order::Equal => version = version.bumped(winner.origin),
            // Only this one knows that there is a conflict.
            Order::RemoteDominates => version = version.bumped(index.writer()),
            _ => {}
        }
        SyncEntry {
            version,
            ..entry.clone()
        }
    };
    match (local.deleted, remote.deleted) {
        _ if local.same_content(remote) => adopt(merged(winner)),
        // A concurrent edit always wins over a deletion.
        (false, true) if order == Order::Equal => settled(),
        (false, true) => adopt(merged(local)),
        (true, _) if order == Order::Equal => pull(remote.clone(), None),
        (true, _) => pull_back(merged(remote), None, order == Order::Concurrent),
        // Keep the winner in place and the loser as a second file.
        (false, false) => {
            let loser = if remote_newer { local } else { remote };
            let Some(aside) = second_name(&path(), loser, index) else {
                return settled();
            };
            if index.len() >= MAX_ENTRIES && index.get(&aside).is_none() {
                return Verdict::NoRoom;
            }
            let (path, winner, loser) = (path(), merged(winner), Box::new(loser.clone()));
            Verdict::Do(if remote_newer {
                Action::Yield {
                    path,
                    winner,
                    loser,
                    aside,
                }
            } else {
                Action::Keep {
                    path,
                    winner,
                    loser,
                    aside,
                }
            })
        }
    }
}

/// The entry of a second file that keeps a losing version. Both devices make
/// the same one. Its count starts with the content: a device can save two
/// versions in the same second, which get the same name here. The end of one
/// must not look like the end of the other.
///
/// The number grows with the version that loses. Somebody can end the second file by
/// giving it its first name back. If that version loses again on a device that has not
/// heard of it, the end of the last second file must not be the end of the new one.
pub fn aside_entry(loser: &SyncEntry) -> SyncEntry {
    SyncEntry {
        version: Clock::counted(loser.sha256.start(), loser.version.total()),
        ..loser.clone()
    }
}

/// The same if the second name is in use. `there` is what the list says about it.
pub fn aside_over(loser: &SyncEntry, there: &SyncEntry, writer: Device) -> SyncEntry {
    let second = aside_entry(loser);
    let version = there.version.merged(&second.version);
    match there.same_content(&second) {
        true => SyncEntry {
            version,
            rights: there.rights.max(second.rights),
            ..there.clone()
        },
        // It may be back after somebody deleted it.
        false => SyncEntry {
            version: version.bumped(writer),
            rights: there.rights.max(second.rights),
            ..second
        },
    }
}

/// The entry of a file that gets the name of `known` on this device, because
/// folders with both names cannot exist here. For everybody else this looks as if
/// both files were changed at once, whatever happened before.
pub fn moved_entry(entry: &SyncEntry, known: Option<&SyncEntry>) -> SyncEntry {
    let name = entry.sha256.start();
    let seen = known.map_or(0, |known| known.version.get(&name));
    SyncEntry {
        version: Clock::counted(name, seen.saturating_add(1)),
        ..entry.clone()
    }
}

/// `<stem>.conflict-<device>-<seconds><ext>` in the same folder. A short hash
/// follows only if that file exists with different content.
pub fn second_name(path: &str, loser: &SyncEntry, index: &Index) -> Option<String> {
    let mut suffix = conflict(loser.origin, loser.mtime_ms);
    let first = beside(path, &suffix)?;
    match index.get(&first) {
        Some(other) if !other.entry.deleted && other.entry.sha256 != loser.sha256 => {
            suffix.push_str(&format!("-{:.6}", loser.sha256.to_string()));
            beside(path, &suffix)
        }
        _ => Some(first),
    }
}

/// The same with a short hash, if something else has the first one.
pub fn longer_name(aside: &str, loser: &SyncEntry) -> Option<String> {
    beside(aside, &format!("-{:.6}", loser.sha256.to_string()))
}

/// Such a name for something that only this device has.
pub fn spare_name(path: &str, own: Device, now_ms: u64) -> Option<String> {
    beside(path, &conflict(own, now_ms))
}

fn conflict(device: Device, ms: u64) -> String {
    format!(".conflict-{:.8}-{}", device.to_string(), ms / 1000)
}

/// Whether a file has such a name.
pub fn is_second(path: &str) -> bool {
    path.rmatch_indices(".conflict-").any(|(at, start)| {
        let rest = path.get(at + start.len()..).unwrap_or_default();
        let mut parts = rest.splitn(2, '-');
        let device = parts.next().unwrap_or_default();
        let time = parts.next().unwrap_or_default();
        !rest.contains('/')
            && device.len() == 8
            && device.bytes().all(|b| b.is_ascii_hexdigit())
            && time.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Adds something to a name, which stays in its folder.
fn beside(path: &str, suffix: &str) -> Option<String> {
    let path = match path.rsplit_once('/') {
        Some((folder, name)) => format!("{folder}/{}", with_suffix(name, suffix)?),
        None => with_suffix(path, suffix)?,
    };
    validate_rel_path(&path).is_some().then_some(path)
}

fn truncated(text: &str, most: usize) -> &str {
    let mut end = most.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("").trim_end_matches(['.', ' '])
}

fn with_suffix(name: &str, suffix: &str) -> Option<String> {
    const MAX_NAME: usize = 200;
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, end)) if !stem.is_empty() && !end.is_empty() => {
            (stem, name.get(stem.len()..).unwrap_or(""))
        }
        _ => (name, ""),
    };
    let room = MAX_NAME.saturating_sub(suffix.len());
    let extension = if extension.len() >= room {
        truncated(extension, room.saturating_sub(1))
    } else {
        extension
    };
    let stem = match truncated(stem, room.saturating_sub(extension.len())) {
        "" => "file",
        stem => stem,
    };
    file_name(&format!("{stem}{suffix}{extension}")).map(str::to_owned)
}

/// What many entries ask for.
#[derive(Debug, Default)]
pub struct Plan {
    pub actions: Vec<Action>,
    /// Nothing is left to do for these.
    pub settled: Vec<String>,
    /// A file for which there is no room.
    pub left_out: Option<String>,
    /// A file whose history is too long for what is left of the list.
    pub too_long: Option<String>,
}

/// `skip` leaves out files that somebody works on, or that have to wait.
pub fn plan<'a>(
    index: &Index,
    remote: impl IntoIterator<Item = (&'a String, &'a SyncEntry)>,
    mut room: usize,
    skip: impl Fn(&str, &SyncEntry) -> bool,
) -> Plan {
    let (mut plan, mut edited) = (Plan::default(), Vec::new());
    for (path, entry) in remote {
        if skip(path, entry) {
            continue;
        }
        // A file that moves needs no room, which shows only at the end.
        match judge(index, path, entry, usize::MAX) {
            Verdict::Settled => plan.settled.push(path.clone()),
            Verdict::NoRoom => plan.left_out = Some(path.clone()),
            Verdict::Do(action) => {
                let kept = matches!(&action, Action::Adopt { entry, .. } if !entry.deleted);
                if entry.deleted && kept {
                    edited.push((path, entry));
                }
                plan.actions.push(action);
            }
        }
    }
    follow(index, &mut plan.actions, edited);
    let mut actions = pair(std::mem::take(&mut plan.actions));
    // Files that end make room for others.
    room += actions.iter().filter(|action| action.removes()).count();
    let mut bulk = index.room().bulk;
    actions.retain_mut(|action| {
        if !fits(index, action, &mut bulk) {
            let path = action.path().to_owned();
            if action.wants().is_some() {
                plan.too_long.get_or_insert_with(|| path.clone());
            }
            plan.settled.push(path);
            return false;
        }
        if !action.adds() {
            return true;
        }
        if room == 0 {
            plan.left_out = Some(action.path().to_owned());
            return false;
        }
        room -= 1;
        true
    });
    plan.actions = actions;
    plan
}

/// Whether the list has room for what others tell about the history of a file.
/// Without it nothing is lost: a file stays where it is, and its end is noted as
/// one that happened here.
fn fits(index: &Index, action: &mut Action, room: &mut usize) -> bool {
    let more = action.bulk(index);
    if more == 0 {
        return true;
    }
    let known = index.get(action.path()).map(|record| &record.entry);
    match (action, known) {
        // A file that never was here. Whoever has it hears of its end from the
        // others.
        (Action::Delete { .. }, None) => false,
        _ if more <= *room => {
            *room -= more;
            true
        }
        (
            Action::Delete {
                entry,
                replaces: Some(_),
                ..
            },
            Some(known),
        ) => {
            *entry = known.removed(entry.origin, index.writer(), entry.mtime_ms);
            true
        }
        _ => false,
    }
}

/// The name of a file that ends, and its last entry.
type Ending = (String, SyncEntry);

/// Finds files that changed here while the other device changed the case of
/// their names, or of a folder's. Many disks have no place for both names, so
/// the file here moves along. Otherwise every device would wait for another one.
/// Each file comes with the end of its name on the other device.
fn follow(index: &Index, actions: &mut Vec<Action>, edited: Vec<(&String, &SyncEntry)>) {
    if edited.is_empty() {
        return;
    }
    let edited = edited.into_iter();
    let mut edited: HashMap<_, _> = edited.map(|file| (names::folded(file.0), file)).collect();
    let (mut moved, mut asides) = (HashSet::new(), Vec::new());
    for action in actions.iter_mut() {
        let Action::Pull {
            path,
            entry,
            replaces: None,
            from: from @ None,
            ..
        } = action
        else {
            continue;
        };
        let Some((old, end)) = edited.remove(&names::folded(path)) else {
            continue;
        };
        let Some(here) = index.get(old).map(|record| &record.entry) else {
            continue;
        };
        let version = here.version.merged(&end.version);
        let gone = SyncEntry {
            version: version.bumped(index.writer()),
            ..end.clone()
        };
        let old_name = Some(Box::new((old.clone(), gone)));
        // Whether the new name was all that this device had not seen. Then the
        // change here is one of the text that has the new name.
        if end.sha256 == entry.sha256 && end.version.ahead_of(&here.version) == 1 {
            // Each name has its own count. A device that sees a number of its
            // own that it never gave to this name takes its list for an old one.
            *entry = SyncEntry {
                version: entry.version.bumped(index.writer()),
                rights: here.rights.max(entry.rights),
                ..here.clone()
            };
            *from = old_name;
        } else if let Some(aside) = second_name(path, here, index)
            && index.get(&aside).is_none()
        {
            asides.push(Action::Pull {
                path: aside,
                entry: aside_entry(here),
                replaces: None,
                from: old_name,
                unheard: false,
                hurry: false,
            });
        } else {
            continue;
        }
        moved.insert(old);
    }
    actions.retain(|action| !matches!(action, Action::Adopt { path, .. } if moved.contains(path)));
    actions.append(&mut asides);
}

/// Finds files that only move: one name ends, and a new one has the same
/// content. Then nothing is sent or copied, and the file is never away.
fn pair(actions: Vec<Action>) -> Vec<Action> {
    if !actions.iter().any(Action::removes) || !actions.iter().any(Action::adds) {
        return actions;
    }
    // First the names that only differ in case. On many disks the old one is in
    // the way of the new one.
    let (mut alike, mut others) = (HashMap::new(), Vec::new());
    let mut ending: BTreeMap<Sha, Vec<Ending>> = BTreeMap::new();
    for action in actions {
        match action {
            Action::Delete {
                path,
                entry,
                replaces: Some(content),
            } => {
                let twins = (content, names::folded(&path));
                if let Some(other) = alike.insert(twins, (path, entry)) {
                    ending.entry(content).or_default().push(other);
                }
            }
            other => others.push(other),
        }
    }
    for action in &mut others {
        if let Some((path, content, from @ None)) = action.new_name() {
            *from = alike.remove(&(content, names::folded(path))).map(Box::new);
        }
    }
    for ((content, _), old) in alike {
        ending.entry(content).or_default().push(old);
    }
    // They are taken from the end.
    for all in ending.values_mut() {
        all.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    }
    for action in &mut others {
        if let Some((path, content, from @ None)) = action.new_name()
            && let Some(all) = ending.get_mut(&content)
        {
            // A file cannot move to a place inside itself. On many disks that does
            // not depend on the case.
            let new = names::folded(path);
            let nested = |(old, _): &mut Ending| {
                let old = names::folded(old);
                names::inside(&old, &new) || names::inside(&new, &old)
            };
            *from = all.pop_if(|old| !nested(old)).map(Box::new);
        }
    }
    let rest = ending.into_iter().flat_map(|(content, all)| {
        all.into_iter().map(move |(path, entry)| Action::Delete {
            path,
            entry,
            replaces: Some(content),
        })
    });
    others.extend(rest);
    others
}

#[cfg(test)]
mod tests {
    use super::super::entry::tests::{A, B, clock, device, gone, live};
    use super::super::index::MAX_BULK;
    use super::super::index::tests::{index, long, set_most, update};
    use super::*;

    /// A folder can have 100,000 files, and all of them can be new at once.
    #[test]
    fn a_planned_step_takes_little_memory() {
        assert!(size_of::<Action>() <= 152);
        assert!(size_of::<super::super::disk::Found>() <= 56);
    }

    #[test]
    fn the_name_of_a_second_file_is_readable_short_and_unique() {
        let loser = live(b"other", 1_735_000_000_123, A, &[(A, 1)]);
        let empty = Index::default();
        let name = |path: &str| second_name(path, &loser, &empty).expect("name");
        let path = name("notes/readme.md");
        assert_eq!(path, "notes/readme.conflict-01234567-1735000000.md");
        assert_eq!(name("Makefile"), "Makefile.conflict-01234567-1735000000");
        for long in [
            format!("{}.txt", "é".repeat(95)),
            format!("a.{}", "é".repeat(98)),
            format!("{}.txt", "x. ".repeat(60)),
        ] {
            let second = name(&long);
            assert!(validate_rel_path(&second).is_some() && second.len() <= 200);
            assert!(!long.ends_with(".txt") || second.ends_with(".txt"));
        }

        let other = live(b"different", 1_735_000_000_000, A, &[(A, 1)]);
        let taken = index(&[(&path, other)]);
        let next = second_name("notes/readme.md", &loser, &taken).expect("name");
        assert!(next.starts_with("notes/readme.conflict-01234567-1735000000-"));
        assert!(next.ends_with(".md") && next != path);
        let same = index(&[(&path, loser.clone())]);
        assert_eq!(second_name("notes/readme.md", &loser, &same), Some(path));
    }

    fn act(local: Option<&SyncEntry>, remote: &SyncEntry) -> Verdict {
        let known = local.map(|entry| ("a.txt", entry.clone()));
        judge(&index(known.as_slice()), "a.txt", remote, 1)
    }

    #[test]
    fn newer_versions_replace_older_ones() {
        let path = || "a.txt".to_owned();
        let v1 = live(b"v1", 1000, A, &[(A, 1)]);
        let v3 = live(b"v3", 3000, A, &[(A, 3)]);
        let del = gone(b"v3", 4000, B, &[(A, 3), (B, 1)]);
        let pull = |entry: &SyncEntry, replaces| {
            Verdict::Do(Action::Pull {
                path: path(),
                entry: entry.clone(),
                replaces,
                from: None,
                unheard: false,
                hurry: false,
            })
        };
        let delete = |replaces| {
            Verdict::Do(Action::Delete {
                path: path(),
                entry: del.clone(),
                replaces,
            })
        };
        assert_eq!(act(None, &v1), pull(&v1, None));
        // The other device changed it twice while this one was offline.
        assert_eq!(act(Some(&v1), &v3), pull(&v3, Some(v1.sha256)));
        assert_eq!(act(Some(&v3), &v1), Verdict::Settled);
        assert_eq!(act(Some(&v3), &v3), Verdict::Settled);
        assert_eq!(act(Some(&v3), &del), delete(Some(v3.sha256)));
        assert_eq!(act(None, &del), delete(None));
        let back = live(b"back", 5000, A, &[(A, 4), (B, 1)]);
        assert_eq!(act(Some(&del), &back), pull(&back, None));
        // Saved again without a change.
        let again = live(b"v3", 9000, A, &[(A, 4)]);
        let Verdict::Do(Action::Adopt { entry, .. }) = act(Some(&v3), &again) else {
            panic!("the content is here already");
        };
        assert_eq!(entry, again);
        // A full folder takes changes, but no more files.
        let full = index(&[("a.txt", v1.clone())]);
        assert_eq!(judge(&full, "b.txt", &v1, 0), Verdict::NoRoom);
        assert_eq!(judge(&full, "a.txt", &v3, 0), pull(&v3, Some(v1.sha256)));
    }

    /// What an action does to the list.
    fn apply(index: &mut Index, action: Action) {
        match action {
            Action::Adopt { path, entry } | Action::Delete { path, entry, .. } => {
                index.put(update(&path, entry));
            }
            Action::Pull {
                path, entry, from, ..
            } => {
                index.put(update(&path, entry));
                if let Some((old, gone)) = from.map(|old| *old) {
                    index.put(update(&old, gone));
                }
            }
            Action::Yield {
                path,
                winner,
                loser,
                aside,
            }
            | Action::Keep {
                path,
                winner,
                loser,
                aside,
            } => {
                let there = index.get(&aside).map(|record| record.entry.clone());
                let second = match &there {
                    Some(there) => aside_over(&loser, there, index.writer()),
                    None => aside_entry(&loser),
                };
                index.put(update(&aside, second));
                index.put(update(&path, winner));
            }
        }
    }

    /// Lets two devices act on each other's entries until nothing is left.
    fn converge(a: SyncEntry, b: SyncEntry) -> (Index, Index) {
        let (mut on_a, mut on_b) = (index(&[("doc.md", a)]), index(&[("doc.md", b)]));
        for _ in 0..6 {
            for here in [true, false] {
                let (local, remote) = if here {
                    (&mut on_a, &on_b)
                } else {
                    (&mut on_b, &on_a)
                };
                let all: Vec<_> = remote
                    .iter()
                    .map(|(p, r)| (p.to_string(), r.entry.clone()))
                    .collect();
                for (path, entry) in all {
                    match judge(local, &path, &entry, 10) {
                        Verdict::Settled => {}
                        Verdict::NoRoom => panic!("there is room"),
                        Verdict::Do(action) => apply(local, action),
                    }
                }
            }
        }
        for (x, y) in [(&on_a, &on_b), (&on_b, &on_a)] {
            let all: BTreeMap<_, _> = y
                .iter()
                .map(|(p, r)| (p.to_string(), r.entry.clone()))
                .collect();
            let done = plan(x, &all, 10, |_, _| false);
            assert!(done.actions.is_empty(), "still busy: {done:?}");
            assert_eq!(done.settled.len(), all.len());
        }
        assert_eq!(on_a.summary(), on_b.summary());
        (on_a, on_b)
    }
    fn contents(index: &Index) -> Vec<Sha> {
        let live = index.iter().filter(|(_, r)| !r.entry.deleted);
        let mut all: Vec<_> = live.map(|(_, r)| r.entry.sha256).collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn two_edits_at_once_both_survive_everywhere() {
        let mut both = [Sha::of(b"from-a"), Sha::of(b"from-b")];
        both.sort_unstable();
        let edit_a = |ms, v: &[(&str, u64)]| live(b"from-a", ms, A, v);
        let edit_b = |ms, v: &[(&str, u64)]| live(b"from-b", ms, B, v);
        for (a, b) in [
            (edit_a(5000, &[(A, 2)]), edit_b(6000, &[(A, 1), (B, 1)])),
            (edit_a(7000, &[(A, 2)]), edit_b(6000, &[(A, 1), (B, 1)])),
            (edit_a(6000, &[(A, 2)]), edit_b(6000, &[(A, 1), (B, 1)])),
            // Restored from a backup and then changed: the same clock twice.
            (edit_a(5000, &[(A, 2)]), edit_b(6000, &[(A, 2)])),
            (
                edit_a(7000, &[(A, 2), (B, 1)]),
                edit_b(6000, &[(A, 2), (B, 1)]),
            ),
        ] {
            let newest = if a.mtime_ms > b.mtime_ms { &a } else { &b }.sha256;
            let (on_a, on_b) = converge(a, b);
            assert_eq!(contents(&on_a), both);
            assert_eq!(contents(&on_b), both);
            assert_eq!(on_a.get("doc.md").map(|r| r.entry.sha256), Some(newest));
        }
    }

    #[test]
    fn an_edit_survives_a_deletion_at_the_same_time() {
        let edit = live(b"keep", 3500, A, &[(A, 4)]);
        let del = gone(b"v3", 4000, B, &[(A, 3), (B, 1)]);
        let Verdict::Do(Action::Adopt { entry, .. }) = act(Some(&edit), &del) else {
            panic!("the edit stays");
        };
        assert_eq!(entry.version, clock(&[(A, 4), (B, 1)]));
        assert_eq!(entry.sha256, edit.sha256);
        // The same after a backup made both clocks equal.
        let same = gone(b"v3", 4000, B, &[(A, 4)]);
        for del in [del, same] {
            for (a, b) in [(edit.clone(), del.clone()), (del, edit.clone())] {
                let (on_a, on_b) = converge(a, b);
                assert_eq!(contents(&on_a), [edit.sha256]);
                assert_eq!(contents(&on_b), [edit.sha256]);
            }
        }
    }

    #[test]
    fn a_random_history_always_converges_without_losing_an_edit() {
        // Every pair of versions that two changes on each side can lead to.
        let versions: Vec<Vec<(&str, u64)>> = (0..3u64)
            .flat_map(|a| (0..3u64).map(move |b| (a, b)))
            .filter(|(a, b)| a + b > 0)
            .map(|(a, b)| {
                [(A, a), (B, b)]
                    .into_iter()
                    .filter(|(_, n)| *n > 0)
                    .collect()
            })
            .collect();
        for one in &versions {
            for two in &versions {
                for (x, y) in [(b"one", b"two"), (b"one", b"one")] {
                    for (dead_x, dead_y) in [(false, false), (true, false), (true, true)] {
                        let make = |data: &[u8], dead: bool, ms, origin, v: &[_]| {
                            if dead {
                                gone(data, ms, origin, v)
                            } else {
                                live(data, ms, origin, v)
                            }
                        };
                        let a = make(x, dead_x, 10, A, one);
                        let b = make(y, dead_y, 20, B, two);
                        let order = a.version.compare(&b.version);
                        let (on_a, on_b) = converge(a.clone(), b.clone());
                        assert_eq!(contents(&on_a), contents(&on_b));
                        let kept = contents(&on_a);
                        if !matches!(order, Order::RemoteDominates) && !a.deleted {
                            assert!(kept.contains(&a.sha256), "{a:?} {b:?}");
                        }
                        if !matches!(order, Order::LocalDominates) && !b.deleted {
                            assert!(kept.contains(&b.sha256), "{a:?} {b:?}");
                        }
                    }
                }
            }
        }
    }

    fn entries(index: &Index) -> BTreeMap<String, SyncEntry> {
        let all = index.iter();
        all.map(|(path, record)| (path.to_string(), record.entry.clone()))
            .collect()
    }
    /// Lets one device act on everything that another one has. Returns whether
    /// there was something to do.
    fn hear(index: &mut Index, other: &Index) -> bool {
        let sent = entries(other);
        if sent.iter().any(|(path, entry)| index.is_stale(path, entry)) {
            index.renew().expect("random");
        }
        let plan = plan(index, &sent, 100, |_, _| false);
        let busy = !plan.actions.is_empty();
        plan.actions.into_iter().for_each(|a| apply(index, a));
        busy
    }

    /// Three devices edit, rename and delete files. They may also lose their
    /// lists and go back to backups. Returns what is left and what has to be.
    fn a_hard_life(seed: u64, losses: bool) -> (Vec<Index>, Vec<Sha>) {
        const NAMES: [&str; 4] = ["doc", "Doc", "dir/doc", "other"];
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let fresh = |old: Vec<Device>| {
            let mut index = Index::default();
            index.set_writers(old);
            index.renew().expect("random");
            index
        };
        let own = [A, B, "00112233445566ff"].map(device);
        let mut all: Vec<_> = own.iter().map(|_| fresh(Vec::new())).collect();
        let mut backups = own.map(|_| None);
        let (mut written, mut over) = (Vec::new(), Vec::new());
        let mut history = vec![format!("seed {seed}")];
        // Without losses nobody meets a number of its own that it does not know.
        let sound = |index: &Index, sent: &Index, history: &[String]| {
            for (path, record) in sent.iter().filter(|_| !losses) {
                let (known, sent) = (index.get(path).map(|r| &r.entry), &record.entry);
                let bad = match known {
                    Some(known) => index.forgot(&known.version, &sent.version),
                    None => index.is_stale(path, sent),
                };
                let own = index.writers();
                assert!(!bad, "{path} for {own:?}: {known:?} {sent:?} {history:#?}");
            }
        };
        for n in 0..24 {
            let (at, name) = (random(3), NAMES[random(4)]);
            let index = &mut all[at];
            let writer = index.writer();
            let next = |index: &Index, name: &str| match index.get(name) {
                Some(record) => record.entry.version.bumped(writer),
                None => Clock::first(writer),
            };
            let here = index.get(name).map(|record| record.entry.clone());
            let here = here.filter(|entry| !entry.deleted);
            let what = random(if losses { 16 } else { 13 });
            history.push(format!("{n}: {at} does {what} with {name}"));
            match what {
                0..4 => {
                    over.extend(here.map(|entry| entry.sha256));
                    let text = format!("text {n}");
                    let ms = random(500) as u64 * 1000;
                    let mut entry = live(text.as_bytes(), ms, A, &[]);
                    (entry.origin, entry.version) = (own[at], next(index, name));
                    written.push(entry.sha256);
                    index.put(update(name, entry));
                }
                4 => {
                    if let Some(entry) = here {
                        over.push(entry.sha256);
                        index.put(update(name, entry.removed(own[at], writer, 1)));
                    }
                }
                5..8 => {
                    let new_name = NAMES[random(4)];
                    history.push(format!("  new name {new_name}"));
                    if let Some(mut entry) = here.filter(|_| !index.is_live(new_name)) {
                        index.put(update(name, entry.removed(own[at], writer, 1)));
                        (entry.origin, entry.version) = (own[at], next(index, new_name));
                        index.put(update(new_name, entry));
                    }
                }
                13 => backups[at] = Some((entries(index), index.writers().to_vec())),
                14 => {
                    if let Some((files, writers)) = backups[at].clone() {
                        // What only this device had is gone. That is no surprise.
                        let mut lost = contents(index);
                        *index = fresh(writers);
                        for (path, entry) in files {
                            index.put(update(&path, entry));
                        }
                        lost.retain(|text| all.iter().all(|i| !contents(i).contains(text)));
                        over.extend(lost);
                    }
                }
                15 => {
                    // Only the list is lost. A scan finds the files again.
                    let files = entries(index);
                    *index = fresh(Vec::new());
                    for (path, mut entry) in files.into_iter().filter(|(_, e)| !e.deleted) {
                        (entry.version, entry.origin) = (Clock::first(index.writer()), own[at]);
                        index.put(update(&path, entry));
                    }
                }
                _ => {
                    let other = (at + 1 + random(2)) % 3;
                    let sent = index_of(&all[other]);
                    sound(&all[at], &sent, &history);
                    hear(&mut all[at], &sent);
                    let now = entries(&all[at]);
                    let now = now.iter().map(|(p, e)| (p, e.deleted, &e.version));
                    history.push(format!("  hears {other}: {:?}", now.collect::<Vec<_>>()));
                }
            }
        }
        let mut rounds = 0;
        while (0..9).fold(false, |busy, pair| {
            let (to, from) = (pair / 3, pair % 3);
            let sent = index_of(&all[from]);
            sound(&all[to], &sent, &history);
            to != from && hear(&mut all[to], &sent) || busy
        }) {
            rounds += 1;
            assert!(rounds < 30, "seed {seed} never comes to an end");
        }
        written.retain(|text| !over.contains(text));
        (all, written)
    }
    fn index_of(other: &Index) -> Index {
        let mut index = Index::default();
        for (path, entry) in entries(other) {
            index.put(update(&path, entry));
        }
        index
    }

    fn nothing_is_lost(losses: bool) {
        for seed in 1..4000 {
            let (all, needed) = a_hard_life(seed, losses);
            for index in &all {
                let kept = contents(index);
                let lost = needed.iter().find(|text| !kept.contains(text));
                assert_eq!(lost, None, "seed {seed}");
                assert_eq!(index.summary(), all[0].summary(), "seed {seed}");
            }
        }
    }

    #[test]
    fn no_work_is_lost_when_files_change_and_move_at_the_same_time() {
        nothing_is_lost(false);
    }

    #[test]
    fn no_work_is_lost_when_lists_are_lost_or_come_from_a_backup() {
        nothing_is_lost(true);
    }

    #[test]
    fn a_list_from_a_backup_makes_no_old_text_win() {
        let writers = |n: u64| vec![device(A), device(&format!("{n:016x}"))];
        let old = live(b"old", 1000, A, &[(A, 1)]);
        let mut index = index(&[("a.txt", old.clone())]);
        index.set_writers(writers(7));
        // The other device has what was written here after the backup.
        let newer = live(b"newer", 2000, A, &[(A, 3)]);
        let act = |sent: &SyncEntry| judge(&index, "a.txt", sent, 1);
        let Verdict::Do(Action::Yield { winner, loser, .. }) = act(&newer) else {
            panic!("both have to stay");
        };
        assert_eq!((winner.sha256, loser.sha256), (newer.sha256, old.sha256));
        assert_eq!(
            newer.version.compare(&winner.version),
            Order::RemoteDominates
        );
        // The same if it was deleted here after the backup.
        let end = gone(b"newer", 2000, A, &[(A, 3)]);
        assert!(
            matches!(act(&end), Verdict::Do(Action::Adopt { entry, .. }) if !entry.deleted),
            "a file that came back stays"
        );
        // What others did needs no second file.
        let theirs = live(b"theirs", 2000, B, &[(A, 1), (B, 4)]);
        assert!(matches!(
            act(&theirs),
            Verdict::Do(Action::Pull { entry, .. }) if entry == theirs
        ));
        // The number in use shows up elsewhere, so a new one is needed.
        let mine = device(&format!("{:016x}", 7));
        let mut stale = newer.clone();
        stale.version = newer.version.bumped(mine);
        assert!(index.is_stale("a.txt", &stale) && index.is_stale("never seen", &stale));
        assert!(!index.is_stale("a.txt", &newer) && !index.is_stale("a.txt", &old));
    }

    #[test]
    fn second_files_are_known_by_their_names() {
        let loser = live(b"one", 7_000, A, &[(A, 1)]);
        for path in ["a.txt", "docs/a", "docs.conflict/x.tar.gz", "\u{e9}.md"] {
            let second = second_name(path, &loser, &index(&[])).expect("a name");
            let longer = longer_name(&second, &loser).expect("a name");
            assert!(is_second(&second) && is_second(&longer), "{second}");
            assert!(!is_second(path), "{path}");
        }
        for other in [
            "my.conflict-notes.txt",
            "x.conflict-01234567-1/a",
            "a.conflict-0123456z-1",
        ] {
            assert!(!is_second(other), "{other}");
        }
    }

    #[test]
    fn second_files_with_the_same_name_are_never_mixed_up() {
        let [one, two] = [b"one", b"two"].map(|text| aside_entry(&live(text, 7, A, &[(A, 1)])));
        // One of them is removed on another device.
        let end = one.removed(device(B), device(B), 9);
        let kept = judge(&index(&[("x", two.clone())]), "x", &end, 1);
        assert!(matches!(kept, Verdict::Do(Action::Adopt { entry, .. }) if !entry.deleted));
        let gone = judge(&index(&[("x", one.clone())]), "x", &end, 1);
        assert!(matches!(gone, Verdict::Do(Action::Delete { .. })));

        // It ended because it got its first name back there. Then it lost again.
        let again = aside_entry(&live(b"one", 7, A, &[(A, 1), (B, 1)]));
        assert_eq!(one.version.compare(&again.version), Order::RemoteDominates);
        let kept = judge(&index(&[("x", again.clone())]), "x", &end, 1);
        assert!(matches!(kept, Verdict::Do(Action::Adopt { entry, .. }) if !entry.deleted));
        // Also if the last one is still there, or its end is known by now.
        let loser = live(b"one", 7, A, &[(A, 1), (B, 1)]);
        for there in [&one, &end] {
            let now = aside_over(&loser, there, device(A));
            assert!(!now.deleted && now.same_content(&one));
            assert_ne!(now.version.compare(&end.version), Order::RemoteDominates);
            assert_eq!(now.version.compare(&there.version), Order::LocalDominates);
        }
        // Nothing new happened, so the end counts.
        let same = aside_over(&live(b"one", 7, A, &[(A, 1)]), &one, device(A));
        assert_eq!(same.version, one.version);
    }

    fn planned(known: &[(&str, SyncEntry)], sent: &[(&str, SyncEntry)]) -> Vec<Action> {
        planned_with_room(known, sent, 0)
    }
    fn planned_with_room(
        known: &[(&str, SyncEntry)],
        sent: &[(&str, SyncEntry)],
        room: usize,
    ) -> Vec<Action> {
        let sent = sent.iter().map(|(path, e)| ((*path).to_owned(), e.clone()));
        let sent: BTreeMap<_, _> = sent.collect();
        plan(&index(known), &sent, room, |_, _| false).actions
    }
    fn moves(actions: &[Action]) -> Vec<(&str, &str)> {
        let moves = actions.iter();
        moves
            .filter_map(|action| Some((action.old_name()?, action.path())))
            .collect()
    }

    #[test]
    fn a_file_that_moves_is_neither_sent_nor_removed() {
        let (one, two) = (
            |n| live(b"one", n, A, &[(A, 1)]),
            live(b"two", 1, A, &[(A, 1)]),
        );
        let end = |data: &[u8]| gone(data, 5, B, &[(A, 1), (B, 1)]);
        let new = |data: &[u8]| live(data, 1, B, &[(B, 1)]);
        let new_one = || new(b"one");
        // It needs no room, even in a full folder.
        let all = planned(
            &[("a", one(1)), ("b", two.clone())],
            &[("a", end(b"one")), ("c", new(b"one")), ("d", new(b"three"))],
        );
        assert_eq!(moves(&all), [("a", "c")]);
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].wants().is_none() && !all[0].adds());
        assert_eq!(all[0].ending(), Some(("a", &Sha::of(b"one"))));

        // Names that only differ in case belong together.
        let all = planned(
            &[("Docs/x", one(1)), ("Docs/y", one(2)), ("Docs/z", one(3))],
            &[
                ("Docs/x", end(b"one")),
                ("Docs/y", end(b"one")),
                ("Docs/z", end(b"one")),
                ("docs/z", new(b"one")),
                ("docs/y", new(b"one")),
                ("docs/x", new(b"one")),
            ],
        );
        let pairs = [
            ("Docs/x", "docs/x"),
            ("Docs/y", "docs/y"),
            ("Docs/z", "docs/z"),
        ];
        assert_eq!(moves(&all), pairs);

        // Something else is there, or the place is inside the file itself.
        let all = planned(
            &[("a", one(1)), ("b", two)],
            &[("a", end(b"one")), ("a/x", new(b"one"))],
        );
        assert!(moves(&all).is_empty());
        assert!(all.iter().any(|a| matches!(a, Action::Delete { .. })));
        for (old, new) in [("h", "H/h"), ("H/h", "h"), ("a/Page", "A/page/x")] {
            let all = planned(&[(old, one(1))], &[(old, end(b"one")), (new, new_one())]);
            assert!(moves(&all).is_empty(), "{old} to {new}: {all:?}");
        }
    }

    #[test]
    fn a_change_here_follows_a_name_that_changed_its_case() {
        let edited = live(b"edited", 9, A, &[(A, 2), (B, 1)]);
        let end = |data: &[u8]| gone(data, 5, B, &[(A, 1), (B, 2)]);
        let new = |data: &[u8]| live(data, 1, B, &[(B, 1)]);
        let plan = |new_name: &str, data: &[u8]| {
            let sent = [("Docs/a", end(b"one")), (new_name, new(data))];
            planned_with_room(&[("Docs/a", edited.clone())], &sent, 1)
        };
        let all = plan("docs/A", b"one");
        assert_eq!((all.len(), moves(&all)), (1, vec![("Docs/a", "docs/A")]));
        let Action::Pull { entry, from, .. } = &all[0] else {
            panic!("{all:?}");
        };
        let old_name = &from.as_ref().expect("it moves").1;
        assert_eq!((entry.sha256, entry.deleted), (edited.sha256, false));
        // The other device simply takes both, without a second file.
        let theirs = [("Docs/a", end(b"one")), ("docs/A", new(b"one"))];
        let mut other = index(&theirs);
        other.set_writers(vec![device(B)]);
        assert!(matches!(
            judge(&other, "docs/A", entry, 1),
            Verdict::Do(Action::Pull {
                replaces: Some(_),
                ..
            })
        ));
        let Verdict::Do(Action::Adopt { entry: ended, .. }) = judge(&other, "Docs/a", old_name, 1)
        else {
            panic!("it is gone for both");
        };
        assert_eq!((&ended, ended.deleted), (old_name, true));
        // Another name leaves room for both.
        let all = plan("docs/b", b"one");
        assert!(moves(&all).is_empty() && all.len() == 2, "{all:?}");
        // The other text is not the one that changed here. Both stay.
        let all = plan("docs/a", b"other");
        let aside = "docs/a.conflict-01234567-0";
        assert_eq!((all.len(), moves(&all)), (2, vec![("Docs/a", aside)]));
        assert!(all.iter().any(|a| a.adds() && a.path() == "docs/a"));
        // It changed there as well, before it got the new name.
        let end = gone(b"one", 5, B, &[(A, 1), (B, 3)]);
        let sent = [("Docs/a", end), ("docs/a", new(b"one"))];
        let all = planned_with_room(&[("Docs/a", edited.clone())], &sent, 1);
        assert_eq!((all.len(), moves(&all)), (2, vec![("Docs/a", aside)]));
    }

    /// Files that end make room for new ones, also if none of them has moved.
    #[test]
    fn a_full_folder_can_be_replaced_as_a_whole() {
        let (mut index, mut sent) = (Index::default(), BTreeMap::new());
        set_most(&mut index, 20);
        for i in 0..20 {
            let old = format!("old {i}");
            index.put(update(
                &format!("old/{i}"),
                live(old.as_bytes(), 1, A, &[(A, 1)]),
            ));
            let end = gone(old.as_bytes(), 1, B, &[(A, 1), (B, 1)]);
            sent.insert(format!("old/{i}"), end);
            let new = format!("new {i}");
            sent.insert(format!("new/{i}"), live(new.as_bytes(), 1, B, &[(B, 1)]));
        }
        let all = plan(&index, &sent, index.room().files, |_, _| false);
        assert_eq!((all.actions.len(), all.left_out), (40, None));
        sent.insert("new/more".into(), live(b"more", 1, B, &[(B, 1)]));
        let all = plan(&index, &sent, index.room().files, |_, _| false);
        assert_eq!(
            (all.actions.len(), all.left_out),
            (40, Some("new/more".into()))
        );
    }

    fn runs(entry: SyncEntry, changes: usize) -> SyncEntry {
        let rights = (0..changes).fold(entry.rights, |rights, _| {
            let mut now = rights.rights();
            now.executable = !now.executable;
            rights.changed(now)
        });
        SyncEntry { rights, ..entry }
    }

    /// Somebody changes the rights, and somebody else the content.
    #[test]
    fn rights_and_content_change_without_a_conflict() {
        let old = live(b"one", 1, A, &[(A, 1)]);
        let newer = live(b"two", 2, B, &[(A, 1), (B, 1)]);
        let end = gone(b"one", 2, B, &[(A, 1), (B, 1)]);
        for theirs in [old.clone(), newer.clone(), end] {
            for (mine, yours) in [(1, 0), (0, 1), (1, 2), (3, 2), (2, 2)] {
                let (on_a, on_b) = converge(runs(old.clone(), mine), runs(theirs.clone(), yours));
                assert_eq!(on_a.len(), 1, "{theirs:?}");
                let [a, b] = [&on_a, &on_b].map(|index| index.get("doc.md").map(|r| &r.entry));
                assert_eq!(a, b);
                let changes = runs(old.clone(), mine.max(yours));
                assert_eq!(a.map(|entry| entry.rights), Some(changes.rights));
                assert_eq!(a.map(|entry| entry.sha256), Some(theirs.sha256));
            }
        }
        // Two contents at once still make two files. Both have the same rights.
        let mine = live(b"mine", 3, A, &[(A, 2)]);
        let (on_a, on_b) = converge(runs(mine, 1), newer);
        assert_eq!(contents(&on_a), contents(&on_b));
        assert_eq!(on_a.len(), 2);
        let all = [&on_a, &on_b].map(|index| {
            let rights = index
                .iter()
                .map(|(_, r)| r.entry.rights.rights().executable);
            rights.collect::<Vec<_>>()
        });
        assert_eq!(all, [[true, true], [true, true]]);
    }

    /// A guest can tell of files that nobody has, with a history as long as it
    /// likes. That must not fill the memory and the disk of the others.
    #[test]
    fn a_long_history_from_others_has_its_limits() {
        const EACH: usize = 1024;
        let mut index = index(&[]);
        index.set_writers(vec![device(A)]);
        let most = |entry| long(entry, EACH, u64::MAX);
        let hear = |index: &mut Index, sent: BTreeMap<String, SyncEntry>| {
            let mut done = plan(index, &sent, 100_000, |_, _| false);
            let actions = std::mem::take(&mut done.actions);
            assert_eq!(actions.len() + done.settled.len(), sent.len());
            actions.into_iter().for_each(|action| apply(index, action));
            done.too_long
        };
        let all = |count: usize, entry: SyncEntry| -> BTreeMap<_, _> {
            (0..count)
                .map(|i| (format!("f{i}"), entry.clone()))
                .collect()
        };
        let none = hear(&mut index, all(3000, most(gone(b"x", 1, B, &[]))));
        assert_eq!((index.len(), none), (0, None));
        // A usual one is remembered.
        hear(&mut index, all(10, gone(b"x", 1, B, &[(B, 2)])));
        assert_eq!(index.len(), 10);

        // Real files get their share of the list, and not more.
        let new = hear(&mut index, all(3000, most(live(b"x", 1, B, &[]))));
        let taken = index.live();
        assert!((500..2500).contains(&taken) && index.weight() < 2 * MAX_BULK);
        assert!(new.is_some_and(|path| !index.is_live(&path)));
        assert!(index.room().bulk < 40_000);

        // Everything of usual length goes on, whatever is full.
        let usual = live(b"y", 2, B, &[(A, 1), (B, 1)]);
        let sent = BTreeMap::from([("new".to_owned(), usual.clone())]);
        assert_eq!(hear(&mut index, sent), None);
        assert!(index.is_live("new"));
        // So does the end of a file, and it says so to the others.
        let longer = |entry: SyncEntry| SyncEntry {
            version: long(entry.clone(), 1020, u64::MAX)
                .version
                .merged(&entry.version),
            ..entry
        };
        let end = longer(gone(b"y", 3, B, &[(A, 1), (B, 2)]));
        let before = index.room().bulk;
        hear(&mut index, BTreeMap::from([("new".to_owned(), end)]));
        let entry = &index.get("new").expect("it is known").entry;
        assert!(entry.deleted && entry.version.compare(&usual.version) == Order::LocalDominates);
        assert_eq!(index.room().bulk, before);
        // Somebody who only makes histories longer gets no answer.
        let known = index.get("new").expect("it is known").entry.clone();
        let sent = BTreeMap::from([("new".to_owned(), longer(known.clone()))]);
        hear(&mut index, sent);
        assert_eq!(index.get("new").map(|r| &r.entry), Some(&known));
    }

    #[test]
    fn many_files_with_the_same_content_move_quickly() {
        let entry = live(b"", 1, A, &[(A, 1)]);
        let (mut index, mut sent) = (Index::default(), BTreeMap::new());
        for i in 0..50_000 {
            index.put(update(&format!("old/{i}"), entry.clone()));
            sent.insert(format!("old/{i}"), gone(b"", 1, B, &[(A, 1), (B, 1)]));
            sent.insert(format!("new/{i}"), live(b"", 1, B, &[(B, 1)]));
        }
        let plan = plan(&index, &sent, 0, |_, _| false);
        assert_eq!(moves(&plan.actions).len(), 50_000);
        assert_eq!(plan.actions.len(), 50_000);
    }
}
