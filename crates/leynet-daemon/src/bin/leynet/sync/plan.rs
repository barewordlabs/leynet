//! Decides what a device has to do about the entries that another one sent.

use std::collections::BTreeMap;

use super::entry::{Clock, Order, Sha, SyncEntry, validate_rel_path};
use super::index::{Index, MAX_ENTRIES};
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
        loser: SyncEntry,
        aside: String,
    },
    /// Keep the version here and get the other one under a second name.
    Keep {
        path: String,
        winner: SyncEntry,
        loser: SyncEntry,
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
    /// The content that has to arrive first.
    pub fn wants(&self) -> Option<&SyncEntry> {
        match self {
            Self::Adopt { .. } | Self::Delete { .. } => None,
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
pub fn judge(index: &Index, path: &str, remote: &SyncEntry, room: usize) -> Verdict {
    let path = || path.to_owned();
    let pull = |entry: SyncEntry, replaces: Option<Sha>| {
        if replaces.is_none() && room == 0 {
            return Verdict::NoRoom;
        }
        Verdict::Do(Action::Pull {
            path: path(),
            entry,
            replaces,
        })
    };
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
    let local = &record.entry;
    let order = local.version.compare(&remote.version);
    if order == Order::LocalDominates || order == Order::Equal && local.same_content(remote) {
        return Verdict::Settled;
    }
    if order == Order::RemoteDominates {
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
        if order == Order::Equal {
            version = version.bumped(winner.origin);
        }
        SyncEntry {
            version,
            ..entry.clone()
        }
    };
    match (local.deleted, remote.deleted) {
        _ if local.same_content(remote) => adopt(merged(winner)),
        // A concurrent edit always wins over a deletion.
        (false, true) if order == Order::Equal => Verdict::Settled,
        (false, true) => adopt(merged(local)),
        (true, _) if order == Order::Equal => pull(remote.clone(), None),
        (true, _) => pull(merged(remote), None),
        // Keep the winner in place and the loser as a second file.
        (false, false) => {
            let loser = if remote_newer { local } else { remote };
            let Some(aside) = second_name(&path(), loser, index) else {
                return Verdict::Settled;
            };
            if index.len() >= MAX_ENTRIES && index.get(&aside).is_none() {
                return Verdict::NoRoom;
            }
            let (path, winner, loser) = (path(), merged(winner), loser.clone());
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
/// the same one.
pub fn aside_entry(loser: &SyncEntry) -> SyncEntry {
    SyncEntry {
        version: Clock::first(loser.origin),
        ..loser.clone()
    }
}

/// `<stem>.conflict-<device>-<seconds><ext>` in the same folder. A short hash
/// follows only if that file exists with different content.
pub fn second_name(path: &str, loser: &SyncEntry, index: &Index) -> Option<String> {
    let (folder, name) = match path.rsplit_once('/') {
        Some((folder, name)) => (Some(folder), name),
        None => (None, path),
    };
    let device = loser.origin.to_string();
    let mut suffix = format!(".conflict-{device:.8}-{}", loser.mtime_ms / 1000);
    let make = |suffix: &str| {
        let name = with_suffix(name, suffix)?;
        let path = match folder {
            Some(folder) => format!("{folder}/{name}"),
            None => name,
        };
        validate_rel_path(&path).is_some().then_some(path)
    };
    let first = make(&suffix)?;
    match index.get(&first) {
        Some(other) if !other.entry.deleted && other.entry.sha256 != loser.sha256 => {
            suffix.push_str(&format!("-{:.6}", loser.sha256.to_string()));
            make(&suffix)
        }
        _ => Some(first),
    }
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
}

pub fn plan(
    index: &Index,
    remote: &BTreeMap<String, SyncEntry>,
    mut room: usize,
    skip: impl Fn(&str) -> bool,
) -> Plan {
    let mut plan = Plan::default();
    for (path, entry) in remote.iter().filter(|(path, _)| !skip(path)) {
        match judge(index, path, entry, room) {
            Verdict::Settled => plan.settled.push(path.clone()),
            Verdict::NoRoom => plan.left_out = Some(path.clone()),
            Verdict::Do(action) => {
                let adds = matches!(action, Action::Pull { replaces: None, .. });
                room -= usize::from(adds);
                plan.actions.push(action);
            }
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::super::entry::tests::{A, B, clock, gone, live};
    use super::super::index::tests::{index, update};
    use super::*;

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
                        Verdict::Do(action) => match action {
                            Action::Adopt { path, entry }
                            | Action::Pull { path, entry, .. }
                            | Action::Delete { path, entry, .. } => local.put(update(&path, entry)),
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
                                local.put(update(&aside, aside_entry(&loser)));
                                local.put(update(&path, winner));
                            }
                        },
                    }
                }
            }
        }
        for (x, y) in [(&on_a, &on_b), (&on_b, &on_a)] {
            let all: BTreeMap<_, _> = y
                .iter()
                .map(|(p, r)| (p.to_string(), r.entry.clone()))
                .collect();
            let done = plan(x, &all, 10, |_| false);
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
}
