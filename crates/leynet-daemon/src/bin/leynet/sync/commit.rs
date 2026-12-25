//! Carries out what was planned, many files in one step: everything that
//! arrived is on the disk before it gets its name, and has its name before the
//! list says so. A crash in between only leaves work to repeat.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::disk::{self, DiskStamp, Safe, Temp};
use super::entry::{Device, Sha};
use super::find::{Finder, Spot, prune_empty_folders, taken};
use super::index::{Index, MAX_FILES, Record, Update};
use super::plan::{Action, aside_entry, second_name};
use super::{Claim, Folder};
use crate::{Failure, Result};

/// A file up to this size is read again when its time cannot tell whether it
/// changed. For a larger one the next scan finds out.
const QUICK: u64 = 16 * 1024 * 1024;

/// An action with the content that it needs.
pub struct Ready {
    pub action: Action,
    pub temp: Option<Temp>,
    /// Keeps other tasks away from the file.
    pub claim: Option<Claim>,
    /// The entry is what the other device sent, without a change.
    pub as_sent: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Something else happened to the file first.
    Later,
    Noted,
    Synced(u64),
    Removed,
    /// The other version has this name now.
    Conflict(String),
    /// A file whose name differs only in case is in the way.
    Collision(String),
}

/// What the list says about a file at the start of a step.
struct Known {
    path: String,
    record: Option<Record>,
    /// The name of a second file, and what the list says about it.
    aside: Option<(String, Option<Record>)>,
}

impl Known {
    /// Whether the list still says the same about a file of this action.
    fn still(&self, index: &Index, path: &str) -> bool {
        let then = if path == self.path {
            self.record.as_ref()
        } else {
            self.aside.as_ref().and_then(|(_, record)| record.as_ref())
        };
        then.map(|r| r.revision) == index.get(path).map(|r| r.revision)
    }
    /// The live file, if it has this content.
    fn live(&self, content: &Sha) -> Option<&Record> {
        let record = self.record.as_ref();
        record.filter(|r| !r.entry.deleted && r.entry.sha256 == *content)
    }
}

/// The file, if it still has the content that the list says.
pub fn unchanged(
    finder: &mut Finder,
    path: &str,
    record: &Record,
) -> Result<Option<(PathBuf, fs::Metadata)>> {
    let (full, meta) = match finder.look(path)? {
        Spot::File(full, meta) => (full, meta),
        Spot::Taken => return Err(taken()),
        _ => return Ok(None),
    };
    if record.disk == Some(DiskStamp::of(&meta)) && !record.fresh {
        return Ok(Some((full, meta)));
    }
    if meta.len() != record.entry.size || meta.len() > QUICK {
        return Ok(None);
    }
    let Some((full, mut file, meta)) = finder.open(path)? else {
        return Ok(None);
    };
    let same = disk::hash(&mut file)?.0 == record.entry.sha256;
    Ok(same.then_some((full, meta)))
}

/// The folders that one step works in.
struct Desk<'a> {
    finder: Finder<'a>,
    touched: BTreeSet<PathBuf>,
}

fn stamp(path: &Path) -> Result<DiskStamp> {
    Ok(DiskStamp::of(&path.symlink_metadata()?))
}

/// What one action did: what to save, and what to tell.
type Step = (Vec<Update>, Outcome);

impl Folder {
    pub fn commit(&self, work: Vec<Ready>, from: Device) -> Vec<(String, Result<Outcome>)> {
        let paths: Vec<_> = work.iter().map(|w| w.action.path().to_owned()).collect();
        let done = self.carry_out(work, from).unwrap_or_else(|e| {
            let text = e.to_string();
            let failed = |_| Err(Failure::Message(text.clone()));
            paths.iter().map(failed).collect()
        });
        paths.into_iter().zip(done).collect()
    }

    /// Between a file's change and the list's, this tells the scan whose it is.
    fn announce(&self, known: &[Option<Known>]) -> Announced<'_> {
        let mut names = HashSet::new();
        for known in known.iter().flatten() {
            names.insert(known.path.clone());
            names.extend(known.aside.as_ref().map(|(aside, _)| aside.clone()));
        }
        if let Ok(mut saving) = self.saving.lock() {
            for name in &names {
                *saving.entry(name.clone()).or_default() += 1;
            }
        }
        Announced(self, names)
    }

    fn carry_out(&self, mut work: Vec<Ready>, from: Device) -> Result<Vec<Result<Outcome>>> {
        let known: Vec<Option<Known>> = {
            let state = self.state.blocking_lock();
            // Nothing may land in the empty folder that an unmounted drive
            // leaves behind.
            state.store.check()?;
            let mut room = MAX_FILES.saturating_sub(state.index.live());
            let look = |w: &Ready| look_up(&state.index, &w.action, &mut room);
            work.iter().map(look).collect()
        };
        let announced = self.announce(&known);
        disk::settle_all(work.iter_mut().filter_map(|w| w.temp.as_mut()))?;
        let mut desk = Desk {
            finder: Finder::new(&self.root),
            touched: BTreeSet::new(),
        };
        let mut emptied = BTreeSet::new();
        // Claims last until the list is saved.
        let mut claims = Vec::new();
        let mut steps: Vec<(Option<Known>, Result<Step>)> = Vec::with_capacity(work.len());
        for (work, known) in work.into_iter().zip(known) {
            let from = work.as_sent.then_some(from);
            claims.push(work.claim);
            let step = match &known {
                Some(known) => self.carry_out_one(work.action, work.temp, known, &mut desk),
                None => Ok((Vec::new(), Outcome::Later)),
            };
            let step = step.map(|(mut updates, outcome)| {
                if let (Outcome::Removed, Some(known)) = (&outcome, &known)
                    && let Some((folder, _)) = known.path.rsplit_once('/')
                    && !emptied.contains(folder)
                {
                    emptied.insert(folder.to_owned());
                }
                let own = |u: &&mut Update| known.as_ref().is_some_and(|k| k.path == u.path);
                updates.iter_mut().filter(own).for_each(|u| u.from = from);
                (updates, outcome)
            });
            steps.push((known, step));
        }
        for folder in emptied {
            let path = folder
                .split('/')
                .fold(self.root.clone(), |p, part| p.join(part));
            prune_empty_folders(&self.root, &path);
        }
        for folder in &desk.touched {
            // It can be gone together with its last file.
            if let Err(e) = disk::flush_folder(folder)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e.into());
            }
        }

        let mut state = self.state.blocking_lock();
        let mut all = Vec::new();
        let mut outcomes = Vec::with_capacity(steps.len());
        for (known, step) in steps {
            outcomes.push(step.map(|(updates, outcome)| {
                let still = |u: &Update| {
                    let known = known.as_ref();
                    known.is_some_and(|known| known.still(&state.index, &u.path))
                };
                if !updates.iter().all(still) {
                    // The scan noticed another change. It decides what is next.
                    return Outcome::Later;
                }
                all.extend(updates);
                outcome
            }));
        }
        // What came from another device can come again. A second file can get a
        // number of this device.
        let own = all.iter().any(|update: &Update| update.from.is_none());
        let safe = if own { Safe::ForGood } else { Safe::InOrder };
        self.save(&mut state, all, safe)?;
        // Before anyone else sees the list.
        drop((claims, announced));
        drop(state);
        Ok(outcomes)
    }

    fn carry_out_one(
        &self,
        action: Action,
        temp: Option<Temp>,
        known: &Known,
        desk: &mut Desk,
    ) -> Result<Step> {
        let update = |path, entry, disk: Option<DiskStamp>| Update {
            path,
            entry,
            fresh: disk.is_some_and(|stamp| stamp.fresh()),
            disk,
            from: None,
        };
        let later = || Ok((Vec::new(), Outcome::Later));
        // The second file. It may be back after somebody deleted it.
        let second = |path: &str, loser, disk| {
            let mut entry = aside_entry(loser);
            let old = known.aside.as_ref().and_then(|(_, record)| record.as_ref());
            if let Some(old) = old {
                if old.entry.same_content(&entry) {
                    entry = old.entry.clone();
                } else {
                    entry.version = old.entry.version.merged(&entry.version).bumped(self.own);
                }
            }
            update(path.to_owned(), entry, disk)
        };
        match action {
            Action::Adopt { path, entry } => {
                let disk = known.record.as_ref().and_then(|r| r.disk);
                let mut adopted = update(path, entry, disk);
                adopted.fresh = known.record.as_ref().is_some_and(|r| r.fresh);
                Ok((vec![adopted], Outcome::Noted))
            }
            Action::Delete {
                path,
                entry,
                replaces,
            } => {
                if replaces.is_none() {
                    return if desk.finder.look(&path)?.is_absent() {
                        Ok((vec![update(path, entry, None)], Outcome::Noted))
                    } else {
                        later()
                    };
                }
                let Some(record) = &known.record else {
                    return later();
                };
                let Some((full, _)) = unchanged(&mut desk.finder, &path, record)? else {
                    return later();
                };
                fs::remove_file(&full)?;
                desk.touch(&full);
                Ok((vec![update(path, entry, None)], Outcome::Removed))
            }
            Action::Pull {
                path,
                entry,
                replaces,
            } => {
                let Some(temp) = temp else { return later() };
                let (dest, old) = match (&replaces, &known.record) {
                    (Some(_), Some(record)) => match unchanged(&mut desk.finder, &path, record)? {
                        Some((dest, old)) => (dest, Some(old)),
                        None => return later(),
                    },
                    (Some(_), None) => return later(),
                    (None, _) => match desk.finder.look(&path)? {
                        Spot::Free(dest) => (dest, None),
                        Spot::NoFolder => (desk.make(&path)?, None),
                        Spot::Taken => return Err(taken()),
                        Spot::File(..) | Spot::FolderOtherCase => return later(),
                        Spot::OtherCase => {
                            // Here the two names mean the same file. Keep both.
                            let Some((aside, _)) = &known.aside else {
                                return later();
                            };
                            let place = |to: &Path| Ok(temp.persist(to, None)?);
                            let content = &entry.sha256;
                            let Some(disk) = desk.place_aside(aside, content, place)? else {
                                return later();
                            };
                            let second = second(aside, &entry, Some(disk));
                            return Ok((vec![second], Outcome::Collision(aside.clone())));
                        }
                    },
                };
                temp.persist(&dest, old.as_ref())?;
                desk.touch(&dest);
                let size = entry.size;
                Ok((
                    vec![update(path, entry, Some(stamp(&dest)?))],
                    Outcome::Synced(size),
                ))
            }
            Action::Yield {
                path,
                winner,
                loser,
                aside,
            } => {
                let (Some(temp), Some(record)) = (temp, &known.record) else {
                    return later();
                };
                let Some((here, old)) = unchanged(&mut desk.finder, &path, record)? else {
                    return later();
                };
                let place = |to: &Path| disk::keep_aside(&here, to);
                let Some(disk) = desk.place_aside(&aside, &loser.sha256, place)? else {
                    return later();
                };
                temp.persist(&here, Some(&old))?;
                desk.touch(&here);
                let won = update(path, winner, Some(stamp(&here)?));
                Ok((
                    vec![won, second(&aside, &loser, Some(disk))],
                    Outcome::Conflict(aside),
                ))
            }
            Action::Keep {
                path,
                winner,
                loser,
                aside,
            } => {
                let (Some(temp), Some(record)) = (temp, &known.record) else {
                    return later();
                };
                if unchanged(&mut desk.finder, &path, record)?.is_none() {
                    return later();
                }
                let place = |to: &Path| Ok(temp.persist(to, None)?);
                let Some(disk) = desk.place_aside(&aside, &loser.sha256, place)? else {
                    return later();
                };
                let mut won = update(path, winner, record.disk);
                won.fresh = record.fresh;
                Ok((
                    vec![won, second(&aside, &loser, Some(disk))],
                    Outcome::Conflict(aside),
                ))
            }
        }
    }
}

struct Announced<'a>(&'a Folder, HashSet<String>);

impl Drop for Announced<'_> {
    fn drop(&mut self) {
        let Ok(mut saving) = self.0.saving.lock() else {
            return;
        };
        for name in &self.1 {
            if let Some(count) = saving.get_mut(name) {
                *count -= 1;
                if *count == 0 {
                    saving.remove(name);
                }
            }
        }
    }
}

impl Desk<'_> {
    /// Remembers that names changed on the way to a file. A folder that was
    /// made for it is one of them.
    fn touch(&mut self, path: &Path) {
        for folder in path.ancestors().skip(1) {
            if self.touched.contains(folder) || !folder.starts_with(self.finder.root()) {
                return;
            }
            self.touched.insert(folder.to_owned());
        }
    }

    /// The place of a new file, whose folder is created.
    fn make(&mut self, path: &str) -> Result<PathBuf> {
        let folder = self.finder.make_folder(path)?;
        let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
        Ok(folder.join(name))
    }

    /// Puts a file under a second name. Fine if it is there already. `None` if
    /// something else is.
    fn place_aside(
        &mut self,
        aside: &str,
        content: &Sha,
        place: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Option<DiskStamp>> {
        let dest = match self.finder.look(aside)? {
            Spot::File(dest, _) => {
                let opened = self.finder.open(aside)?;
                let Some((_, mut file, _)) = opened else {
                    return Ok(None);
                };
                if disk::hash(&mut file)?.0 != *content {
                    return Ok(None);
                }
                return Ok(Some(stamp(&dest)?));
            }
            Spot::Free(dest) => dest,
            Spot::NoFolder => self.make(aside)?,
            Spot::OtherCase | Spot::FolderOtherCase | Spot::Taken => return Ok(None),
        };
        place(&dest)?;
        self.touch(&dest);
        Ok(Some(stamp(&dest)?))
    }
}

/// Whether the list still says what the plan was based on.
fn look_up(index: &Index, action: &Action, room: &mut usize) -> Option<Known> {
    let mut known = Known {
        path: action.path().to_owned(),
        record: index.get(action.path()).cloned(),
        aside: None,
    };
    let gone = known.record.as_ref().is_none_or(|r| r.entry.deleted);
    let fits = match action {
        Action::Adopt { entry, .. } => known
            .record
            .as_ref()
            .is_some_and(|r| r.entry.same_content(entry)),
        Action::Delete { replaces, .. } | Action::Pull { replaces, .. } => match replaces {
            Some(content) => known.live(content).is_some(),
            None => gone,
        },
        Action::Yield { loser, .. } => known.live(&loser.sha256).is_some(),
        Action::Keep { winner, .. } => known.live(&winner.sha256).is_some(),
    };
    if !fits {
        return None;
    }
    let aside = match action {
        Action::Pull {
            path,
            entry,
            replaces: None,
        } => {
            *room = room.checked_sub(1)?;
            second_name(path, entry, index)
        }
        Action::Yield { aside, .. } | Action::Keep { aside, .. } => Some(aside.clone()),
        _ => None,
    };
    known.aside = aside.map(|aside| {
        let record = index.get(&aside).cloned();
        (aside, record)
    });
    Some(known)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::blocking;
    use super::super::entry::SyncEntry;
    use super::super::entry::tests::{A, B, clock, device, gone, live};
    use super::super::plan::{Verdict, judge};
    use super::super::store::STATE_FILE;
    use super::super::tests::{entry, folder, put};
    use super::*;

    /// Does what an entry from device B asks for, with `data` as its content.
    async fn receive(folder: &Arc<Folder>, all: &[(&str, &[u8], &SyncEntry)]) -> Vec<Outcome> {
        let mut work = Vec::new();
        for (path, data, sent) in all {
            let verdict = judge(&folder.state.lock().await.index, path, sent, 1);
            let Verdict::Do(action) = verdict else {
                panic!("{path}: {verdict:?}");
            };
            work.push(ready(folder, action, data));
        }
        step(folder, work).await
    }
    fn ready(folder: &Arc<Folder>, action: Action, data: &[u8]) -> Ready {
        let temp = action.wants().map(|_| {
            let (temp, mut file) = disk::create_temp(&folder.root).expect("temp");
            file.write_all(data).expect("written");
            temp
        });
        let claim = folder.claim(action.path());
        let as_sent = true;
        Ready {
            action,
            temp,
            claim,
            as_sent,
        }
    }
    async fn step(folder: &Arc<Folder>, work: Vec<Ready>) -> Vec<Outcome> {
        let saving = folder.clone();
        let done = blocking(move || Ok(saving.commit(work, device(B)))).await;
        let done = done.expect("no panic").into_iter();
        done.map(|(path, outcome)| outcome.unwrap_or_else(|e| panic!("{path}: {e}")))
            .collect()
    }
    fn read(folder: &Folder, path: &str) -> String {
        fs::read_to_string(folder.root.join(path)).unwrap_or_else(|_| "-".into())
    }
    fn no_leftovers(folder: &Folder) {
        let all = fs::read_dir(&folder.root).expect("folder").flatten();
        let odd = all.filter(|e| e.file_name().to_string_lossy().starts_with(".leynet-sync-"));
        assert_eq!(odd.count(), 0);
        assert!(folder.claims.lock().is_ok_and(|claims| claims.is_empty()));
    }

    #[tokio::test]
    async fn one_step_saves_many_files_of_every_kind() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &str| fs::write(folder.root.join(name), data);
        write("change", "one")?;
        write("same", "same")?;
        write("lose", "from-a")?;
        write("win", "from-a")?;
        fs::create_dir(folder.root.join("sub"))?;
        write("sub/end", "end")?;
        folder.refresh().await?;
        let later = disk::now_ms() + 5000;
        let v = |n| [(A, 1), (B, n)];
        let (change, same) = (live(b"two", 9, B, &v(1)), live(b"same", 9, B, &v(3)));
        let (new, end) = (live(b"new", 9, B, &[(B, 1)]), gone(b"end", 9, B, &v(1)));
        let lose = live(b"from-b", later, B, &[(B, 1)]);
        let win = live(b"from-b", 1000, B, &[(B, 1)]);
        let unknown = gone(b"never seen", 9, B, &[(B, 2)]);
        let done = receive(
            &folder,
            &[
                ("change", b"two", &change),
                ("same", b"", &same),
                ("deep/er/new", b"new", &new),
                ("sub/end", b"", &end),
                ("lose", b"from-b", &lose),
                ("win", b"from-b", &win),
                ("unknown", b"", &unknown),
            ],
        )
        .await;
        let Outcome::Conflict(lost) = &done[4] else {
            panic!("{done:?}");
        };
        assert_eq!(done[5], Outcome::Conflict("win.conflict-fedcba98-1".into()));
        assert_eq!(done[..2], [Outcome::Synced(3), Outcome::Noted]);
        assert_eq!(done[2..4], [Outcome::Synced(3), Outcome::Removed]);
        assert_eq!(done[6], Outcome::Noted);
        for (path, data) in [
            ("change", "two"),
            ("same", "same"),
            ("deep/er/new", "new"),
            ("sub/end", "-"),
            ("lose", "from-b"),
            (lost, "from-a"),
            ("win", "from-a"),
            ("win.conflict-fedcba98-1", "from-b"),
        ] {
            assert_eq!(read(&folder, path), data, "{path}");
        }
        assert!(
            !folder.root.join("sub").exists(),
            "empty folders go as well"
        );
        no_leftovers(&folder);
        assert_eq!(entry(&folder, "change").await, Some(change));
        assert_eq!(entry(&folder, "sub/end").await, Some(end));
        let merged = entry(&folder, "win").await.map(|e| e.version);
        assert_eq!(merged, Some(clock(&[(A, 1), (B, 1)])));

        // The list agrees with the folder, now and after a restart.
        tokio::time::sleep(Duration::from_millis(150)).await;
        folder.refresh().await?;
        assert!(!folder.refresh().await?);
        let before = folder.state.lock().await.index.summary();
        drop(folder);
        let folder = super::super::tests::folder(dir.path())?;
        assert_eq!(folder.state.lock().await.index.summary(), before);
        assert!(!folder.refresh().await?);
        Ok(())
    }

    #[tokio::test]
    async fn an_edit_that_nobody_knows_yet_is_never_replaced() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &str| fs::write(folder.root.join(name), data);
        for name in ["change", "end", "yield", "keep"] {
            write(name, "known")?;
        }
        folder.refresh().await?;
        let later = disk::now_ms() + 5000;
        let change = live(b"two", 9, B, &[(A, 1), (B, 1)]);
        let end = gone(b"known", 9, B, &[(A, 1), (B, 1)]);
        let (lose, win) = (live(b"b", later, B, &[(B, 1)]), live(b"b", 1, B, &[(B, 1)]));
        let new = live(b"new", 9, B, &[(B, 1)]);
        for name in ["change", "end", "yield", "keep", "new"] {
            write(name, "just now")?;
        }
        let all: [(&str, &[u8], &SyncEntry); 5] = [
            ("change", b"two", &change),
            ("end", b"", &end),
            ("yield", b"b", &lose),
            ("keep", b"b", &win),
            ("new", b"new", &new),
        ];
        for outcome in receive(&folder, &all).await {
            assert_eq!(outcome, Outcome::Later);
        }
        for (name, ..) in all {
            assert_eq!(read(&folder, name), "just now", "{name}");
        }
        no_leftovers(&folder);
        // The next scan finds the edits, and then both versions stay.
        folder.refresh().await?;
        for (path, _, sent) in all {
            let index = &folder.state.lock().await.index;
            let verdict = judge(index, path, sent, 1);
            let safe = matches!(
                verdict,
                Verdict::Do(Action::Yield { .. } | Action::Keep { .. } | Action::Adopt { .. })
            );
            assert!(safe, "{path}: {verdict:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn nothing_lands_in_the_folder_of_an_unmounted_drive() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("keep"), b"keep")?;
        folder.refresh().await?;
        let new = live(b"new", 9, B, &[(B, 1)]);
        let action = judge(&folder.state.lock().await.index, "new", &new, 1);
        let Verdict::Do(action) = action else {
            panic!("a new file");
        };
        let work = vec![ready(&folder, action, b"new")];
        fs::remove_file(folder.root.join("keep"))?;
        fs::remove_file(folder.root.join(STATE_FILE))?;
        let saving = folder.clone();
        let done = blocking(move || Ok(saving.commit(work, device(B)))).await?;
        assert!(done[0].1.is_err());
        assert_eq!(fs::read_dir(&folder.root)?.count(), 0);
        // So the next look does not take the other files for deleted.
        assert!(folder.refresh().await.is_err());
        assert!(entry(&folder, "keep").await.is_some_and(|e| !e.deleted));
        Ok(())
    }

    #[tokio::test]
    async fn a_second_file_comes_back_for_good() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("doc"), b"from-a")?;
        folder.refresh().await?;
        let aside = "doc.conflict-fedcba98-1";
        // Somebody deleted the same second file before.
        let old = gone(b"from-b", 5, A, &[(A, 4), (B, 1)]);
        put(&folder, aside, old.clone()).await;
        let win = live(b"from-b", 1000, B, &[(B, 1)]);
        let done = receive(&folder, &[("doc", b"from-b", &win)]).await;
        assert_eq!(done, [Outcome::Conflict(aside.into())]);
        let back = entry(&folder, aside).await.ok_or("missing")?;
        // The old deletion must not win on another device.
        assert_eq!(
            back.version.compare(&old.version),
            super::super::entry::Order::LocalDominates
        );
        Ok(())
    }

    #[tokio::test]
    async fn names_that_differ_in_case_keep_both_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("alpha.txt"), b"lower")?;
        folder.refresh().await?;
        let upper = live(b"upper", 1000, B, &[(B, 1)]);
        let done = receive(&folder, &[("Alpha.txt", b"upper", &upper)]).await;
        let second = match &done[0] {
            Outcome::Synced(5) => "Alpha.txt",
            Outcome::Collision(aside) => aside,
            other => panic!("{other:?}"),
        };
        assert_eq!(read(&folder, second), "upper");
        assert_eq!(read(&folder, "alpha.txt"), "lower");
        assert!(entry(&folder, second).await.is_some());
        no_leftovers(&folder);
        Ok(())
    }

    #[tokio::test]
    async fn a_second_file_never_replaces_another_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("doc"), b"from-a")?;
        folder.refresh().await?;
        fs::write(folder.root.join("doc.conflict-fedcba98-1"), b"mine")?;
        let win = live(b"from-b", 1000, B, &[(B, 1)]);
        let done = receive(&folder, &[("doc", b"from-b", &win)]).await;
        assert_eq!(done, [Outcome::Later]);
        assert_eq!(read(&folder, "doc.conflict-fedcba98-1"), "mine");
        // Known to the list, it makes the next attempt take another name.
        folder.refresh().await?;
        let done = receive(&folder, &[("doc", b"from-b", &win)]).await;
        assert!(matches!(&done[0], Outcome::Conflict(name) if name.len() > 23));
        Ok(())
    }

    /// A scan can see a file that arrived before the list has it.
    #[tokio::test]
    async fn a_scan_never_takes_an_arriving_file_for_its_own() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("end"), b"end")?;
        folder.refresh().await?;
        let new = live(b"new", 9, B, &[(B, 1)]);
        let end = gone(b"end", 9, B, &[(A, 1), (B, 1)]);
        let known: Vec<_> = {
            let index = &folder.state.lock().await.index;
            let action = |path, sent| match judge(index, path, sent, 1) {
                Verdict::Do(action) => look_up(index, &action, &mut 1),
                other => panic!("{other:?}"),
            };
            vec![action("new", &new), action("end", &end)]
        };
        let announced = folder.announce(&known);
        fs::write(folder.root.join("new"), b"new")?;
        fs::remove_file(folder.root.join("end"))?;
        assert!(folder.refresh().await?, "it has to look again");
        assert_eq!(entry(&folder, "new").await, None);
        assert!(entry(&folder, "end").await.is_some_and(|e| !e.deleted));
        // The step ends without a result, for example because of a full disk.
        drop(announced);
        folder.refresh().await?;
        assert!(entry(&folder, "new").await.is_some());
        assert!(entry(&folder, "end").await.is_some_and(|e| e.deleted));
        assert!(folder.saving.lock().is_ok_and(|names| names.is_empty()));
        Ok(())
    }
}
