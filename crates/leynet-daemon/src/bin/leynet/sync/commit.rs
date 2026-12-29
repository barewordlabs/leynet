//! Carries out what was planned, many files in one step: everything that
//! arrived is on the disk before it gets its name, and has its name before the
//! list says so. A crash in between only leaves work to repeat.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::disk::{self, DiskStamp, Safe, Temp};
use super::entry::{Device, MAX_DEPTH, Sha, SyncEntry};
use super::find::{Finder, Spot, first_parts, prune_empty_folders, taken};
use super::index::{Index, Record, Room, Update};
use super::names;
use super::own;
use super::plan::{
    Action, Verdict, aside_entry, aside_over, judge, longer_name, moved_entry, second_name,
    spare_name,
};
use super::rights::{self, Agreed};
use super::store::{self, Seen};
use super::{Claim, Folder};
use crate::{Failure, Result};

/// More than one more count takes in an entry.
const ONE_MORE: usize = 64;

/// Why a file has to wait.
pub const HERE: &str = "a newer file here was not read yet";
pub const CASE: &str = "something here has the same name in another case";
pub const BUSY: &str = "another device is sending it";
pub const OTHER: &str = "there is another list in the folder now";
pub const GONE: &str = "its folder went away in the meantime";

/// An action with the content that it needs.
pub struct Ready {
    pub action: Action,
    pub temp: Option<Temp>,
    /// Keep other tasks away from the files.
    pub claims: Vec<Claim>,
    /// The entry is what the other device sent, without a change.
    pub as_sent: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It cannot be done now, and this is why.
    Later(&'static str),
    Noted,
    Synced(u64),
    /// The file was here already, under this name.
    Moved(String),
    Removed,
    /// The other version has this name now.
    Conflict(String),
    /// The file has this name now, because one that was here differs from its own
    /// only in case.
    Collision(String),
    /// It belongs into a folder that is not synced here.
    LeftOut,
}

/// What the list says at the start of a step about the files of an action.
struct Known {
    path: String,
    /// The content of the file that the action puts there.
    wants: Option<Sha>,
    /// The name of a second file.
    aside: Option<String>,
    /// A file here has the same name in another form.
    twin: bool,
    records: Vec<(String, Option<Record>)>,
}

impl Known {
    fn learn(&mut self, index: &Index, path: &str) {
        let record = index.get(path).cloned();
        self.records.push((path.to_owned(), record));
    }
    fn record(&self, path: &str) -> Option<&Record> {
        let known = self.records.iter().find(|(known, _)| known == path);
        known.and_then(|(_, record)| record.as_ref())
    }
    /// The content of a file that exists.
    fn content(&self, path: &str) -> Option<Sha> {
        let live = self.record(path).filter(|record| !record.entry.deleted);
        live.map(|record| record.entry.sha256)
    }
    /// Whether the list still says the same about a file.
    fn still(&self, index: &Index, path: &str) -> bool {
        self.record(path).map(|r| r.revision) == index.get(path).map(|r| r.revision)
    }
}

/// The file, if it still has the exact content and rights that the list says.
/// Never trusts metadata equality alone: always verifies the full SHA-256
/// digest before destructive replacement, deletion, move, or conflict work.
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
    let now = DiskStamp::of(&meta);
    if let Some(then) = record.disk {
        // Others have to hear of these first, or the change would be gone.
        if then.other_rights(&now) {
            return Ok(None);
        }
    }
    if meta.len() != record.entry.size {
        return Ok(None);
    }
    let Some((opened_full, mut file, open_meta)) = finder.open(path)? else {
        return Ok(None);
    };
    let open_stamp = DiskStamp::of_file(&file, &open_meta);
    if opened_full != full
        || open_meta.len() != record.entry.size
        || disk::place(&open_meta) != disk::place(&meta)
        || record
            .disk
            .is_some_and(|then| then.other_rights(&open_stamp))
    {
        return Ok(None);
    }
    let (sha, read_size) = disk::hash(&mut file)?;
    if read_size != record.entry.size || sha != record.entry.sha256 {
        return Ok(None);
    }
    // Re-check metadata after hashing to detect concurrent writes during the read.
    let after_meta = file.metadata()?;
    if !DiskStamp::of_file(&file, &after_meta).same_file(&open_stamp) {
        return Ok(None);
    }
    Ok(Some((opened_full, after_meta)))
}

/// Whether a file or its folder has gone away between two steps. A folder does so
/// with its last file, also while another file is on its way there.
pub fn went_away(e: &Failure) -> bool {
    let gone = |kind| matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory);
    matches!(e, Failure::Io(e) if gone(e.kind()))
}

/// Something that came only a moment ago has the name, and the next scan finds it.
/// Or something has gone, and the next attempt makes it again.
fn or_later(done: Result<Outcome>) -> Result<Outcome> {
    match done {
        Err(Failure::Io(e)) if e.kind() == ErrorKind::AlreadyExists => Ok(Outcome::Later(HERE)),
        Err(e) if went_away(&e) => Ok(Outcome::Later(GONE)),
        done => done,
    }
}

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
        let mut announced = Announced(self, HashSet::new());
        for known in known.iter().flatten() {
            let names = known.records.iter().map(|(name, _)| name);
            names.for_each(|name| announced.add(name));
        }
        announced
    }

    fn carry_out(&self, mut work: Vec<Ready>, from: Device) -> Result<Vec<Result<Outcome>>> {
        self.ensure_not_home()?;
        let (known, writer) = {
            let state = self.state.blocking_lock();
            match state.store.seen() {
                Seen::Ours => {}
                // The next scan starts over with it.
                Seen::Other => {
                    return Ok(work.iter().map(|_| Ok(Outcome::Later(OTHER))).collect());
                }
                // Nothing may land in the empty folder that an unmounted drive
                // leaves behind.
                Seen::Gone => return Err(store::gone()),
            }
            let mut room = state.index.room();
            // These come first and make room for others.
            room.files += work.iter().filter(|w| w.action.removes()).count();
            let look = |w: &Ready| look_up(&state.index, &w.action, &mut room);
            let known: Vec<Option<Known>> = work.iter().map(look).collect();
            (known, state.index.writer())
        };
        let ending = work.iter().filter_map(|w| w.action.ending());
        let mut desk = Desk {
            folder: self,
            finder: self.finder(),
            writer,
            sent: None,
            ending: ending.map(|(path, _)| path.to_owned()).collect(),
            ended: HashSet::new(),
            emptied: BTreeSet::new(),
            respelled: Vec::new(),
            kept: HashSet::new(),
            arrived: BTreeSet::new(),
            touched: BTreeSet::new(),
            updates: Vec::new(),
            claims: Vec::new(),
            announced: self.announce(&known),
        };
        disk::settle_all(work.iter_mut().filter_map(|w| w.temp.as_mut()))?;
        let mut steps = Vec::with_capacity(work.len());
        for (mut work, mut known) in work.into_iter().zip(known) {
            desk.sent = work.as_sent.then_some(from);
            desk.claims.append(&mut work.claims);
            let wanted = work.action.wants().cloned();
            let outcome = match &mut known {
                Some(known) => or_later(desk.carry_out(work.action, work.temp.as_mut(), known)),
                None => Ok(Outcome::Later(HERE)),
            };
            // The next attempt should not ask for the content again.
            if let (Err(_) | Ok(Outcome::Later(_)), Some(known)) = (&outcome, &known)
                && let Some((temp, wanted)) = work.temp.zip(wanted)
            {
                self.parts.keep(temp, &known.path, &wanted);
            }
            steps.push((known, std::mem::take(&mut desk.updates), outcome));
        }
        desk.prune();
        for folder in &desk.touched {
            // It can be gone together with its last file, or a file by now.
            if let Err(e) = disk::flush_folder(folder)
                && !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
            {
                return Err(e.into());
            }
        }

        let mut state = self.state.blocking_lock();
        let mut all = Vec::new();
        let mut outcomes = Vec::with_capacity(steps.len());
        for (known, updates, outcome) in steps {
            let still = |known: &Known| updates.iter().all(|u| known.still(&state.index, &u.path));
            outcomes.push(if known.as_ref().is_some_and(still) {
                all.extend(updates);
                outcome
            } else {
                // The scan noticed another change. It decides what is next.
                outcome.map(|_| Outcome::Later(HERE))
            });
        }
        // What came from another device can come again. A second file can get a
        // number of this device.
        let own = all.iter().any(|update: &Update| update.from.is_none());
        let safe = if own { Safe::ForGood } else { Safe::InOrder };
        self.save(&mut state, all, safe)?;
        // Before anyone else sees the list.
        drop(desk);
        drop(state);
        Ok(outcomes)
    }
}

struct Announced<'a>(&'a Folder, HashSet<String>);

impl Announced<'_> {
    fn add(&mut self, name: &str) {
        if self.1.insert(name.to_owned())
            && let Ok(mut saving) = self.0.saving.lock()
        {
            *saving.entry(name.to_owned()).or_default() += 1;
        }
    }
}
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

/// Where a new file can go.
enum Place {
    Free(PathBuf),
    /// The file that moves is there already.
    Here,
    /// The file has to go into this other folder. Both have the same name but for
    /// the case, and this disk has only room for one of them.
    Beside(String),
    /// A file has the same name in another case or form, and keeps it.
    Twin,
    /// This one does, and has the same content as well.
    Same(String),
    /// A folder with synced files has the name.
    Folder,
    Wait(&'static str),
    LeftOut,
}

/// Whether a file waits for what the other device may still say about its name.
#[derive(Clone, Copy)]
struct Patience {
    /// See [`Action::Pull`].
    unheard: bool,
    hurry: bool,
}

/// One step at work.
struct Desk<'a> {
    folder: &'a Folder,
    finder: Finder<'a>,
    /// The name under which changes made here are counted.
    writer: Device,
    /// The other device, if the action saves just what it sent.
    sent: Option<Device>,
    /// Files that end in this step.
    ending: HashSet<String>,
    /// Those of them that are gone. The list still has them.
    ended: HashSet<String>,
    /// The folders that they were in.
    emptied: BTreeSet<PathBuf>,
    /// Folders whose names changed their case, before and after.
    respelled: Vec<(String, String)>,
    /// Folders that keep their name, and the one that they do not get.
    kept: HashSet<(String, String)>,
    /// Files that have come in this step. The list does not have them yet.
    arrived: BTreeSet<String>,
    /// Where names changed.
    touched: BTreeSet<PathBuf>,
    /// What to save for the action at hand.
    updates: Vec<Update>,
    // These two last until the list is saved.
    claims: Vec<Claim>,
    announced: Announced<'a>,
}

impl Desk<'_> {
    fn carry_out(
        &mut self,
        action: Action,
        temp: Option<&mut Temp>,
        known: &mut Known,
    ) -> Result<Outcome> {
        let later = Ok(Outcome::Later(HERE));
        let record = known.record(&known.path).cloned();
        // The file here, which an action is going to replace.
        let mut here = || -> Result<Option<(PathBuf, fs::Metadata)>> {
            match &record {
                Some(record) => {
                    let found = unchanged(&mut self.finder, &known.path, record)?;
                    if found.is_none() {
                        self.folder.note_changed(&known.path);
                    }
                    Ok(found)
                }
                None => Ok(None),
            }
        };
        match (action, temp) {
            (Action::Adopt { path, entry }, _) => {
                if record.as_ref().is_some_and(|r| !r.entry.deleted) && here()?.is_none() {
                    return later;
                }
                let Some(record) = record else {
                    return later;
                };
                match self.keep(path, entry, &record)? {
                    true => Ok(Outcome::Noted),
                    false => later,
                }
            }
            (
                Action::Delete {
                    path,
                    entry,
                    replaces: None,
                },
                _,
            ) => match self.finder.look(&path)? {
                Spot::LeftOut => Ok(Outcome::LeftOut),
                spot if spot.is_absent() || known.twin => {
                    self.note(path, entry, None, self.sent);
                    Ok(Outcome::Noted)
                }
                _ => {
                    self.folder.note_changed(&path);
                    later
                }
            },
            (Action::Delete { path, entry, .. }, _) => {
                let Some((full, _)) = here()? else {
                    return later;
                };
                disk::remove_file(&full)?;
                self.end(&path, &full);
                self.note(path, entry, None, self.sent);
                Ok(Outcome::Removed)
            }
            (
                Action::Pull {
                    path,
                    entry,
                    replaces: None,
                    from: Some(old),
                    unheard,
                    hurry,
                },
                _,
            ) => self.rename(path, entry, *old, known, Patience { unheard, hurry }),
            (
                Action::Pull {
                    path,
                    entry,
                    replaces: None,
                    unheard,
                    hurry,
                    ..
                },
                Some(temp),
            ) => {
                let place = self.place(&path, None, known, Patience { unheard, hurry })?;
                self.add(path, entry, temp, known, place)
            }
            (Action::Pull { path, entry, .. }, Some(temp)) => {
                let Some(((dest, old), record)) = here()?.zip(record) else {
                    return later;
                };
                let mode = self.mode_after(&old, record.entry.rights, entry.rights);
                temp.replace(&dest, mode)?;
                self.touch(&dest);
                let (size, now) = (entry.size, self.stamp(&dest)?);
                self.note(path, entry, Some(now), self.sent);
                Ok(Outcome::Synced(size))
            }
            (
                Action::Yield {
                    path,
                    winner,
                    loser,
                    ..
                },
                Some(temp),
            ) => {
                let Some(((here, old), record)) = here()?.zip(record) else {
                    return later;
                };
                let then = record.entry.rights;
                let place = |to: &Path| disk::keep_aside(&here, to);
                let aside = known.aside.clone();
                let Some(aside) = self.put_aside(aside, None, &loser, then, known, place)? else {
                    return later;
                };
                temp.replace(&here, self.mode_after(&old, then, winner.rights))?;
                self.touch(&here);
                let now = self.stamp(&here)?;
                self.note(path, winner, Some(now), self.sent);
                Ok(Outcome::Conflict(aside))
            }
            (
                Action::Keep {
                    path,
                    winner,
                    loser,
                    ..
                },
                Some(temp),
            ) => {
                let Some(((_, here), record)) = here()?.zip(record) else {
                    return later;
                };
                // The other version may be as private as the one here.
                let mode = self.mode_after(&here, record.entry.rights, loser.rights);
                let place = |to: &Path| Ok(temp.persist(to, mode)?);
                let aside = known.aside.clone();
                let Some(aside) =
                    self.put_aside(aside, None, &loser, loser.rights, known, place)?
                else {
                    return later;
                };
                match self.keep(path, winner, &record)? {
                    true => Ok(Outcome::Conflict(aside)),
                    false => later,
                }
            }
            (_, None) => later,
        }
    }

    /// Puts a file in place that is new here.
    fn add(
        &mut self,
        path: String,
        entry: SyncEntry,
        temp: &mut Temp,
        known: &mut Known,
        place: Place,
    ) -> Result<Outcome> {
        let mode = self.mode_of_new(entry.rights);
        let dest = match place {
            Place::Free(dest) => dest,
            Place::Wait(why) => return Ok(Outcome::Later(why)),
            Place::LeftOut => return Ok(Outcome::LeftOut),
            Place::Beside(seat) => return self.add_beside(path, entry, seat, temp, known),
            Place::Same(twin) if path < twin => return self.take_over(path, entry, twin, known),
            Place::Same(twin) => return self.add_beside(path, entry, twin, temp, known),
            // Only a file that moves can be there already.
            Place::Here => return Ok(Outcome::Later(HERE)),
            Place::Twin | Place::Folder => {
                let twin = matches!(place, Place::Twin);
                let place = |to: &Path| Ok(temp.persist(to, mode)?);
                let aside = self.second(&path, &entry, known);
                let aside = self.put_aside(aside, None, &entry, entry.rights, known, place)?;
                return Ok(self.gave_way(path, &entry, aside, twin));
            }
        };
        temp.persist(&dest, mode)?;
        self.touch(&dest);
        let (size, now) = (entry.size, self.stamp(&dest)?);
        self.note(path, entry, Some(now), self.sent);
        Ok(Outcome::Synced(size))
    }

    /// Puts a new file into the folder that has the name of its own one here. A
    /// file can be there already. Then these are two versions of one file.
    fn add_beside(
        &mut self,
        path: String,
        entry: SyncEntry,
        seat: String,
        temp: &mut Temp,
        known: &mut Known,
    ) -> Result<Outcome> {
        let Some(claim) = self.folder.claim(&seat) else {
            return Ok(Outcome::Later(BUSY));
        };
        self.claims.push(claim);
        let found = {
            let state = self.folder.state.blocking_lock();
            let (index, mut room) = (&state.index, state.index.room());
            let there = index.get(&seat).map(|record| &record.entry);
            match judge(index, &seat, &moved_entry(&entry, there), room.files) {
                Verdict::Do(mut action) => {
                    // This name comes from here, so nobody else has to hear of it.
                    action.hurry();
                    look_up(index, &action, &mut room).map(|known| (action, known))
                }
                _ => None,
            }
        };
        let Some((action, mut there)) = found else {
            return Ok(Outcome::Later(HERE));
        };
        for (name, _) in &there.records {
            self.announced.add(name);
        }
        // Everybody has to hear of this.
        let sent = self.sent.take();
        let done = self.carry_out(action, Some(temp), &mut there);
        self.sent = sent;
        known.records.append(&mut there.records);
        Ok(match done? {
            waits @ (Outcome::Later(_) | Outcome::LeftOut) => waits,
            _ => self.gave_way(path, &entry, Some(seat), true),
        })
    }

    /// Gives a file here the name of a new one that has the same content. Its own name
    /// ends.
    fn take_over(
        &mut self,
        path: String,
        mut entry: SyncEntry,
        twin: String,
        known: &mut Known,
    ) -> Result<Outcome> {
        let Some(claim) = self.folder.claim(&twin) else {
            return Ok(Outcome::Later(BUSY));
        };
        self.claims.push(claim);
        let Some(here) = self.learn(&twin, known) else {
            return Ok(Outcome::Later(HERE));
        };
        let gone = here.removed(self.folder.own, self.writer, disk::now_ms());
        // One file stands for two now. Somebody who deletes the new one at the same
        // time still has the other one, and that must not go with it.
        entry.version = entry.version.bumped(self.writer);
        let patience = Patience {
            unheard: false,
            hurry: true,
        };
        let sent = self.sent.take();
        let done = self.rename(path, entry, (twin, gone), known, patience);
        self.sent = sent;
        done
    }

    /// Gives a file here its new name. It needs no copy and is never away.
    fn rename(
        &mut self,
        path: String,
        entry: SyncEntry,
        (old, gone): (String, SyncEntry),
        known: &mut Known,
        patience: Patience,
    ) -> Result<Outcome> {
        let Some(record) = known.record(&old).cloned() else {
            return Ok(Outcome::Later(HERE));
        };
        // Its folder may have another name by now, with all files in it.
        let now = self.current(&old);
        if unchanged(&mut self.finder, &now, &record)?.is_none() {
            self.folder.note_changed(&now);
            return Ok(Outcome::Later(HERE));
        }
        // Nobody gets a key accepted by calling it a file of another size.
        if entry.size != record.entry.size || own::is_key(&path, entry.size) {
            return Ok(Outcome::LeftOut);
        }
        let place = self.place(&path, Some(&old), known, patience)?;
        let here = self.finder.full(&self.current(&old));
        match place {
            Place::Here => {}
            Place::Free(dest) => move_file(&here, &dest, &entry)?,
            Place::Beside(seat) => {
                return self.rename_beside(path, entry, (old, gone), seat, &record, known);
            }
            Place::Twin | Place::Same(_) | Place::Folder => {
                let twin = !matches!(place, Place::Folder);
                let aside = self.second(&path, &entry, known);
                if aside.as_ref() == Some(&old) {
                    return self.remain(path, entry, (old, gone), &record, twin);
                }
                let aside = self.move_aside(aside, &here, &entry, record.entry.rights, known)?;
                if aside.is_some() {
                    self.end(&old, &here);
                    self.note(old, gone, None, self.sent);
                }
                return Ok(self.gave_way(path, &entry, aside, twin));
            }
            // The file belongs to a folder that is not synced here.
            Place::LeftOut => {
                disk::remove_file(&here)?;
                self.end(&old, &here);
                self.note(old, gone, None, self.sent);
                return Ok(Outcome::LeftOut);
            }
            Place::Wait(why) => return Ok(Outcome::Later(why)),
        }
        self.end(&old, &here);
        self.moved_to(path, entry, &record)?;
        self.note(old.clone(), gone, None, self.sent);
        Ok(Outcome::Moved(old))
    }

    /// The same if the new folder has the name of another one here. The file goes
    /// there, unless that is where it was.
    fn rename_beside(
        &mut self,
        path: String,
        entry: SyncEntry,
        (old, gone): (String, SyncEntry),
        seat: String,
        record: &Record,
        known: &mut Known,
    ) -> Result<Outcome> {
        let here = self.finder.full(&self.current(&old));
        if seat == old {
            return self.remain(path, entry, (old, gone), record, true);
        }
        let there = self.learn(&seat, known);
        let (seat, moved) = match self.finder.look(&seat)? {
            // The next scan notices that a file is gone.
            Spot::Free(_) if there.as_ref().is_some_and(|there| !there.deleted) => {
                return Ok(Outcome::Later(HERE));
            }
            Spot::Free(_) | Spot::NoFolder => {
                let mut moved = moved_entry(&entry, there.as_ref());
                if let Some(there) = &there {
                    moved.version = moved.version.merged(&there.version);
                }
                let dest = self.make(&seat)?;
                move_file(&here, &dest, &entry)?;
                (seat, Some(moved))
            }
            _ => {
                let aside = self.second(&seat, &entry, known);
                if aside.as_ref() == Some(&old) {
                    return self.remain(path, entry, (old, gone), record, true);
                }
                let has = record.entry.rights;
                match self.move_aside(aside, &here, &entry, has, known)? {
                    Some(aside) => (aside, None),
                    None => return Ok(Outcome::Later(HERE)),
                }
            }
        };
        self.end(&old, &here);
        self.note(old, gone, None, self.sent);
        if let Some(moved) = moved {
            let sent = self.sent.take();
            let done = self.moved_to(seat.clone(), moved, record);
            self.sent = sent;
            done?;
        }
        Ok(self.gave_way(path, &entry, Some(seat), true))
    }

    /// A file here cannot have its new name, and would get the one that it has
    /// already. So it stays, and the new name ends.
    fn remain(
        &mut self,
        path: String,
        entry: SyncEntry,
        (old, gone): (String, SyncEntry),
        record: &Record,
        twin: bool,
    ) -> Result<Outcome> {
        // The other devices have ended it there.
        let version = gone.version.bumped(self.writer);
        let sent = self.sent.take();
        let kept = self.keep(
            old.clone(),
            SyncEntry {
                version,
                ..entry.clone()
            },
            record,
        );
        self.sent = sent;
        Ok(match kept? {
            true => self.gave_way(path, &entry, Some(old), twin),
            false => Outcome::Later(HERE),
        })
    }

    /// Notes that a file has moved here. `record` is what the list says about it.
    fn moved_to(&mut self, path: String, entry: SyncEntry, record: &Record) -> Result<()> {
        let dest = self.finder.full(&path);
        if record.entry.mtime_ms != entry.mtime_ms {
            disk::set_time_of(&dest, entry.mtime_ms);
        }
        self.allow(&dest, record.entry.rights, entry.rights);
        self.touch(&dest);
        let now = self.stamp(&dest)?;
        let fresh = match record.disk == Some(now) {
            true => record.fresh,
            false => now.fresh(),
        };
        self.arrived.insert(path.clone());
        self.updates.push(Update {
            path,
            entry,
            disk: Some(now),
            fresh,
            from: self.sent,
        });
        Ok(())
    }

    /// What became of a new file that could not have its name. That ends for
    /// everybody. Otherwise the devices would have different files for good.
    fn gave_way(
        &mut self,
        path: String,
        entry: &SyncEntry,
        aside: Option<String>,
        twin: bool,
    ) -> Outcome {
        let Some(aside) = aside else {
            return Outcome::Later(HERE);
        };
        let end = entry.removed(self.folder.own, self.writer, disk::now_ms());
        self.note(path, end, None, None);
        match twin {
            true => Outcome::Collision(aside),
            false => Outcome::Conflict(aside),
        }
    }

    /// Finds the place of a new file. What is in the way goes, if nothing is
    /// lost by that. `old` is the file here that gets the place.
    ///
    /// Where two names cannot both exist, one of them ends on every device, also on
    /// those that could have both. All of them have to choose the same one without
    /// asking each other, so only the names themselves decide: a file gives way to
    /// a folder, and otherwise the name that sorts first stays.
    fn place(
        &mut self,
        path: &str,
        old: Option<&str>,
        known: &mut Known,
        patience: Patience,
    ) -> Result<Place> {
        let mut seat = path.to_owned();
        // Each round removes one obstacle.
        for _ in 0..4 * MAX_DEPTH {
            if old.is_some_and(|old| self.current(old) == seat) {
                return Ok(match seat == path {
                    true => Place::Here,
                    false => Place::Beside(seat),
                });
            }
            let blocked = match self.finder.look(&seat)? {
                Spot::Taken => return Err(taken()),
                Spot::LeftOut => Some(Place::LeftOut),
                Spot::FolderOtherCase(stored) => self.spell(&mut seat, stored, old, patience)?,
                Spot::Blocked(file) => self.make_way(&file, known, false)?,
                _ if seat != path => return Ok(Place::Beside(seat)),
                Spot::Free(dest) => Some(Place::Free(dest)),
                Spot::NoFolder => Some(Place::Free(self.make(path)?)),
                Spot::OtherCase(_, stored) => self.meet(path, stored, old, known, patience)?,
                Spot::File(..) => match self.other_form(path) {
                    // It has the name in another form.
                    Some(twin) => self.meet(path, Some(twin), old, known, patience)?,
                    None => Some(Place::Wait(HERE)),
                },
                Spot::Folder(folder) => self.clear(&folder)?,
            };
            if let Some(blocked) = blocked {
                return Ok(blocked);
            }
        }
        Err(taken())
    }

    /// A file here that has the same name in another form.
    fn other_form(&self, path: &str) -> Option<String> {
        let state = self.folder.state.blocking_lock();
        state.index.other_form(path).map(|path| path.to_string())
    }

    /// Decides between a new file and one here whose name is the same on this disk.
    fn meet(
        &mut self,
        path: &str,
        stored: Option<String>,
        old: Option<&str>,
        known: &mut Known,
        patience: Patience,
    ) -> Result<Option<Place>> {
        let Some(stored) = stored else {
            return Ok(Some(Place::Twin));
        };
        let twin = {
            let state = self.folder.state.blocking_lock();
            state.index.name_of(&self.listed(&stored))
        };
        if old == Some(&*twin) {
            // Nothing but the name of this file changes.
            let (here, name) = (self.finder.full(&stored), file_part(path));
            disk::respell(&here, &here.with_file_name(name))?;
            self.touch(&here);
            self.respelled.push((self.current(&twin), path.to_owned()));
            return Ok(None);
        }
        if patience.unheard && !patience.hurry {
            return Ok(Some(Place::Wait(CASE)));
        }
        let new = known.wants;
        if self
            .learn(&twin, known)
            .is_some_and(|e| !e.deleted && Some(e.sha256) == new)
        {
            return Ok(Some(Place::Same(twin)));
        }
        match path < &*twin {
            true => self.make_way(&twin, known, true),
            false => Ok(Some(Place::Twin)),
        }
    }

    /// Decides between two names of a folder on the way, which are the same on this
    /// disk. Either the folder gets the new one, or the file goes into the folder as
    /// it is.
    fn spell(
        &mut self,
        seat: &mut String,
        stored: Option<String>,
        old: Option<&str>,
        patience: Patience,
    ) -> Result<Option<Place>> {
        let waits = Ok(Some(Place::Wait(CASE)));
        // Windows finds a folder by a short name of its own as well.
        let Some(stored) = stored else {
            return waits;
        };
        let listed = names::composed(&self.listed(&stored)).into_owned();
        let choice = (listed, first_parts(seat, &stored).to_owned());
        if !self.kept.contains(&choice) {
            let (listed, wanted) = (&choice.0, &*choice.1);
            let stays = self.stays(listed, old);
            let state = self.folder.state.blocking_lock();
            let index = &state.index;
            if index.has_files(wanted) {
                // Somebody has just given the folder its name. The next scan notes it.
                return Ok(Some(Place::Wait(HERE)));
            }
            // The other device may just not have heard of the new name, and then it
            // soon moves this file as well.
            if stays && !patience.hurry && self.folder.may_move(index, listed, wanted) {
                return waits;
            }
            // The files that were there have the name that the folder has now.
            let left = index.was_used(wanted) && !index.was_used(listed);
            let keeps = stays && (left || &**listed < wanted);
            drop(state);
            if !keeps {
                let Some(folder) = self.finder.respell(seat, &stored)? else {
                    return waits;
                };
                // The next scan finds the files that nobody has moved.
                self.touch(&self.finder.full(&folder));
                self.respelled
                    .push((names::composed(&stored).into_owned(), folder));
                return Ok(None);
            }
        }
        *seat = in_folder(std::mem::take(seat), &choice.1, &choice.0);
        if let Ok(mut chosen) = self.folder.chosen.lock() {
            if chosen.len() > 1024 {
                chosen.clear();
            }
            chosen.insert(choice.clone());
        }
        self.kept.insert(choice);
        Ok(None)
    }

    /// Whether a file stays in a folder after this step.
    fn stays(&self, folder: &str, old: Option<&str>) -> bool {
        let start = format!("{folder}/");
        let mut arrived = self.arrived.range(start.clone()..);
        if arrived.next().is_some_and(|path| path.starts_with(&start)) {
            return true;
        }
        // The other device cannot have moved a file yet that it does not know. The
        // next scan tells it.
        let renamed = old.is_some_and(|old| names::inside(old, folder));
        let state = self.folder.state.blocking_lock();
        let new = |file: &str| {
            let record = state.index.get(file).filter(|_| renamed);
            record.is_some_and(|r| {
                r.from.is_none() && r.entry.version.is_only_from(state.index.writers())
            })
        };
        let below = state.index.live_below(folder);
        let mut below = below.iter().filter(|file| !self.ending.contains(&***file));
        below.any(|file| !new(file))
    }

    /// How the path of a file is spelled by now.
    fn current(&self, path: &str) -> String {
        let all = self.respelled.iter();
        all.fold(path.to_owned(), |path, (before, after)| {
            in_folder(path, before, after)
        })
    }

    /// How the list spells a path on the disk.
    fn listed(&self, path: &str) -> String {
        let all = self.respelled.iter().rev();
        all.fold(path.to_owned(), |path, (before, after)| {
            in_folder(path, after, before)
        })
    }

    /// Moves a file aside that has the name of a folder on the way, or of a new
    /// file. `stored` is its name on the disk.
    fn make_way(&mut self, stored: &str, known: &mut Known, twin: bool) -> Result<Option<Place>> {
        let waits = |why| Ok(Some(Place::Wait(why)));
        let file = {
            let state = self.folder.state.blocking_lock();
            state.index.name_of(&self.listed(stored))
        };
        if self.ending.contains(&file) || self.learn(&file, known).is_none_or(|e| e.deleted) {
            return waits(HERE);
        }
        let Some(claim) = self.folder.claim(&file) else {
            return waits(BUSY);
        };
        self.claims.push(claim);
        let Some(record) = known.record(&file).cloned() else {
            return waits(HERE);
        };
        let now = self.current(&file);
        let Some((here, _)) = unchanged(&mut self.finder, &now, &record)? else {
            self.folder.note_changed(&now);
            return waits(HERE);
        };
        let aside = self.second(&file, &record.entry, known);
        let has = record.entry.rights;
        let Some(aside) = self.move_aside(aside, &here, &record.entry, has, known)? else {
            return waits(HERE);
        };
        self.touch(&here);
        self.finder.start_over();
        let gone = record.entry;
        let end = gone.removed(self.folder.own, self.writer, disk::now_ms());
        self.note(file.clone(), end, None, None);
        let why = match twin {
            true => "has the same name as a new file here",
            false => "is a folder now",
        };
        self.folder.warn_once(format!(
            "{} {why}. Saved the file as {}.",
            disk::shown(&file),
            disk::shown(&aside)
        ));
        Ok(None)
    }

    /// Notes what the list says about one more file, and returns that.
    fn learn(&mut self, path: &str, known: &mut Known) -> Option<SyncEntry> {
        self.announced.add(path);
        known.learn(&self.folder.state.blocking_lock().index, path);
        known.record(path).map(|record| record.entry.clone())
    }

    /// The second name of a file.
    fn second(&mut self, path: &str, entry: &SyncEntry, known: &mut Known) -> Option<String> {
        let aside = second_name(path, entry, &self.folder.state.blocking_lock().index)?;
        self.learn(&aside, known);
        Some(aside)
    }

    /// Removes a folder that has the name of a file, once its own files are gone.
    fn clear(&mut self, folder: &str) -> Result<Option<Place>> {
        if self.prune() {
            return Ok(None);
        }
        let below = {
            let state = self.folder.state.blocking_lock();
            state.index.live_below(&self.listed(folder))
        };
        let below = below.iter().filter(|file| !self.ended.contains(&***file));
        let mut below = below.peekable();
        if below.peek().is_some() {
            let stays = below.find(|file| !self.ending.contains(&***file));
            let stays = stays.map(|file| self.finder.look(&self.current(file)));
            let stays = stays.transpose()?;
            // The scan may not know yet that they are gone.
            return Ok(Some(match stays {
                Some(Spot::File(..)) => Place::Folder,
                _ => Place::Wait(HERE),
            }));
        }
        let left = disk::list_below(self.finder.root(), folder, &self.folder.private(), false)?;
        if left.partial || !left.away.is_empty() {
            return Err(taken());
        } else if !left.files.is_empty() {
            return Ok(Some(Place::Wait(HERE)));
        }
        let full = self.finder.full(folder);
        if !disk::remove_leftovers(&full)? {
            // Somebody may need what is in there, such as hidden files.
            let spare = spare_name(folder, self.folder.own, disk::now_ms());
            let spare = spare.ok_or_else(taken)?;
            disk::rename_new(&full, &self.finder.full(&spare))?;
            self.folder.warn_once(format!(
                "{} is a file now. What was left in the folder is in {}.",
                disk::shown(folder),
                disk::shown(&spare)
            ));
        }
        self.touch(&full);
        self.finder.start_over();
        Ok(None)
    }

    /// Notes that a file is gone.
    fn end(&mut self, path: &str, full: &Path) {
        self.ended.insert(path.to_owned());
        self.emptied.extend(full.parent().map(Path::to_owned));
        self.touch(full);
    }

    /// Removes the folders that this step emptied. Tells whether it left any.
    fn prune(&mut self) -> bool {
        let emptied = std::mem::take(&mut self.emptied);
        for folder in &emptied {
            prune_empty_folders(self.finder.root(), folder);
        }
        self.finder.start_over();
        !emptied.is_empty()
    }

    fn note(
        &mut self,
        path: String,
        entry: SyncEntry,
        disk: Option<DiskStamp>,
        from: Option<Device>,
    ) {
        if !entry.deleted {
            self.arrived.insert(path.clone());
        }
        self.updates.push(Update {
            path,
            entry,
            fresh: disk.is_some_and(|stamp| stamp.fresh()),
            disk,
            from,
        });
    }

    /// The content here stays as it is, but gets another entry. Returns false if
    /// the file is not there any more, so that it cannot get its new rights.
    fn keep(&mut self, path: String, entry: SyncEntry, record: &Record) -> Result<bool> {
        let (then, now) = (record.entry.rights.rights(), entry.rights.rights());
        let mut disk = record.disk;
        if then != now && !entry.deleted && self.folder.usual.is_some() {
            let Spot::File(full, _) = self.finder.look(&path)? else {
                return Ok(false);
            };
            self.allow(&full, record.entry.rights, entry.rights);
            let done = self.stamp(&full)?.rights;
            if let Some(seen) = disk.as_mut().and_then(|disk| disk.rights.as_mut())
                && let Some(done) = done
            {
                // Only these. If something else differs, somebody changed it
                // here, and the next scan has to find that.
                if then.executable != now.executable {
                    seen.executable = done.executable;
                }
                if then.private != now.private {
                    seen.private = done.private;
                }
            }
        }
        self.updates.push(Update {
            path,
            entry,
            disk,
            fresh: record.fresh,
            from: self.sent,
        });
        Ok(true)
    }

    fn stamp(&self, path: &Path) -> Result<DiskStamp> {
        let meta = path.symlink_metadata()?;
        let mut stamp = DiskStamp::of_path(path, &meta);
        stamp.rights = stamp.rights.filter(|_| self.folder.usual.is_some());
        Ok(stamp)
    }

    /// The mode of a new file with these rights.
    fn mode_of_new(&self, rights: Agreed) -> Option<u32> {
        let usual = self.folder.usual;
        usual.map(|usual| usual.of_new(rights.rights()))
    }

    /// The mode of a file here after its rights changed on another device. It
    /// can be more private than the others know, and then it stays so.
    fn mode_after(&self, here: &fs::Metadata, then: Agreed, now: Agreed) -> Option<u32> {
        let (usual, mode) = (self.folder.usual?, rights::mode(here)?);
        Some(usual.changed(mode, then.rights(), now.rights()))
    }

    /// Changes the rights of a file here in the same way.
    fn allow(&self, path: &Path, then: Agreed, now: Agreed) {
        if let Some(usual) = self.folder.usual {
            rights::set(path, usual, then.rights(), now.rights());
        }
    }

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
        Ok(folder.join(file_part(path)))
    }

    /// Gives a file here its second name instead of the one it has. `has` are
    /// its rights before.
    fn move_aside(
        &mut self,
        aside: Option<String>,
        here: &Path,
        entry: &SyncEntry,
        has: Agreed,
        known: &mut Known,
    ) -> Result<Option<String>> {
        let mut moved = false;
        let place = |to: &Path| {
            disk::rename_new(here, to)?;
            moved = true;
            Ok(())
        };
        let aside = self.put_aside(aside, Some(here), entry, has, known, place)?;
        // The same second file can have been there already.
        if aside.is_some() && !moved {
            disk::remove_file(here)?;
        }
        Ok(aside)
    }

    /// Puts a file under its second name, unless something else has that.
    /// Fine if the same file is there already, but not if that is the one that is
    /// `leaving`. `has` are the rights that the file gets by that.
    fn put_aside(
        &mut self,
        aside: Option<String>,
        leaving: Option<&Path>,
        loser: &SyncEntry,
        mut has: Agreed,
        known: &mut Known,
        place: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Option<String>> {
        let Some(mut aside) = aside else {
            return Ok(None);
        };
        if let Spot::OtherCase(..) = self.finder.look(&aside)? {
            // Another second file has the name in another case.
            let Some(longer) = longer_name(&aside, loser) else {
                return Ok(None);
            };
            self.learn(&longer, known);
            aside = longer;
        }
        // The list only says so after this step.
        if self.ended.contains(&aside) {
            return Ok(None);
        }
        let dest = match self.finder.look(&aside)? {
            Spot::File(dest, _) => {
                let opened = self.finder.open(&aside)?;
                let Some((_, mut file, _)) = opened else {
                    return Ok(None);
                };
                if disk::hash(&mut file)?.0 != loser.sha256 {
                    return Ok(None);
                }
                // The disk can have another form of either name.
                if let Some(leaving) = leaving
                    && fs::canonicalize(leaving)? == fs::canonicalize(&dest)?
                {
                    return Ok(None);
                }
                let old = known.record(&aside);
                has = old.map_or_else(Agreed::default, |old| old.entry.rights);
                dest
            }
            spot => {
                let dest = match spot {
                    Spot::Free(dest) => dest,
                    Spot::NoFolder => self.make(&aside)?,
                    _ => return Ok(None),
                };
                place(&dest)?;
                self.touch(&dest);
                dest
            }
        };
        let entry = match known.record(&aside) {
            Some(record) => aside_over(loser, &record.entry, self.writer),
            None => aside_entry(loser),
        };
        self.allow(&dest, has, entry.rights);
        let now = self.stamp(&dest)?;
        self.note(aside.clone(), entry, Some(now), None);
        Ok(Some(aside))
    }
}

fn file_part(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// Exchanges the folder at the start of a path, if it is that one.
fn in_folder(path: String, old: &str, new: &str) -> String {
    match path.get(old.len()..) {
        Some(rest) if names::inside(&path, old) => format!("{new}{rest}"),
        _ => path,
    }
}

/// Moves a file. Some folders look like one disk but are not.
fn move_file(from: &Path, to: &Path, entry: &SyncEntry) -> Result<()> {
    match disk::rename_new(from, to) {
        Err(e) if e.kind() == ErrorKind::CrossesDevices => {}
        done => return Ok(done?),
    }
    let (mut file, folder) = (disk::open_nofollow_read(from)?, to.parent().unwrap_or(to));
    let mode = rights::mode(&file.metadata()?);
    let copy = disk::copy(&mut file, folder, entry)?;
    copy.ok_or("A synced file changed while it moved.")?
        .persist(to, mode)?;
    Ok(disk::remove_file(from)?)
}

/// Whether the list still says what the plan was based on.
fn look_up(index: &Index, action: &Action, room: &mut Room) -> Option<Known> {
    let path = action.path();
    let mut known = Known {
        path: path.to_owned(),
        wants: match action {
            Action::Pull { entry, .. } => Some(entry.sha256),
            _ => None,
        },
        aside: None,
        twin: index.other_form(path).is_some(),
        records: Vec::with_capacity(3),
    };
    known.learn(index, path);
    let content = known.content(path);
    let fits = match action {
        Action::Adopt { entry, .. } => known
            .record(path)
            .is_some_and(|r| r.entry.same_content(entry)),
        Action::Delete { replaces, .. } | Action::Pull { replaces, .. } => content == *replaces,
        Action::Yield { loser, .. } => content == Some(loser.sha256),
        Action::Keep { winner, .. } => content == Some(winner.sha256),
    };
    if !fits {
        return None;
    }
    if action.adds() {
        room.files = room.files.checked_sub(1)?;
    }
    // The plan can be older than what other devices have sent since. One more
    // change always fits when a file ends.
    match action.bulk(index) {
        0 => {}
        1..ONE_MORE if action.removes() => {}
        more => room.bulk = room.bulk.checked_sub(more)?,
    }
    known.aside = match action {
        Action::Pull {
            entry,
            replaces: None,
            from: Some(old),
            ..
        } => {
            known.learn(index, &old.0);
            known.content(&old.0).filter(|has| *has == entry.sha256)?;
            None
        }
        Action::Yield { aside, .. } | Action::Keep { aside, .. } => Some(aside.clone()),
        _ => None,
    };
    if let Some(aside) = known.aside.clone() {
        known.learn(index, &aside);
    }
    Some(known)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::blocking;
    use super::super::entry::Order;
    use super::super::entry::tests::{A, B, clock, device, gone, live};
    use super::super::find::init_sync_root;
    use super::super::own::Homes;
    use super::super::plan::{Verdict, judge, plan};
    #[cfg(unix)]
    use super::super::rights::Rights;
    use super::super::store::STATE_FILE;
    use super::super::tests::{entry, folder, folder_with, put};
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
            let (temp, mut file) = disk::create_temp(&folder.root, false).expect("temp");
            file.write_all(data).expect("written");
            temp
        });
        let names = [Some(action.path()), action.old_name()].into_iter();
        let needed = temp.is_some() || action.ending().is_some();
        let claims = names.flatten().filter(|_| needed);
        let claims = claims.map(|name| folder.claim(name).expect("free"));
        Ready {
            claims: claims.collect(),
            action,
            temp,
            as_sent: true,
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
            assert_eq!(outcome, Outcome::Later(HERE));
        }
        for (name, ..) in all {
            assert_eq!(read(&folder, name), "just now", "{name}");
        }
        // What arrived need not arrive again.
        let kept = tree(&folder);
        let kept = kept.iter().filter(|name| name.ends_with(".part"));
        assert_eq!(kept.count(), 4);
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
        assert_eq!(back.version.compare(&old.version), Order::LocalDominates);
        Ok(())
    }

    #[tokio::test]
    async fn names_that_differ_in_case_keep_both_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        for name in ["alpha.txt", "Beta.txt"] {
            fs::write(folder.root.join(name), b"ours")?;
        }
        // The second name can be taken in the same way.
        fs::write(folder.root.join("Beta.conflict-fedcba98-1.txt"), b"x")?;
        folder.refresh().await?;
        let ours = entry(&folder, "alpha.txt").await.ok_or("missing")?;
        let sent = live(b"theirs", 1000, B, &[(B, 1)]);
        let sent = [
            ("Alpha.txt", &b"theirs"[..], &sent),
            ("beta.txt", b"theirs", &sent),
        ];
        let done = receive(&folder, &sent).await;
        // The name that sorts first stays, whoever made the file.
        assert_eq!(done[0], Outcome::Synced(6));
        assert_eq!(read(&folder, "Alpha.txt"), "theirs");
        assert_eq!(read(&folder, "Beta.txt"), "ours");
        no_leftovers(&folder);
        if !ignores_case(&folder) {
            assert_eq!(done[1], Outcome::Synced(6));
            assert_eq!(read(&folder, "alpha.txt"), "ours");
            return Ok(());
        }
        let Outcome::Collision(aside) = &done[1] else {
            panic!("{done:?}");
        };
        assert!(aside.starts_with("beta.conflict-fedcba98-1-"), "{aside}");
        assert_eq!(read(&folder, aside), "theirs");
        let second = second_name("alpha.txt", &ours, &Index::default()).ok_or("name")?;
        assert_eq!(read(&folder, &second), "ours");
        // The other names end for everybody.
        for name in ["alpha.txt", "beta.txt"] {
            let state = folder.state.lock().await;
            let record = state.index.get(name).ok_or("missing")?;
            assert!(record.entry.deleted && record.from.is_none(), "{name}");
        }
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// Somebody gives a file its first name back on a disk that has room for both.
    /// Here it can only have the second name, which it has already.
    #[tokio::test]
    async fn a_file_that_gets_its_first_name_back_is_never_deleted() -> Result<()> {
        for blocked in ["Notes.txt", "Notes.txt/inside"] {
            let dir = tempfile::tempdir()?;
            let folder = folder(dir.path())?;
            let at = |name: &str| folder.root.join(name);
            if let Some(parent) = at(blocked).parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(at(blocked), b"another")?;
            // The name comes from the time of the file, which moves with it.
            let ours = live(b"text", 1_000_000, A, &[(A, 1)]);
            let second = second_name("notes.txt", &ours, &Index::default()).ok_or("name")?;
            fs::write(at(&second), b"text")?;
            disk::set_time_of(&at(&second), ours.mtime_ms);
            folder.refresh().await?;
            let here = entry(&folder, &second).await.ok_or("missing")?;
            assert_eq!(
                second_name("notes.txt", &here, &Index::default()).as_ref(),
                Some(&second)
            );
            let gone = here.removed(device(B), device(B), 9000);
            let back = SyncEntry {
                version: clock(&[(B, 1)]),
                ..here.clone()
            };
            let sent = [("notes.txt", back), (&*second, gone)];
            let mut done = Vec::new();
            for _ in 0..3 {
                done.extend(hear_in_the_end(&folder, &sent, &["text"]).await);
                folder.refresh().await?;
            }
            let all = tree(&folder).into_iter().filter(|name| at(name).is_file());
            let all: Vec<_> = all.map(|name| read(&folder, &name)).collect();
            assert!(all.contains(&"text".to_owned()), "{done:?}");
            assert!(all.contains(&"another".to_owned()), "{done:?}");
            assert!(is_settled(&folder).await);
            no_leftovers(&folder);
        }
        Ok(())
    }

    /// Two people have the same file, and nobody needs a copy of it.
    #[tokio::test]
    async fn one_file_is_enough_for_two_names_with_the_same_content() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        if !ignores_case(&folder) {
            return Ok(());
        }
        for name in ["one.txt", "Two.txt"] {
            fs::write(folder.root.join(name), name)?;
        }
        folder.refresh().await?;
        let sent = [("One.txt", made("one.txt")), ("two.txt", made("Two.txt"))];
        let done = hear(&folder, &sent, &["one.txt", "Two.txt"]).await;
        let wanted = [
            ("One.txt".into(), Outcome::Moved("one.txt".into())),
            ("two.txt".into(), Outcome::Collision("Two.txt".into())),
        ];
        assert_eq!(done, wanted);
        assert_eq!(tree(&folder), ["One.txt", "Two.txt"]);
        assert_eq!(listed(&folder).await, ["One.txt", "Two.txt"]);
        // On another device both files exist, and somebody deletes one of them at the
        // same moment. The text of the other one stays.
        let state = folder.state.lock().await;
        for name in ["One.txt", "Two.txt"] {
            let here = &state.index.get(name).ok_or("missing")?.entry;
            let before = match name {
                "One.txt" => made("one.txt").version,
                _ => clock(&[(A, 1)]),
            };
            let end = before.bumped(device("00000000000000aa"));
            assert_eq!(here.version.compare(&end), Order::Concurrent, "{name}");
        }
        drop(state);
        assert!(hear(&folder, &sent, &[]).await.is_empty());
        assert!(is_settled(&folder).await);
        no_leftovers(&folder);
        Ok(())
    }

    /// Two people made a folder with the same name but for the case, or a file and
    /// a folder. This disk has only room for one of them.
    #[tokio::test]
    async fn folders_in_another_case_become_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        if !ignores_case(&folder) {
            return Ok(());
        }
        for (name, text) in [
            ("Docs/a", "ours"),
            ("Docs/deep/same", "same"),
            ("work/a", "ours"),
            ("game", "a file"),
            ("Tool/part", "part"),
        ] {
            let path = folder.root.join(name);
            fs::create_dir_all(path.parent().ok_or("folder")?)?;
            fs::write(path, text)?;
        }
        folder.refresh().await?;
        let sent = [
            ("docs/a", made("theirs")),
            ("docs/Deep/same", made("same")),
            ("docs/new", made("new")),
            ("Work/b", made("theirs")),
            ("Game/deep/x", made("in a folder")),
            ("tool", made("a file, too")),
        ];
        let texts = ["theirs", "same", "new", "in a folder", "a file, too"];
        let done = hear(&folder, &sent, &texts).await;
        let later: Vec<_> = done
            .iter()
            .filter(|(_, o)| matches!(o, Outcome::Later(_)))
            .collect();
        // Its folder has just got another name, which only a scan notes.
        assert!(
            later.len() == 1 && later[0].0 == "docs/Deep/same",
            "{done:?}"
        );
        folder.refresh().await?;
        hear(&folder, &sent, &["same"]).await;
        let all = visible(&folder);
        let aside = |start: &str| {
            let start = format!("{start}.conflict-");
            let mut found = all.iter().filter(|name| name.starts_with(&start));
            let one = found.next().unwrap_or_else(|| panic!("{start} in {all:?}"));
            assert!(found.next().is_none(), "{all:?}");
            one.clone()
        };
        // The newer version keeps the name, as if both had the same one.
        for (name, text) in [
            ("Docs/a".into(), "ours"),
            (aside("Docs/a"), "theirs"),
            ("Docs/Deep/same".into(), "same"),
            ("Docs/new".into(), "new"),
            ("Work/a".into(), "ours"),
            ("Work/b".into(), "theirs"),
            (aside("game"), "a file"),
            ("Game/deep/x".into(), "in a folder"),
            (aside("tool"), "a file, too"),
            ("Tool/part".into(), "part"),
        ] {
            assert!(all.contains(&name), "{name}: {all:?}");
            assert_eq!(read(&folder, &name), text, "{name}");
        }
        assert_eq!((all.len(), listed(&folder).await), (10, all.clone()));
        for name in [
            "docs/a",
            "docs/Deep/same",
            "docs/new",
            "work/a",
            "game",
            "tool",
        ] {
            let end = entry(&folder, name).await;
            assert!(end.is_some_and(|end| end.deleted), "{name} ends for all");
        }
        assert!(hear(&folder, &sent, &[]).await.is_empty());
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// Somebody here gave a folder another name. A new file for the old one comes
    /// from a device that has not heard of that yet.
    #[tokio::test]
    async fn a_folder_with_a_new_name_waits_for_the_others() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        if !ignores_case(&folder) {
            return Ok(());
        }
        fs::create_dir(folder.root.join("Docs"))?;
        fs::write(folder.root.join("Docs/a"), b"one")?;
        folder.refresh().await?;
        fs::rename(folder.root.join("Docs"), folder.root.join("docs"))?;
        let sent = [("Docs/new", made("new"))];
        // No scan has seen that so far. Nobody may take it back because of this.
        let done = hear(&folder, &sent, &["new"]).await;
        assert_eq!(done, [("Docs/new".into(), Outcome::Later(HERE))]);
        assert_eq!(visible(&folder), ["docs/a"]);
        folder.refresh().await?;
        let done = hear(&folder, &sent, &["new"]).await;
        assert_eq!(done, [("Docs/new".into(), Outcome::Later(CASE))]);
        // It never answers. Then the new name stays, although the old one sorts
        // first.
        let done = hear_in_the_end(&folder, &sent, &["new"]).await;
        let seat = Outcome::Collision("docs/new".into());
        assert_eq!(done, [("Docs/new".into(), seat)]);
        assert_eq!(visible(&folder), ["docs/a", "docs/new"]);
        assert!(is_settled(&folder).await);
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
        assert_eq!(done, [Outcome::Later(HERE)]);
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
                Verdict::Do(action) => look_up(index, &action, &mut index.room()),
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

    /// Does what device B sent at once, as an exchange does. The texts are what
    /// it would send for new contents.
    async fn hear(
        folder: &Arc<Folder>,
        sent: &[(&str, SyncEntry)],
        texts: &[&str],
    ) -> Vec<(String, Outcome)> {
        hear_with(folder, sent, texts, false).await
    }
    /// The same after some time, when nothing else has helped.
    async fn hear_in_the_end(
        folder: &Arc<Folder>,
        sent: &[(&str, SyncEntry)],
        texts: &[&str],
    ) -> Vec<(String, Outcome)> {
        hear_with(folder, sent, texts, true).await
    }
    async fn hear_with(
        folder: &Arc<Folder>,
        sent: &[(&str, SyncEntry)],
        texts: &[&str],
        hurry: bool,
    ) -> Vec<(String, Outcome)> {
        let sent = sent.iter().map(|(path, e)| ((*path).to_owned(), e.clone()));
        let sent: BTreeMap<_, _> = sent.collect();
        let state = folder.state.lock().await;
        let room = state.index.room().files;
        let mut actions = plan(&state.index, &sent, room, |_, _| false).actions;
        drop(state);
        if hurry {
            actions.iter_mut().for_each(Action::hurry);
        }
        // Those that end come first, then those that move.
        actions.sort_by_key(|action| match action.ending() {
            Some(_) => usize::from(action.old_name().is_some()),
            None => 2,
        });
        let work = actions.into_iter().map(|action| {
            let wants = action.wants().map(|entry| entry.sha256);
            let text = texts.iter().find(|t| Some(Sha::of(t.as_bytes())) == wants);
            assert!(wants.is_none() || text.is_some(), "{action:?}");
            let as_sent = action.is_as_sent(&sent);
            let ready = ready(folder, action, text.unwrap_or(&"").as_bytes());
            Ready { as_sent, ..ready }
        });
        let work: Vec<_> = work.collect();
        let paths: Vec<_> = work.iter().map(|w| w.action.path().to_owned()).collect();
        paths.into_iter().zip(step(folder, work).await).collect()
    }
    /// Every file and folder, exactly as its name is stored.
    fn tree(folder: &Folder) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).expect("folder").flatten() {
                let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
                if name == STATE_FILE {
                    continue;
                } else if entry.file_type().expect("kind").is_dir() {
                    walk(&entry.path(), &format!("{name}/"), out);
                } else {
                    out.push(name);
                }
            }
        }
        let mut all = Vec::new();
        walk(&folder.root, "", &mut all);
        all.sort();
        all
    }
    /// The same without hidden files, such as those that have partly arrived.
    fn visible(folder: &Folder) -> Vec<String> {
        let mut all = tree(folder);
        all.retain(|path| path.split('/').all(|name| !name.starts_with('.')));
        all
    }
    async fn listed(folder: &Folder) -> Vec<String> {
        let index = &folder.state.lock().await.index;
        let live = index.iter().filter(|(_, record)| !record.entry.deleted);
        live.map(|(path, _)| path.to_string()).collect()
    }
    /// The next scans change nothing, so other devices hear nothing new.
    async fn is_settled(folder: &Arc<Folder>) -> bool {
        let before = folder.state.lock().await.index.revision();
        folder.refresh().await.expect("scan");
        folder.state.lock().await.index.revision() == before
    }
    fn ignores_case(folder: &Folder) -> bool {
        folder.root.join(STATE_FILE.to_uppercase()).exists()
    }
    /// Entries of device B after it changed something that device A made.
    fn ended(data: &str) -> SyncEntry {
        gone(data.as_bytes(), 9, B, &[(A, 1), (B, 1)])
    }
    fn made(data: &str) -> SyncEntry {
        live(data.as_bytes(), 1_000_000, B, &[(B, 1)])
    }

    #[tokio::test]
    async fn a_file_that_moves_is_renamed_and_not_copied() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::create_dir(at("old"))?;
        fs::write(at("old/film"), b"film")?;
        let place = |name: &str| disk::place(&fs::metadata(at(name)).expect("file"));
        let before = place("old/film");
        folder.refresh().await?;
        let sent = [("old/film", ended("film")), ("new/er/film", made("film"))];
        let done = hear(&folder, &sent, &[]).await;
        let moved = ("new/er/film".into(), Outcome::Moved("old/film".into()));
        assert_eq!(done, [moved]);
        assert_eq!(tree(&folder), ["new/er/film"]);
        assert_eq!(place("new/er/film"), before);
        assert!(!at("old").exists(), "the empty folder goes as well");
        for (path, entry_sent) in &sent {
            assert_eq!(entry(&folder, path).await.as_ref(), Some(entry_sent));
        }
        let time = DiskStamp::of(&fs::metadata(at("new/er/film"))?).mtime_ms();
        assert_eq!(time, 1_000_000);
        no_leftovers(&folder);
        assert!(is_settled(&folder).await);
        Ok(())
    }

    #[tokio::test]
    async fn a_file_that_changed_here_does_not_move_away() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("a"), b"one")?;
        folder.refresh().await?;
        fs::write(folder.root.join("a"), b"an hour of work")?;
        let sent = [("a", ended("one")), ("b", made("one"))];
        let done = hear(&folder, &sent, &[]).await;
        assert_eq!(done, [("b".into(), Outcome::Later(HERE))]);
        assert_eq!(read(&folder, "a"), "an hour of work");
        // The scan finds the work. Then it stays, and the other file is new.
        folder.refresh().await?;
        hear(&folder, &sent, &["one"]).await;
        assert_eq!(read(&folder, "a"), "an hour of work");
        assert_eq!(read(&folder, "b"), "one");
        Ok(())
    }

    #[tokio::test]
    async fn a_folder_can_change_the_case_of_its_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &str| fs::write(folder.root.join(name), data);
        fs::create_dir_all(folder.root.join("Docs/Deep"))?;
        write("Docs/a", "one")?;
        write("Docs/Deep/b", "two")?;
        write("Docs/Edit", "three")?;
        write("Docs/.DS_Store", "x")?;
        folder.refresh().await?;
        // Made here, so the other device does not know it yet.
        write("Docs/mine", "mine")?;
        folder.refresh().await?;
        let sent = [
            ("Docs/a", ended("one")),
            ("Docs/Deep/b", ended("two")),
            ("Docs/Edit", ended("three")),
            ("docs/a", made("one")),
            ("docs/deep/b", made("two")),
            ("docs/edit", made("four")),
        ];
        let done = hear(&folder, &sent, &["four"]).await;
        assert!(
            done.iter().all(|(_, o)| !matches!(o, Outcome::Later(_))),
            "{done:?}"
        );
        for (path, text) in [
            ("docs/a", "one"),
            ("docs/deep/b", "two"),
            ("docs/edit", "four"),
        ] {
            assert_eq!(read(&folder, path), text, "{path}");
        }
        folder.refresh().await?;
        if ignores_case(&folder) {
            // The folder itself has the new name, and nothing in it was lost.
            let names = [
                "docs/.DS_Store",
                "docs/a",
                "docs/deep/b",
                "docs/edit",
                "docs/mine",
            ];
            assert_eq!(tree(&folder), names);
            assert_eq!(listed(&folder).await, &names[1..]);
        } else {
            assert_eq!(read(&folder, "Docs/mine"), "mine");
        }
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// The only file in the folder, so nothing else shows that it was renamed.
    #[tokio::test]
    async fn an_edit_here_follows_a_folder_that_changes_its_case() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::create_dir(folder.root.join("Docs"))?;
        fs::write(folder.root.join("Docs/a"), b"one")?;
        folder.refresh().await?;
        fs::write(folder.root.join("Docs/a"), b"edited")?;
        folder.refresh().await?;
        let sent = [("Docs/a", ended("one")), ("docs/a", made("one"))];
        let done = hear(&folder, &sent, &[]).await;
        assert_eq!(done, [("docs/a".into(), Outcome::Moved("Docs/a".into()))]);
        assert_eq!(tree(&folder), ["docs/a"]);
        assert_eq!(read(&folder, "docs/a"), "edited");
        assert_eq!(listed(&folder).await, ["docs/a"]);
        // The other device hears of it, and there is nothing left to do.
        let state = folder.state.lock().await;
        assert!(state.index.get("docs/a").is_some_and(|r| r.from.is_none()));
        drop(state);
        assert_eq!(hear(&folder, &sent, &[]).await, []);
        assert!(is_settled(&folder).await);
        Ok(())
    }

    #[tokio::test]
    async fn edits_and_other_files_follow_a_folder_together() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::create_dir_all(folder.root.join("Docs/deep"))?;
        for name in ["Docs/a", "Docs/deep/b", "Read.me"] {
            fs::write(folder.root.join(name), name)?;
        }
        folder.refresh().await?;
        fs::write(folder.root.join("Docs/a"), b"edited")?;
        folder.refresh().await?;
        let sent = [
            ("Docs/a", ended("Docs/a")),
            ("Docs/deep/b", ended("Docs/deep/b")),
            ("Read.me", ended("Read.me")),
            ("docs/a", made("Docs/a")),
            ("docs/deep/b", made("Docs/deep/b")),
            ("READ.me", made("Read.me")),
        ];
        let done = hear(&folder, &sent, &[]).await;
        let moved = |(_, outcome): &(String, Outcome)| matches!(outcome, Outcome::Moved(_));
        assert!(done.len() == 3 && done.iter().all(moved), "{done:?}");
        let names = ["READ.me", "docs/a", "docs/deep/b"];
        assert_eq!(
            (tree(&folder), listed(&folder).await),
            (
                names.map(str::to_owned).to_vec(),
                names.map(str::to_owned).to_vec()
            )
        );
        assert_eq!(read(&folder, "docs/a"), "edited");
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// On the other device both folders exist, so none of them is renamed.
    #[tokio::test]
    async fn a_folder_keeps_its_name_while_files_need_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        if !ignores_case(&folder) {
            return Ok(());
        }
        hear(&folder, &[("Docs/stays", made("stays"))], &["stays"]).await;
        fs::write(folder.root.join("Docs/a"), b"one")?;
        folder.refresh().await?;
        let sent = [("Docs/a", ended("one")), ("docs/a", made("one"))];
        let done = hear(&folder, &sent, &[]).await;
        let stays = Outcome::Collision("Docs/a".into());
        assert_eq!(done, [("docs/a".into(), stays)]);
        // The other device hears that the file is where it was before.
        let back = entry(&folder, "Docs/a").await.ok_or("missing")?;
        let order = back.version.compare(&sent[0].1.version);
        assert!(!back.deleted && order == Order::LocalDominates);
        // Another file here has the name that this one would get.
        fs::write(folder.root.join("c"), b"two")?;
        folder.refresh().await?;
        let sent = [("c", ended("two")), ("docs/stays", made("two"))];
        let done = hear(&folder, &sent, &[]).await;

        let aside = "Docs/stays.conflict-fedcba98-1000";
        let aside = Outcome::Collision(aside.into());
        assert_eq!(done, [("docs/stays".into(), aside)]);
        // One that is free there.
        fs::write(folder.root.join("d"), b"three")?;
        folder.refresh().await?;
        let sent = [("d", ended("three")), ("docs/d", made("three"))];
        hear(&folder, &sent, &[]).await;
        let names = [
            "Docs/a",
            "Docs/d",
            "Docs/stays",
            "Docs/stays.conflict-fedcba98-1000",
        ];
        assert_eq!(tree(&folder), names);
        assert_eq!(listed(&folder).await, names);
        assert!(is_settled(&folder).await);
        Ok(())
    }

    #[tokio::test]
    async fn a_file_and_a_folder_take_each_others_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &str| fs::write(folder.root.join(name), data);
        fs::create_dir_all(folder.root.join("pack/deep"))?;
        write("page", "a file")?;
        write("same", "same")?;
        write("pack/deep/part", "part")?;
        // The Finder leaves these everywhere.
        write("pack/.DS_Store", "x")?;
        write("pack/deep/.DS_Store", "x")?;
        folder.refresh().await?;
        let sent = [
            ("page", ended("a file")),
            ("page/index", made("a folder")),
            ("same", ended("same")),
            ("same/same", made("same")),
            ("pack/deep/part", ended("part")),
            ("pack", made("now a file")),
        ];
        let done = hear(&folder, &sent, &["a folder", "same", "now a file"]).await;
        assert!(
            done.iter().all(|(_, o)| !matches!(o, Outcome::Later(_))),
            "{done:?}"
        );
        assert_eq!(tree(&folder), ["pack", "page/index", "same/same"]);
        assert_eq!(read(&folder, "pack"), "now a file");
        assert_eq!(read(&folder, "page/index"), "a folder");
        for (path, entry_sent) in &sent {
            assert_eq!(entry(&folder, path).await.as_ref(), Some(entry_sent));
        }
        no_leftovers(&folder);
        assert!(is_settled(&folder).await);
        Ok(())
    }

    #[tokio::test]
    async fn what_else_was_in_a_folder_stays_when_a_file_replaces_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::create_dir_all(folder.root.join("pack/.git"))?;
        fs::write(folder.root.join("pack/.git/config"), b"mine")?;
        fs::write(folder.root.join("pack/part"), b"part")?;
        folder.refresh().await?;
        let sent = [("pack/part", ended("part")), ("pack", made("file"))];
        hear(&folder, &sent, &["file"]).await;
        assert_eq!(read(&folder, "pack"), "file");
        let all = tree(&folder);
        assert!(
            all.len() == 2 && all[1].starts_with("pack.conflict-"),
            "{all:?}"
        );
        assert_eq!(read(&folder, &all[1]), "mine");
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// A file and a folder cannot have the same name on any device. All of them
    /// give the file another one.
    #[tokio::test]
    async fn a_file_gives_way_to_a_folder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &str| fs::write(folder.root.join(name), data);
        write("page", "one")?;
        fs::create_dir(folder.root.join("pack"))?;
        write("pack/part", "part")?;
        folder.refresh().await?;
        // Both changed here while the other device replaced them.
        write("page", "edited")?;
        write("pack/part", "edited")?;
        folder.refresh().await?;
        let sent = [
            ("page", ended("one")),
            ("page/index", made("index")),
            ("pack/part", ended("part")),
            ("pack", made("file")),
        ];
        let mut rounds = 0;
        while !hear(&folder, &sent, &["index", "file"]).await.is_empty() {
            rounds += 1;
            assert!(rounds < 5, "it never ends");
        }
        let second = "pack.conflict-fedcba98-1000";
        assert_eq!(read(&folder, second), "file");
        assert_eq!(read(&folder, "pack/part"), "edited");
        assert_eq!(read(&folder, "page/index"), "index");
        let all = tree(&folder);
        assert_eq!(all.len(), 4, "{all:?}");
        assert!(all[2].starts_with("page.conflict-01234567-"), "{all:?}");
        assert_eq!(read(&folder, &all[2]), "edited");
        // The names end for everybody, and nothing is left to do.
        for path in ["page", "pack"] {
            let end = entry(&folder, path).await.ok_or("missing")?;
            assert!(end.deleted, "{path}");
            let order = end.version.compare(&clock(&[(B, 1)]));
            assert_eq!(order, Order::LocalDominates, "{path}");
        }
        assert!(is_settled(&folder).await);
        no_leftovers(&folder);
        Ok(())
    }

    /// The same if the folder has a file that no scan has found yet.
    #[tokio::test]
    async fn a_file_waits_while_a_folder_has_unknown_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::create_dir(folder.root.join("pack"))?;
        fs::write(folder.root.join("pack/new"), b"new")?;
        let sent = [("pack", made("file"))];
        let done = hear(&folder, &sent, &["file"]).await;
        assert_eq!(done, [("pack".into(), Outcome::Later(HERE))]);
        // What arrived waits for the next attempt, so it is not sent again.
        let all = tree(&folder);
        assert!(all.iter().any(|name| name.ends_with(".part")), "{all:?}");
        assert_eq!(read(&folder, "pack/new"), "new");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_other_version_of_a_private_file_is_private() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        for name in ["keep", "yield"] {
            let path = folder.root.join(name);
            fs::write(&path, b"mine")?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        folder.refresh().await?;
        let later = disk::now_ms() + 5000;
        let sent = [
            ("keep", live(b"b", 1, B, &[(B, 1)])),
            ("yield", live(b"b", later, B, &[(B, 1)])),
        ];
        let done = hear(&folder, &sent, &["b"]).await;
        assert!(done.iter().all(|(_, o)| matches!(o, Outcome::Conflict(_))));
        let all = tree(&folder);
        assert_eq!(all.len(), 4);
        for name in all {
            let mode = fs::metadata(folder.root.join(&name))?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rights_arrive_with_a_file_and_change_with_it() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        let mode = |name: &str| fs::metadata(at(name)).map(|m| m.permissions().mode() & 0o777);
        let with = |entry: SyncEntry, executable, private| {
            let now = Rights {
                executable,
                private,
            };
            let rights = entry.rights.changed(now);
            SyncEntry { rights, ..entry }
        };
        let (run, own) = (
            with(made("run"), true, false),
            with(made("own"), false, true),
        );
        let sent = [
            ("run", run.clone()),
            ("own", own.clone()),
            ("text", made("text")),
        ];
        hear(&folder, &sent, &["run", "own", "text"]).await;
        assert_eq!(
            (mode("run")?, mode("own")?, mode("text")?),
            (0o755, 0o600, 0o644)
        );
        assert!(is_settled(&folder).await);

        // Only the rights change on the other device. Then nothing is sent.
        let run = with(run, false, true);
        hear(&folder, &[("run", run.clone())], &[]).await;
        assert_eq!((mode("run")?, read(&folder, "run")), (0o600, "run".into()));
        assert_eq!(entry(&folder, "run").await, Some(run.clone()));
        // A new content comes with other rights.
        let newer = |old: &SyncEntry, text: &str| SyncEntry {
            rights: old.rights,
            ..live(text.as_bytes(), 2_000_000, B, &[(B, 2)])
        };
        let run = with(newer(&run, "new"), true, false);
        hear(&folder, &[("run", run.clone())], &["new"]).await;
        assert_eq!((mode("run")?, read(&folder, "run")), (0o755, "new".into()));
        // A file that moves takes them along.
        let gone = run.removed(device(B), device(B), 9);
        let moved = with(made("new"), true, false);
        hear(&folder, &[("run", gone), ("bin/run", moved)], &[]).await;
        assert_eq!(mode("bin/run")?, 0o755);
        assert!(is_settled(&folder).await);

        // Somebody is more careful here than the others know. That stays, and is
        // none of their business if this disk had it from the start.
        let own = newer(&own, "own 2");
        fs::set_permissions(at("text"), fs::Permissions::from_mode(0o640))?;
        let text = with(newer(&made("text"), "text 2"), true, false);
        hear(
            &folder,
            &[("own", own), ("text", text)],
            &["own 2", "text 2"],
        )
        .await;
        assert_eq!((mode("own")?, mode("text")?), (0o600, 0o750));
        assert!(is_settled(&folder).await);
        Ok(())
    }

    /// A change of the rights here that no scan has seen must not get lost.
    #[cfg(unix)]
    #[tokio::test]
    async fn new_rights_here_are_heard_before_anything_replaces_them() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("run");
        hear(&folder, &[("run", made("one"))], &["one"]).await;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        let sent = [("run", live(b"two", 2_000_000, B, &[(B, 2)]))];
        let done = hear(&folder, &sent, &["two"]).await;
        assert_eq!(done, [("run".into(), Outcome::Later(HERE))]);
        folder.refresh().await?;
        let known = entry(&folder, "run").await.ok_or("missing")?;
        assert!(
            known.rights.rights().executable && known.version == sent[0].1.version.clone()
                || known.version == clock(&[(B, 1)])
        );
        hear(&folder, &sent, &["two"]).await;
        assert_eq!(read(&folder, "run"), "two");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o755);
        // The other device learns of it.
        let state = folder.state.lock().await;
        let record = state.index.get("run").ok_or("missing")?;
        assert!(record.from.is_none() && record.entry.rights.rights().executable);
        Ok(())
    }

    /// The check and the new name are not one step. Whatever somebody saves in
    /// between has to survive.
    #[tokio::test]
    async fn a_file_that_appears_in_the_last_moment_is_kept() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let state = folder.state.lock().await;
        let mut known = [("new", made("new")), ("moved", made("old"))].map(|(path, entry)| {
            let action = Action::Pull {
                path: path.into(),
                entry,
                replaces: None,
                from: None,
                unheard: false,
                hurry: false,
            };
            look_up(&state.index, &action, &mut state.index.room()).expect("room")
        });
        drop(state);
        let desk = || Desk {
            folder: &folder,
            finder: folder.finder(),
            writer: device(A),
            sent: None,
            ending: HashSet::new(),
            ended: HashSet::new(),
            emptied: BTreeSet::new(),
            respelled: Vec::new(),
            kept: HashSet::new(),
            arrived: BTreeSet::new(),
            touched: BTreeSet::new(),
            updates: Vec::new(),
            claims: Vec::new(),
            announced: folder.announce(&[]),
        };
        let done = std::thread::scope(|threads| {
            let work = threads.spawn(|| {
                let mut desk = desk();
                let (mut temp, mut file) = disk::create_temp(&folder.root, false)?;
                file.write_all(b"new")?;
                let patience = Patience {
                    unheard: false,
                    hurry: false,
                };
                let place = desk.place("new", None, &mut known[0], patience)?;
                assert!(matches!(place, Place::Free(_)));
                fs::write(folder.root.join("new"), b"an hour of work")?;
                let path = "new".to_owned();
                let done = desk.add(path, made("new"), &mut temp, &mut known[0], place);
                assert!(
                    temp.path().is_some_and(Path::exists),
                    "it can be tried again"
                );
                let here = folder.root.join("here");
                fs::write(&here, b"old")?;
                let moved = move_file(&here, &folder.root.join("new"), &made("old"));
                assert!(moved.is_err() && here.exists());
                or_later(done)
            });
            work.join().expect("no panic")
        });
        assert_eq!(done?, Outcome::Later(HERE));
        assert_eq!(read(&folder, "new"), "an hour of work");
        Ok(())
    }

    #[tokio::test]
    async fn nobody_can_send_a_key_under_a_wrong_size() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let key = "k".repeat(32);
        let lie = |size| SyncEntry { size, ..made(&key) };
        // The content is here under another name.
        hear(&folder, &[("a", made(&key))], &[&key]).await;
        let sent = [("a", ended_here(&key)), ("identity.key", lie(33))];
        let done = hear(&folder, &sent, &[&key]).await;
        assert!(done.iter().all(|(_, o)| *o == Outcome::LeftOut), "{done:?}");
        assert_eq!(tree(&folder), ["a"]);
        Ok(())
    }
    fn ended_here(data: &str) -> SyncEntry {
        gone(data.as_bytes(), 9, B, &[(B, 2)])
    }

    #[tokio::test]
    async fn nothing_gets_into_leynets_own_folder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = init_sync_root(dir.path())?.join("Local/leynet");
        let folder = folder_with(dir.path(), Homes::new(vec![home]))?;
        fs::write(folder.root.join("here"), b"here")?;
        folder.refresh().await?;
        let key = "Local/leynet/identity.key";
        let sent = [
            (key, made("evil")),
            ("Local/leynet/profiles/x/old", ended("never seen")),
            ("Local/fine", made("fine")),
            ("here", ended("here")),
            ("Local/leynet/moved", made("here")),
        ];
        let done = hear(&folder, &sent, &["evil", "fine"]).await;
        let left_out = done.iter().filter(|(_, o)| *o == Outcome::LeftOut);
        assert_eq!(left_out.count(), 3, "{done:?}");
        assert_eq!(tree(&folder), ["Local/fine"]);
        assert_eq!(entry(&folder, key).await, None);
        if ignores_case(&folder) {
            let other = [("local/LEYNET/identity.key", made("evil"))];
            let done = hear(&folder, &other, &["evil"]).await;
            assert_eq!(done[0].1, Outcome::LeftOut);
        }
        Ok(())
    }

    /// "\u{e9}" and "e" with an accent are one name for Apple's file systems.
    #[tokio::test]
    async fn both_forms_of_an_accent_are_one_name_where_the_disk_says_so() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let (one, two) = ("\u{dc}bung/caf\u{e9}", "U\u{308}bung/cafe\u{301}");
        fs::create_dir(folder.root.join("U\u{308}bung"))?;
        fs::write(folder.root.join(two), b"mine")?;
        folder.refresh().await?;
        let apple = cfg!(target_vendor = "apple");
        // Others get the usual form.
        assert_eq!(listed(&folder).await, [if apple { one } else { two }]);
        let newer = live(b"newer", 9, B, &[(A, 1), (B, 1)]);
        if apple {
            let done = hear(&folder, &[(one, newer)], &["newer"]).await;
            assert_eq!(done[0].1, Outcome::Synced(5));
            assert_eq!(
                (tree(&folder).len(), read(&folder, one)),
                (1, "newer".into())
            );
            assert!(is_settled(&folder).await);
        }
        Ok(())
    }

    #[tokio::test]
    async fn preserved_mtime_local_edit_is_never_overwritten_or_deleted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let doc = folder.root.join("doc.txt");
        let fixed = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::write(&doc, b"original")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&doc)?
            .set_modified(fixed)?;
        folder.refresh().await?;
        assert!(!folder.refresh().await?);

        // In-place edit with identical length and restored mtime, WITHOUT running scan first.
        fs::write(&doc, b"edited-A")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&doc)?
            .set_modified(fixed)?;

        // Even if the stamp were artificially forced to match the disk (as on FAT/Windows),
        // `unchanged` must hash the file, refuse overwrite/delete, and queue a forced recheck.
        {
            let mut state = folder.state.lock().await;
            let current = DiskStamp::of(&fs::symlink_metadata(&doc)?);
            let mut rec = state.index.get("doc.txt").cloned().expect("record");
            rec.disk = Some(current);
            rec.fresh = false;
            state.index.put(Update {
                path: "doc.txt".into(),
                entry: rec.entry,
                disk: rec.disk,
                fresh: false,
                from: None,
            });
        }

        // 1. Peer tries to overwrite with `edited-B` (strictly dominating old clock).
        let remote_edit = live(b"edited-B", 2000, B, &[(A, 1), (B, 1)]);
        let done = receive(&folder, &[("doc.txt", b"edited-B", &remote_edit)]).await;
        assert_eq!(done, [Outcome::Later(HERE)]);
        assert_eq!(read(&folder, "doc.txt"), "edited-A");
        assert!(folder.has_recheck(), "commit must force scan recheck");

        // 2. Peer tries to delete `doc.txt` (strictly dominating old clock).
        let remote_del = gone(b"original", 3000, B, &[(A, 1), (B, 2)]);
        let done = hear(&folder, &[("doc.txt", remote_del)], &[]).await;
        assert_eq!(done, [("doc.txt".into(), Outcome::Later(HERE))]);
        assert_eq!(read(&folder, "doc.txt"), "edited-A");

        // 3. Scan wakes up, re-hashes despite matching DiskStamp, and records `edited-A`.
        assert!(folder.refresh().await?);
        let local = entry(&folder, "doc.txt").await.expect("entry");
        assert_eq!(local.sha256, Sha::of(b"edited-A"));

        // 4. Now receiving `edited-B` resolves as a true conflict preserving BOTH versions!
        let done = receive(&folder, &[("doc.txt", b"edited-B", &remote_edit)]).await;
        assert!(
            matches!(&done[0], Outcome::Conflict(_)),
            "expected conflict preserving both edits, got {done:?}"
        );
        let texts: BTreeSet<String> = visible(&folder)
            .into_iter()
            .map(|name| read(&folder, &name))
            .collect();
        assert_eq!(
            texts,
            BTreeSet::from(["edited-A".to_owned(), "edited-B".to_owned()])
        );
        Ok(())
    }

    #[tokio::test]
    async fn atomic_replace_with_preserved_mtime_is_detected_by_scan() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let doc = folder.root.join("doc.txt");
        let fixed = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::write(&doc, b"original")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&doc)?
            .set_modified(fixed)?;
        folder.refresh().await?;

        // Atomic write + restore mtime + rename over doc.txt
        let staging = dir.path().join(".stage-tmp");
        fs::write(&staging, b"edited-A")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staging)?
            .set_modified(fixed)?;
        fs::rename(&staging, &doc)?;

        assert!(folder.refresh().await?);
        let local = entry(&folder, "doc.txt").await.expect("entry");
        assert_eq!(local.sha256, Sha::of(b"edited-A"));
        Ok(())
    }
}
