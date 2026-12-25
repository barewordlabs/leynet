//! Follows the list of one other device and gets what is new there.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{Error, Peer, ServiceClient};
use tokio::task::{AbortHandle, Id as TaskId, JoinHandle, JoinSet};
use tokio::time::Instant;

use super::commit::{Outcome, Ready, unchanged};
use super::disk::{self, Temp, shown};
use super::entry::{Device, Sha, Summary, SyncEntry};
use super::find::{Finder, Spot, taken};
use super::index::{MAX_ENTRIES, MAX_FILES};
use super::plan::{Action, plan, second_name};
use super::wire::{Cursor, HOLD, Page, ask, download, service_name};
use super::{Claim, Folder, blocking};
use crate::{Failure, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// The first pause after a lost connection. A new one is usually there.
const BACKOFF: Duration = Duration::from_millis(250);
const LONGEST_BACKOFF: Duration = Duration::from_secs(15);
/// The first pause before something that did not work is tried again.
const RETRY: Duration = Duration::from_millis(250);
/// Files from one device that arrive at the same time.
const PARALLEL: usize = 30;
/// Only some of them may be large, so that small ones never wait for those.
const LARGE: u64 = 4 * 1024 * 1024;
const PARALLEL_LARGE: usize = 4;
/// Most files that are saved in one step.
const GROUP: usize = 256;
/// Names or problems to show at once. After that a count is enough.
const NAMES: usize = 20;
const REPORT: Duration = Duration::from_secs(5);

/// How far this device knows another one's list. It outlives a connection, so
/// that a short break does not start everything over.
#[derive(Default)]
pub struct View {
    after: Option<Cursor>,
    /// This device's own list in short, until the first exchange is complete.
    summary: Option<Summary>,
    /// The first parts of an answer that is not complete. Judged one by one,
    /// a file that only changed the case of its name would look like two.
    arrived: BTreeMap<String, SyncEntry>,
    /// What still has to be done.
    pending: BTreeMap<String, SyncEntry>,
}

enum Stage {
    Queued(u64),
    Running(AbortHandle, TaskId, bool),
    /// Complete, or never needed content. It waits to be saved.
    Held,
}
struct Job {
    content: Option<Sha>,
    stage: Stage,
    adds: bool,
}

enum Got {
    Ready(Temp, Claim),
    /// It cannot be done now, and this is why.
    Later(&'static str),
    /// The file is here under a second name, because of its case.
    Covered,
}
type Fetched = (Action, Result<Got>);
type Asking = Pin<Box<dyn Future<Output = Result<(Page, Option<Summary>)>> + Send>>;
type Saving = JoinHandle<Vec<(String, Result<Outcome>)>>;

struct Exchange<'a> {
    folder: Arc<Folder>,
    client: ServiceClient,
    peer: Device,
    view: &'a mut View,
    jobs: HashMap<String, Job>,
    /// Smallest first.
    queue: BTreeMap<(u64, String), Action>,
    running: JoinSet<Fetched>,
    names: HashMap<TaskId, String>,
    parallel: usize,
    large: usize,
    /// Contents that jobs are getting, and how many jobs for each.
    wanted: HashMap<Sha, usize>,
    adding: usize,
    ready: VecDeque<Ready>,
    /// These wait while another job may copy the file.
    deletes: Vec<Action>,
    saving: Option<Saving>,
    report: Report,
    problems: usize,
    /// The last file that has to wait, and why.
    stuck: Option<(String, String)>,
}

/// Follows a device for as long as it is online. `calls` is how many questions
/// it may be asked at the same time.
pub async fn follow(folder: Arc<Folder>, peer: Peer, device: Device, name: String, calls: usize) {
    let service = service_name(device, &folder.name);
    let view = folder.view(device);
    let mut view = view.lock().await;
    let name = shown(&name);
    let mut backoff = BACKOFF;
    loop {
        let client = tokio::time::timeout(CONNECT_TIMEOUT, peer.service_client(&service)).await;
        if let Ok(Ok(client)) = client {
            let mut exchange = Exchange {
                folder: folder.clone(),
                client,
                peer: device,
                view: &mut view,
                jobs: HashMap::new(),
                queue: BTreeMap::new(),
                running: JoinSet::new(),
                names: HashMap::new(),
                // One call waits for news, and one is spare.
                parallel: calls.saturating_sub(2).clamp(1, PARALLEL),
                large: 0,
                wanted: HashMap::new(),
                adding: 0,
                ready: VecDeque::new(),
                deletes: Vec::new(),
                saving: None,
                report: Report::new(&folder.name, &name),
                problems: 0,
                stuck: None,
            };
            // It only returns when something went wrong.
            match exchange.run(&mut backoff).await {
                Err(Failure::Network(Error::Packet)) => folder.warn_once(format!(
                    "Did not understand {name}. Use the same version of leynet on both devices."
                )),
                Ok(()) | Err(Failure::Network(_)) => {}
                Err(e) => folder.warn_once(format!("Could not sync with {name}: {e}")),
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(LONGEST_BACKOFF);
    }
}

impl Exchange<'_> {
    /// Never ends by itself.
    async fn run(&mut self, backoff: &mut Duration) -> Result<()> {
        let mut asking = self.ask();
        let mut retry = RETRY;
        let mut retry_at = Instant::now();
        let mut news = self.folder.latest.subscribe();
        loop {
            self.start();
            self.save();
            let waiting = self.view.pending.len() > self.jobs.len();
            tokio::select! {
                page = &mut asking => {
                    let (page, summary) = page?;
                    *backoff = BACKOFF;
                    let new = self.arrive(page, summary)?;
                    asking = self.ask();
                    if !new.is_empty() {
                        self.sort(new).await;
                        (retry, retry_at) = (RETRY, retry_at.min(Instant::now() + RETRY));
                    }
                }
                Some(done) = self.running.join_next_with_id() => match done {
                    Ok((id, (action, got))) => {
                        self.names.remove(&id);
                        self.fetched(action, got);
                    }
                    Err(e) => {
                        // Cancelled for a newer version, or a bug that must
                        // not hold up the other files.
                        if let Some(path) = self.names.remove(&e.id()) {
                            self.end(&path);
                        }
                    }
                },
                done = saved(&mut self.saving) => {
                    self.saving = None;
                    // Without a result nobody knows what was done. Start over.
                    if self.settle(done.ok_or(Error::State)?).await {
                        (retry, retry_at) = (RETRY, Instant::now() + RETRY);
                    }
                }
                () = tokio::time::sleep_until(retry_at), if waiting => {
                    if retry == LONGEST_BACKOFF {
                        self.say_what_waits();
                    }
                    self.sort(BTreeMap::new()).await;
                    news.mark_unchanged();
                    retry_at = Instant::now() + retry;
                    retry = (retry * 2).min(LONGEST_BACKOFF);
                }
                // What changed here may be what a file was waiting for.
                Ok(()) = news.changed(), if waiting => {
                    retry_at = retry_at.min(Instant::now() + RETRY);
                }
                () = tokio::time::sleep_until(self.report.at), if self.report.more > 0 => {
                    self.report.flush(self.jobs.len());
                }
            }
        }
    }

    /// Asks for the next changes, and waits for them on the other device.
    fn ask(&self) -> Asking {
        let (client, peer, after) = (self.client.clone(), self.peer, self.view.after);
        let (folder, known) = (self.folder.clone(), self.view.summary.clone());
        Box::pin(async move {
            let summary = match (after, known) {
                (None, None) => {
                    let reading = move || Ok(folder.state.blocking_lock().summary().clone());
                    Some(blocking(reading).await?)
                }
                (_, known) => known,
            };
            let page = ask(&client, peer, after, summary.clone(), HOLD).await?;
            Ok((page, summary))
        })
    }

    /// Takes one answer. Returns the new entries once all of them are here.
    fn arrive(
        &mut self,
        page: Page,
        summary: Option<Summary>,
    ) -> Result<BTreeMap<String, SyncEntry>> {
        let view = &mut *self.view;
        if view
            .after
            .is_some_and(|after| after.epoch != page.cursor.epoch)
        {
            // The other device started again, and its history with it.
            (view.after, view.summary) = (None, None);
            view.arrived.clear();
            return Ok(BTreeMap::new());
        }
        view.after = Some(page.cursor);
        view.arrived.extend(page.entries);
        if view.arrived.len() + view.pending.len() > 2 * MAX_ENTRIES {
            return Err("The other device has too many files.".into());
        }
        if page.more {
            view.summary = summary;
            return Ok(BTreeMap::new());
        }
        view.summary = None;
        Ok(std::mem::take(&mut view.arrived))
    }

    /// Finds out what new entries ask for. Without any, tries again what did
    /// not work before.
    async fn sort(&mut self, new: BTreeMap<String, SyncEntry>) {
        let folder = self.folder.clone();
        let state = folder.state.lock().await;
        let room = MAX_FILES.saturating_sub(state.index.live() + self.adding);
        let plan = if new.is_empty() {
            let busy = |path: &str| self.jobs.contains_key(path);
            plan(&state.index, &self.view.pending, room, busy)
        } else {
            for (path, entry) in &new {
                let job = self.jobs.get(path);
                let other = |job: &Job| entry.deleted || job.content != Some(entry.sha256);
                if job.is_some_and(other) {
                    self.cancel(path);
                }
            }
            let busy = |path: &str| self.jobs.contains_key(path);
            let sorted = plan(&state.index, &new, room, busy);
            self.view.pending.extend(new);
            sorted
        };
        drop(state);
        if let Some(path) = plan.left_out {
            let why = format!("the folder has {MAX_FILES} files already");
            self.stuck = Some((path, why));
        }
        for path in plan.settled {
            self.view.pending.remove(&path);
        }
        for action in plan.actions {
            self.add(action);
        }
    }

    fn add(&mut self, action: Action) {
        let path = action.path().to_owned();
        let adds = matches!(action, Action::Pull { replaces: None, .. });
        self.adding += usize::from(adds);
        let (mut content, mut stage) = (None, Stage::Held);
        if let Some(entry) = action.wants() {
            (content, stage) = (Some(entry.sha256), Stage::Queued(entry.size));
            *self.wanted.entry(entry.sha256).or_default() += 1;
            self.queue.insert((entry.size, path.clone()), action);
        } else if matches!(
            action,
            Action::Delete {
                replaces: Some(_),
                ..
            }
        ) {
            self.deletes.push(action);
        } else {
            self.hold(action, None);
        }
        self.jobs.insert(
            path,
            Job {
                content,
                stage,
                adds,
            },
        );
    }

    fn hold(&mut self, action: Action, got: Option<(Temp, Claim)>) {
        let entry = match &action {
            Action::Adopt { entry, .. }
            | Action::Pull { entry, .. }
            | Action::Delete { entry, .. } => entry,
            Action::Yield { winner, .. } | Action::Keep { winner, .. } => winner,
        };
        let as_sent = self.view.pending.get(action.path()) == Some(entry);
        let (temp, claim) = got.unzip();
        self.ready.push_back(Ready {
            action,
            temp,
            claim,
            as_sent,
        });
    }

    /// The job no longer asks for its content.
    fn unwant(&mut self, content: Sha) {
        if let Some(count) = self.wanted.get_mut(&content) {
            *count -= 1;
            if *count == 0 {
                self.wanted.remove(&content);
            }
        }
    }

    fn end(&mut self, path: &str) {
        let Some(job) = self.jobs.remove(path) else {
            return;
        };
        self.adding -= usize::from(job.adds);
        match job.stage {
            Stage::Queued(size) => {
                self.queue.remove(&(size, path.to_owned()));
            }
            Stage::Running(_, _, large) => self.large -= usize::from(large),
            Stage::Held => return,
        }
        if let Some(content) = job.content {
            self.unwant(content);
        }
    }

    /// Stops getting an old version. What is being saved cannot be stopped.
    fn cancel(&mut self, path: &str) {
        match self.jobs.get(path).map(|job| &job.stage) {
            Some(Stage::Running(task, id, _)) => {
                task.abort();
                self.names.remove(id);
                self.end(path);
            }
            Some(Stage::Queued(_)) => self.end(path),
            Some(Stage::Held) | None => {}
        }
    }

    fn start(&mut self) {
        while self.running.len() < self.parallel && self.ready.len() < GROUP {
            let Some(next) = self.queue.first_entry() else {
                return;
            };
            let large = next.key().0 > LARGE;
            // At least one runs, however few files may arrive at once.
            let most = PARALLEL_LARGE.min(self.parallel.div_ceil(2));
            if large && self.large >= most {
                return;
            }
            let ((_, path), action) = next.remove_entry();
            let (folder, client) = (self.folder.clone(), self.client.clone());
            let task = self.running.spawn(async move {
                let got = fetch(&folder, &client, &action).await;
                (action, got)
            });
            self.names.insert(task.id(), path.clone());
            self.large += usize::from(large);
            if let Some(job) = self.jobs.get_mut(&path) {
                let id = task.id();
                job.stage = Stage::Running(task, id, large);
            }
        }
    }

    fn fetched(&mut self, action: Action, got: Result<Got>) {
        let path = action.path().to_owned();
        match got {
            Ok(Got::Ready(temp, claim)) => {
                let Some(job) = self.jobs.get_mut(&path) else {
                    return;
                };
                let before = std::mem::replace(&mut job.stage, Stage::Held);
                let content = job.content;
                if let Stage::Running(_, _, large) = before {
                    self.large -= usize::from(large);
                }
                if let Some(content) = content {
                    self.unwant(content);
                }
                self.hold(action, Some((temp, claim)));
            }
            Ok(Got::Covered) => {
                self.end(&path);
                self.view.pending.remove(&path);
            }
            Ok(Got::Later(why)) => {
                self.end(&path);
                self.stuck = Some((path, why.into()));
            }
            Err(e) => {
                self.end(&path);
                self.explain(&path, &e);
            }
        }
    }

    /// A lost connection mends itself. Anything else needs somebody.
    fn explain(&mut self, path: &str, e: &Failure) {
        self.stuck = Some((path.to_owned(), e.to_string()));
        if matches!(e, Failure::Network(_)) {
            return;
        }
        self.problems += 1;
        match e {
            Failure::Io(e) if e.kind() == std::io::ErrorKind::StorageFull => {
                self.folder.warn_once("The disk is full.".into());
            }
            _ if self.problems > NAMES => {
                self.folder.warn_once("More files have problems.".into());
            }
            _ => {
                let text = format!("Could not sync {}: {e}", shown(path));
                self.folder.warn_once(text);
            }
        }
    }

    /// Some things need somebody to act, such as a name that is taken.
    fn say_what_waits(&mut self) {
        if let Some((path, why)) = self.stuck.take() {
            let (peer, path) = (&self.report.peer, shown(&path));
            let text = format!("Files from {peer} are waiting, such as {path}: {why}.");
            self.folder.warn_once(text);
        }
    }

    /// Saves what is complete, unless a step is still running. Meanwhile more
    /// arrives, so that the next step saves more at once.
    fn save(&mut self) {
        if self.saving.is_some() {
            return;
        }
        // First the deletions: they make room for a name in another case.
        let mut work = Vec::new();
        for action in std::mem::take(&mut self.deletes) {
            let copied = match &action {
                Action::Delete {
                    replaces: Some(content),
                    ..
                } => !self.wanted.contains_key(content),
                _ => true,
            };
            // Without the claim this could remove a newer version that
            // arrives from another device at the same moment.
            let claim = copied.then(|| self.folder.claim(action.path())).flatten();
            if claim.is_none() {
                self.deletes.push(action);
                continue;
            }
            work.push(Ready {
                action,
                temp: None,
                claim,
                as_sent: true,
            });
        }
        work.extend(self.ready.drain(..self.ready.len().min(GROUP)));
        if work.is_empty() {
            return;
        }
        let (folder, peer) = (self.folder.clone(), self.peer);
        self.saving = Some(tokio::task::spawn_blocking(move || {
            folder.commit(work, peer)
        }));
    }

    /// Returns whether anything was done.
    async fn settle(&mut self, done: Vec<(String, Result<Outcome>)>) -> bool {
        let mut saved = BTreeMap::new();
        for (path, outcome) in done {
            self.end(&path);
            let outcome = match outcome {
                Ok(Outcome::Later) => {
                    self.stuck = Some((path, "it changed here as well".into()));
                    continue;
                }
                Ok(outcome) => outcome,
                Err(e) => {
                    self.explain(&path, &e);
                    continue;
                }
            };
            self.report.add(&path, &outcome);
            if let Outcome::Collision(_) = outcome {
                self.view.pending.remove(&path);
            } else if let Some(entry) = self.view.pending.remove(&path) {
                saved.insert(path, entry);
            }
        }
        let any = !saved.is_empty();
        if any {
            self.stuck = None;
            // Something newer can have arrived for a file in the meantime.
            self.sort(saved).await;
        }
        any
    }
}

async fn saved(saving: &mut Option<Saving>) -> Option<Vec<(String, Result<Outcome>)>> {
    match saving {
        Some(saving) => saving.await.ok(),
        None => std::future::pending().await,
    }
}

/// What a file needs before it can be saved.
enum Need {
    Nothing(Got),
    Rest(disk::Part, std::fs::File, u64),
}

const BUSY: &str = "another device is sending it";
const HERE: &str = "a newer file here was not read yet";

async fn fetch(folder: &Arc<Folder>, client: &ServiceClient, action: &Action) -> Result<Got> {
    let Some(entry) = action.wants().cloned() else {
        return Ok(Got::Later("it needs no content"));
    };
    let path = action.path().to_owned();
    // Another device may be sending the same file.
    let Some(claim) = folder.claim(&path) else {
        return Ok(Got::Later(BUSY));
    };
    let Ok(_slot) = folder.arriving.acquire().await else {
        return Ok(Got::Later(BUSY));
    };
    let (preparing, planned) = (folder.clone(), action.clone());
    let need = blocking(move || preparing.prepare(&planned, claim)).await?;
    let (need, claim) = need;
    let (part, file, have) = match need {
        Need::Nothing(got) => return Ok(got),
        Need::Rest(part, file, have) => (part, file, have),
    };
    let temp = download(client, &path, &entry, part, file, have).await?;
    Ok(match (temp, claim) {
        (Some(temp), Some(claim)) => Got::Ready(temp, claim),
        _ => Got::Later("the other device has another version by now"),
    })
}

impl Folder {
    /// Checks that a file could be put in place, and looks for its content on
    /// this device. A moved file needs no transfer.
    fn prepare(&self, action: &Action, claim: Claim) -> Result<(Need, Option<Claim>)> {
        let (root, path) = (&self.root, action.path());
        let nothing = |got| Ok((Need::Nothing(got), None));
        let Some(entry) = action.wants() else {
            return nothing(Got::Later("it needs no content"));
        };
        let content = &entry.sha256;
        let (record, source, covered) = {
            let state = self.state.blocking_lock();
            state.store.check()?;
            let index = &state.index;
            let second = matches!(action, Action::Pull { .. })
                .then(|| second_name(path, entry, index))
                .flatten();
            let second = second.and_then(|name| index.get(&name));
            let has = |r: &&super::index::Record| !r.entry.deleted && r.entry.sha256 == *content;
            let source = index.copy_of(content);
            (
                index.get(path).cloned(),
                source.map(|(path, record)| (path.to_owned(), record.disk)),
                second.filter(has).is_some(),
            )
        };
        let mut finder = Finder::new(root);
        if matches!(action, Action::Pull { replaces: None, .. }) {
            match finder.look(path)? {
                Spot::Free(_) | Spot::NoFolder => {}
                Spot::OtherCase if covered => return nothing(Got::Covered),
                Spot::OtherCase => {}
                Spot::FolderOtherCase => {
                    let why = "a folder here has the same name in another case";
                    return nothing(Got::Later(why));
                }
                Spot::File(..) => return nothing(Got::Later(HERE)),
                // The scan would not find this.
                Spot::Taken => return Err(taken()),
            }
        } else {
            let same = record.map(|record| unchanged(&mut finder, path, &record));
            if same.transpose()?.flatten().is_none() {
                return nothing(Got::Later(HERE));
            }
        }

        let parent = finder.make_folder(path)?;
        let mut found = None;
        if entry.size == 0 {
            let (temp, _) = disk::create_temp(&parent)?;
            // An empty file has only one digest.
            if *content != Sha::of(b"") {
                return Err(Error::Packet.into());
            }
            found = Some(temp);
        } else if let Some((from, stamp)) = source
            && let Ok(Some((_, mut file, meta))) = finder.open(&from)
            && stamp == Some(disk::DiskStamp::of(&meta))
        {
            found = disk::copy(&mut file, &parent, content, entry.mtime_ms)?;
        }
        if found.is_none() {
            let Some((part, file, have)) = self.parts.open(&parent, path, content)? else {
                return nothing(Got::Later(BUSY));
            };
            if have < entry.size {
                return Ok((Need::Rest(part, file, have), Some(claim)));
            }
            // All of it arrived before, or too much.
            found = part.finish(file, None, content, entry.mtime_ms)?;
        }
        nothing(match found {
            Some(temp) => Got::Ready(temp, claim),
            None => Got::Later("what arrived before was damaged"),
        })
    }
}

/// Tells what happened without flooding the terminal.
struct Report {
    folder: String,
    peer: String,
    named: usize,
    more: usize,
    last: Instant,
    at: Instant,
}

impl Report {
    fn new(folder: &str, peer: &str) -> Self {
        let now = Instant::now();
        Self {
            folder: folder.to_owned(),
            peer: peer.to_owned(),
            named: 0,
            more: 0,
            last: now,
            at: now,
        }
    }
    fn add(&mut self, path: &str, outcome: &Outcome) {
        let (folder, peer, path) = (&self.folder, &self.peer, shown(path));
        let line = match outcome {
            Outcome::Later | Outcome::Noted => return,
            Outcome::Synced(_) => format!("Synced {folder}/{path} from {peer}."),
            Outcome::Removed => format!("Removed {folder}/{path} (deleted on {peer})."),
            Outcome::Conflict(aside) => {
                let aside = shown(aside);
                eprintln!("Conflict in {folder}/{path}: saved {folder}/{aside}.");
                return;
            }
            Outcome::Collision(aside) => {
                let aside = shown(aside);
                eprintln!("Case collision in {folder}/{path}: preserved as {folder}/{aside}.");
                return;
            }
        };
        let now = Instant::now();
        if self.more == 0 && now - self.last > REPORT {
            self.named = 0;
        }
        self.last = now;
        if self.named < NAMES {
            self.named += 1;
            eprintln!("{line}");
        } else {
            if self.more == 0 {
                self.at = now + REPORT;
            }
            self.more += 1;
        }
    }
    fn flush(&mut self, left: usize) {
        let (folder, peer, more) = (&self.folder, &self.peer, self.more);
        let left = match left {
            0 => String::new(),
            left => format!(" {left} to go."),
        };
        eprintln!("Synced {more} more changes in {folder} from {peer}.{left}");
        self.more = 0;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use super::super::entry::tests::{A, B, live};
    use super::super::plan::{Verdict, judge};
    use super::super::tests::folder;
    use super::*;

    /// What device B's entry needs here before anything is asked for.
    async fn need(folder: &Arc<Folder>, path: &str, sent: &SyncEntry) -> Result<Need> {
        let action = match judge(&folder.state.lock().await.index, path, sent, 1) {
            Verdict::Do(action) => action,
            other => panic!("{other:?}"),
        };
        let claim = folder.claim(path).ok_or("free")?;
        let preparing = folder.clone();
        Ok(blocking(move || preparing.prepare(&action, claim)).await?.0)
    }
    fn content(need: Need) -> Option<Vec<u8>> {
        match need {
            Need::Nothing(Got::Ready(temp, _)) => fs::read(temp.path()?).ok(),
            _ => None,
        }
    }

    #[tokio::test]
    async fn what_is_here_already_is_not_asked_for() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &[u8]| fs::write(folder.root.join(name), data);
        write("film", b"a long film")?;
        folder.refresh().await?;
        let moved = live(b"a long film", 1, B, &[(B, 1)]);
        let copy = need(&folder, "films/film", &moved).await?;
        assert_eq!(content(copy).as_deref(), Some(&b"a long film"[..]));
        let empty = live(b"", 1, B, &[(B, 1)]);
        assert_eq!(
            content(need(&folder, "empty", &empty).await?),
            Some(Vec::new())
        );
        let false_empty = SyncEntry {
            size: 0,
            ..moved.clone()
        };
        assert!(need(&folder, "false", &false_empty).await.is_err());

        // A file that changed since the last scan is not a source any more.
        write("film", b"cut version")?;
        let ask = need(&folder, "films/film", &moved).await?;
        assert!(matches!(ask, Need::Rest(_, _, 0)));

        // All of it arrived before a crash, or something else did.
        for (data, whole) in [(&b"new file"[..], true), (b"odd file", false)] {
            let new = live(b"new file", 1, B, &[(B, 1)]);
            let Need::Rest(part, mut file, 0) = need(&folder, "new", &new).await? else {
                panic!("nothing is here yet");
            };
            file.write_all(&data[..3])?;
            drop((part, file));
            let Need::Rest(part, mut file, 3) = need(&folder, "new", &new).await? else {
                panic!("it goes on");
            };
            file.write_all(&data[3..])?;
            drop((part, file));
            assert_eq!(content(need(&folder, "new", &new).await?).is_some(), whole);
        }
        Ok(())
    }

    #[tokio::test]
    async fn nothing_is_asked_for_that_could_not_be_saved() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &[u8]| fs::write(folder.root.join(name), data);
        write("known", b"one")?;
        folder.refresh().await?;
        write("known", b"edited just now")?;
        write("unknown", b"mine")?;
        fs::create_dir(folder.root.join("a-folder"))?;
        let newer = live(b"two", 1, B, &[(A, 1), (B, 1)]);
        let new = live(b"new", 1, B, &[(B, 1)]);
        for (path, sent) in [("known", &newer), ("unknown", &new)] {
            let need = need(&folder, path, sent).await?;
            assert!(matches!(need, Need::Nothing(Got::Later(why)) if why == HERE));
        }
        assert!(need(&folder, "a-folder", &new).await.is_err());

        // Here the other name may be the same file. Then it arrives once.
        write("Readme", b"mine")?;
        folder.refresh().await?;
        if folder.root.join("README").exists() {
            let action = Action::Pull {
                path: "README".into(),
                entry: new.clone(),
                replaces: None,
            };
            let (temp, mut file) = disk::create_temp(&folder.root)?;
            file.write_all(b"new")?;
            drop(file);
            let ready = Ready {
                action,
                temp: Some(temp),
                claim: None,
                as_sent: true,
            };
            let saving = folder.clone();
            let device = super::super::entry::tests::device(B);
            let done = blocking(move || Ok(saving.commit(vec![ready], device))).await?;
            assert!(matches!(&done[0].1, Ok(Outcome::Collision(_))));
            let again = need(&folder, "README", &new).await?;
            assert!(matches!(again, Need::Nothing(Got::Covered)));
            fs::create_dir(folder.root.join("Sub"))?;
            write("Sub/x", b"x")?;
            let inside = need(&folder, "sub/y", &new).await?;
            assert!(matches!(inside, Need::Nothing(Got::Later(why)) if why.contains("case")));
        }
        Ok(())
    }
}
