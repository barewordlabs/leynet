//! Follows the list of one other device and gets what is new there.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{Error, Peer, ServiceClient};
use tokio::task::{AbortHandle, Id as TaskId, JoinHandle, JoinSet};
use tokio::time::Instant;

use super::commit::{BUSY, CASE, GONE, HERE, OTHER, Outcome, Ready, unchanged, went_away};
use super::disk::{self, KEY, PartName, Temp, shown};
use super::entry::{Device, Sha, Summary, SyncEntry};
use super::find::{Spot, first_parts, taken};
use super::index::{MAX_BULK, MAX_ENTRIES, MAX_FILES};
use super::own;
use super::plan::{Action, plan};
use super::room::{Promise, Refusal};
use super::store::{self, Seen};
use super::wire::{Cursor, HOLD, Page, ask, download, service_name};
use super::{Claim, Folder, blocking, names};
use crate::{Failure, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// The first pause after a lost connection. A new one is usually there.
const BACKOFF: Duration = Duration::from_millis(250);
const LONGEST_BACKOFF: Duration = Duration::from_secs(15);
/// The first pause before something that did not work is tried again.
const RETRY: Duration = Duration::from_millis(250);
/// How long a file waits for what the other device may still say about its name.
const PATIENCE: Duration = Duration::from_secs(10);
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
/// How long a file rests that the disk did not take, although it seems to have
/// room.
const PAUSE: Duration = Duration::from_secs(600);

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
    /// It belongs into a folder that is not synced here.
    LeftOut,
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
    /// Files here that end or move. They wait while another job may copy them.
    local: Vec<Action>,
    /// The old names of those that move, by the new ones.
    moves: HashMap<String, String>,
    saving: Option<Saving>,
    report: Report,
    /// Files with a problem that somebody has to solve.
    problems: HashSet<String>,
    /// The last file that has to wait, and why.
    stuck: Option<(String, String)>,
    /// Files whose names cannot be there yet because of the case of others, and
    /// since when.
    patient: HashMap<String, Instant>,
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
                local: Vec::new(),
                moves: HashMap::new(),
                saving: None,
                report: Report::new(&folder.name, &name),
                problems: HashSet::new(),
                stuck: None,
                patient: HashMap::new(),
            };
            // It only returns when something went wrong.
            match exchange.run(&mut backoff).await {
                Err(Failure::Network(Error::Packet)) => folder.warn_once(format!(
                    "Did not understand {name}. Use the same version of leynet on both devices."
                )),
                Ok(()) | Err(Failure::Network(_)) => {}
                Err(e) => {
                    folder.warn_once(format!("Could not sync with {name}: {e}"));
                    // It takes somebody to change this.
                    backoff = LONGEST_BACKOFF;
                }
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
                    let waiting = self.view.arrived.iter().chain(&self.view.pending);
                    let (folder, peer) = (&self.folder, &self.report.peer);
                    let entries = weed(folder, peer, waiting, page.entries).await;
                    let new = self.arrive(Page { entries, ..page }, summary)?;
                    asking = self.ask();
                    if !new.is_empty() {
                        self.sort(new).await?;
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
                    if self.settle(done.ok_or(Error::State)?).await? {
                        (retry, retry_at) = (RETRY, Instant::now() + RETRY);
                    }
                }
                () = tokio::time::sleep_until(retry_at), if waiting => {
                    if retry == LONGEST_BACKOFF {
                        self.say_what_waits();
                    }
                    let pending = &self.view.pending;
                    self.patient.retain(|path, _| pending.contains_key(path));
                    self.sort(BTreeMap::new()).await?;
                    news.mark_unchanged();
                    retry_at = Instant::now() + retry;
                    retry = (retry * 2).min(LONGEST_BACKOFF);
                }
                // What changed here may be what a file was waiting for.
                Ok(()) = news.changed(), if waiting => {
                    retry_at = retry_at.min(Instant::now() + RETRY);
                }
                // Another device may be done with a file that this one needs.
                () = tokio::time::sleep(RETRY), if self.saving.is_none() && !self.local.is_empty() => {}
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
            // Nothing of it stays, or somebody could fill the memory for good.
            *view = View::default();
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
    async fn sort(&mut self, new: BTreeMap<String, SyncEntry>) -> Result<()> {
        let folder = self.folder.clone();
        let refused = folder.refused();
        let mut state = folder.state.lock().await;
        if new
            .iter()
            .any(|(path, entry)| state.index.is_stale(path, entry))
        {
            // This list is older than it seems. What it counts from now on must
            // not look like what it has forgotten.
            state.index.renew()?;
        }
        // Files that are about to end make room as well.
        let ending = self.local.iter().filter(|action| action.removes()).count();
        let room = (state.index.room().files + ending).saturating_sub(self.adding);
        for (path, entry) in &new {
            let job = self.jobs.get(path);
            let other = |job: &Job| entry.deleted || job.content != Some(entry.sha256);
            if job.is_some_and(other) {
                self.cancel(path);
            }
        }
        let busy = |path: &str, entry: &SyncEntry| {
            self.jobs.contains_key(path) || refused.get(path) == Some(&entry.sha256)
        };
        let mut plan = if new.is_empty() {
            plan(&state.index, &self.view.pending, room, busy)
        } else {
            plan(&state.index, &new, room, busy)
        };
        drop(state);
        for action in &mut plan.actions {
            let since = self.patient.get(action.path());
            if since.is_some_and(|since| since.elapsed() >= PATIENCE) {
                action.hurry();
            }
        }
        self.view.pending.extend(new);
        if let Some(path) = plan.left_out {
            let why = format!("the folder has {MAX_FILES} files already");
            self.stuck = Some((path, why));
        }
        if let Some(path) = plan.too_long {
            say_not_taken(&folder, &self.report.peer, &path, TOO_LONG);
        }
        for path in plan.settled {
            self.view.pending.remove(&path);
        }
        for action in plan.actions {
            self.add(action);
        }
        Ok(())
    }

    fn add(&mut self, action: Action) {
        let path = action.path().to_owned();
        let adds = action.adds();
        self.adding += usize::from(adds);
        if let Some(old) = action.old_name() {
            self.moves.insert(path.clone(), old.to_owned());
            let job = Job {
                content: None,
                stage: Stage::Held,
                adds: false,
            };
            self.jobs.insert(old.to_owned(), job);
        }
        let (mut content, mut stage) = (None, Stage::Held);
        if let Some(entry) = action.wants() {
            (content, stage) = (Some(entry.sha256), Stage::Queued(entry.size));
            *self.wanted.entry(entry.sha256).or_default() += 1;
            self.queue.insert((entry.size, path.clone()), action);
        } else if action.ending().is_some() {
            self.local.push(action);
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
        let (temp, claim) = got.unzip();
        self.ready.push_back(Ready {
            as_sent: action.is_as_sent(&self.view.pending),
            action,
            temp,
            claims: claim.into_iter().collect(),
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
        if let Some(old) = self.moves.remove(path) {
            self.jobs.remove(&old);
        }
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
        // What is ready can wait for something that is still to arrive.
        while self.running.len() < self.parallel
            && (self.ready.len() < GROUP || self.saving.is_none())
        {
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
            Ok(Got::LeftOut) => {
                self.end(&path);
                self.view.pending.remove(&path);
            }
            Ok(Got::Later(why)) => {
                self.end(&path);
                self.wait(path, why);
            }
            Err(e) => {
                self.end(&path);
                self.explain(&path, &e);
            }
        }
    }

    /// Remembers why a file cannot have its place now.
    fn wait(&mut self, path: String, why: &'static str) {
        if why == CASE {
            let since = self.patient.entry(path.clone());
            if since.or_insert_with(Instant::now).elapsed() < PATIENCE {
                return;
            }
        }
        self.stuck = Some((path, why.into()));
    }

    /// A lost connection mends itself. Anything else needs somebody.
    fn explain(&mut self, path: &str, e: &Failure) {
        let why = match e {
            Failure::Io(e) => match e.kind() {
                ErrorKind::StorageFull | ErrorKind::QuotaExceeded => NO_ROOM.into(),
                ErrorKind::FileTooLarge => TOO_LARGE.into(),
                _ => e.to_string(),
            },
            e => e.to_string(),
        };
        let why = why.trim_end_matches('.').to_owned();
        self.stuck = Some((path.to_owned(), why.clone()));
        if matches!(e, Failure::Network(_)) {
            return;
        }
        self.problems.insert(path.to_owned());
        if self.problems.len() > NAMES {
            self.folder.warn_once("More files have problems.".into());
        } else {
            let text = format!("Could not sync {}: {why}.", shown(path));
            self.folder.warn_once(text);
        }
    }

    /// Some things need somebody to act, such as a name that is taken.
    fn say_what_waits(&mut self) {
        // Once is enough for those that were named already.
        if let Some((path, why)) = self.stuck.take()
            && !self.problems.contains(&path)
        {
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
        let mut work = Vec::new();
        for action in std::mem::take(&mut self.local) {
            // Without the claims this could remove a newer version that arrives
            // from another device at the same moment.
            let wanted = action.ending().map(|(_, content)| content);
            let copied = wanted.is_none_or(|content| !self.wanted.contains_key(content));
            let names = [Some(action.path()), action.old_name()];
            let claims = copied.then(|| {
                let names = names.into_iter().flatten();
                names.map(|name| self.folder.claim(name)).collect()
            });
            match claims.flatten() {
                Some(claims) => work.push(Ready {
                    as_sent: action.is_as_sent(&self.view.pending),
                    action,
                    temp: None,
                    claims,
                }),
                None => self.local.push(action),
            }
        }
        // First the files that end: they make room for other names.
        work.sort_by_key(|work| work.action.old_name().is_some());
        work.append(&mut self.next());
        if work.is_empty() {
            return;
        }
        let (folder, peer) = (self.folder.clone(), self.peer);
        self.saving = Some(tokio::task::spawn_blocking(move || {
            folder.commit(work, peer)
        }));
    }

    /// Takes what can be saved now. A file waits while something here still has
    /// its name that is about to end.
    fn next(&mut self) -> Vec<Ready> {
        let ending = self.local.iter().filter_map(Action::ending);
        let ending: BTreeSet<_> = ending.map(|(path, _)| names::folded(path)).collect();
        let mut next = Vec::new();
        for _ in 0..self.ready.len() {
            if next.len() >= GROUP {
                break;
            }
            let Some(ready) = self.ready.pop_front() else {
                break;
            };
            if ready.action.adds() && is_in_the_way(&ending, ready.action.path()) {
                self.ready.push_back(ready);
            } else {
                next.push(ready);
            }
        }
        next
    }

    /// Returns whether anything was done.
    async fn settle(&mut self, done: Vec<(String, Result<Outcome>)>) -> Result<bool> {
        let mut saved = BTreeMap::new();
        for (path, outcome) in done {
            let old = self.moves.get(&path).cloned();
            self.end(&path);
            let outcome = match outcome {
                Ok(Outcome::Later(why)) => {
                    self.wait(path, why);
                    continue;
                }
                Ok(outcome) => outcome,
                Err(e) => {
                    self.explain(&path, &e);
                    continue;
                }
            };
            self.report.add(&path, &outcome);
            self.problems.remove(&path);
            self.patient.remove(&path);
            if let Some(old) = old
                && let Some(entry) = self.view.pending.remove(&old)
            {
                saved.insert(old, entry);
            }
            if let Outcome::LeftOut = outcome {
                self.view.pending.remove(&path);
            } else if let Some(entry) = self.view.pending.remove(&path) {
                saved.insert(path, entry);
            }
        }
        let any = !saved.is_empty();
        if any {
            self.stuck = None;
            // Something newer can have arrived for a file in the meantime.
            self.sort(saved).await?;
        }
        Ok(any)
    }
}

const TOO_LONG: &str = "too many changes are remembered already";

/// Says once why files of another device are not taken, with one of them. It
/// could send any number of them, a few at a time.
fn say_not_taken(folder: &Folder, peer: &str, path: &str, why: &str) {
    let message = format!(
        "Not taken from {peer}, for example: {} ({why}).",
        shown(path)
    );
    folder.warn_about(format!("{peer} {why}"), &message);
}

/// Drops what this device never takes, before it costs much memory. `waiting` is
/// what the other device has sent before.
async fn weed(
    folder: &Folder,
    peer: &str,
    waiting: impl Iterator<Item = (&String, &SyncEntry)>,
    mut entries: BTreeMap<String, SyncEntry>,
) -> BTreeMap<String, SyncEntry> {
    entries.retain(|path, entry| {
        let key = own::is_key(path, entry.size);
        if key {
            say_not_taken(folder, peer, path, KEY);
        }
        !key
    });
    let long_end = |path: &str, entry: &SyncEntry| entry.deleted && entry.bulk(path) > 0;
    if entries.iter().any(|(path, entry)| long_end(path, entry)) {
        // Without the file its end is worth remembering only if that is cheap.
        let state = folder.state.lock().await;
        let known = |path: &str| state.index.get(path).is_some();
        entries.retain(|path, entry| !long_end(path, entry) || known(path));
    }
    if entries.iter().all(|(path, entry)| entry.bulk(path) == 0) {
        return entries;
    }
    let before: usize = waiting.map(|(path, entry)| entry.bulk(path)).sum();
    let mut room = MAX_BULK.saturating_sub(before);
    entries.retain(|path, entry| {
        let bulk = entry.bulk(path);
        let fits = bulk <= room;
        match fits {
            true => room -= bulk,
            false => say_not_taken(folder, peer, path, TOO_LONG),
        }
        fits
    });
    entries
}

/// Whether one of these names has to end before a file can have its place: the
/// same name, a folder on the way, or something in a folder with that name.
fn is_in_the_way(ending: &BTreeSet<String>, path: &str) -> bool {
    if ending.is_empty() {
        return false;
    }
    let path = names::folded(path);
    let mut above = path.match_indices('/').filter_map(|(at, _)| path.get(..at));
    let below = format!("{path}/");
    ending.contains(&path)
        || above.any(|folder| ending.contains(folder))
        || ending
            .range(below.clone()..)
            .next()
            .is_some_and(|next| next.starts_with(&below))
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
    Rest(disk::Part, std::fs::File, u64, Promise),
}

const NO_ROOM: &str = "there is no room for it on the disk";
const TOO_LARGE: &str = "it is too large for this disk";

/// A version of a file that the disk did not take.
pub struct Refused {
    content: Sha,
    /// Without an end it is not tried again.
    until: Option<Instant>,
}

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
    let got = async {
        let preparing = blocking(move || preparing.prepare(&planned, claim));
        let (part, file, have, promise, claim) = match preparing.await? {
            (Need::Nothing(got), _) => return Ok(got),
            (Need::Rest(part, file, have, promise), claim) => (part, file, have, promise, claim),
        };
        let temp = download(client, &path, &entry, part, (file, have), promise).await?;
        Ok(match (temp, claim) {
            (Some(temp), Some(claim)) => Got::Ready(temp, claim),
            _ => Got::Later("the other device has another version by now"),
        })
    };
    let got = got.await;
    match got {
        Err(e) if went_away(&e) => Ok(Got::Later(GONE)),
        Err(Failure::Io(e)) => {
            folder.refuse(&path, &entry, e.kind());
            Err(e.into())
        }
        got => got,
    }
}

impl Folder {
    /// Remembers that the disk did not take a file. To ask for it again and
    /// again would only cost traffic.
    fn refuse(&self, path: &str, entry: &SyncEntry, kind: ErrorKind) {
        let until = match kind {
            // This does not change by itself.
            ErrorKind::FileTooLarge => None,
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
                let fits = self.room.promise(&self.root, entry.size, entry.size);
                if fits.err() == Some(Refusal::NoRoom) {
                    // It is checked before each attempt, so the file can come as
                    // soon as there is room.
                    return;
                }
                Some(Instant::now() + PAUSE)
            }
            _ => return,
        };
        if let Ok(mut refused) = self.refused.lock() {
            let content = entry.sha256;
            refused.insert(path.to_owned(), Refused { content, until });
        }
    }

    /// The files that need not be tried now, and the versions of them.
    fn refused(&self) -> HashMap<String, Sha> {
        let Ok(mut refused) = self.refused.lock() else {
            return HashMap::new();
        };
        let now = Instant::now();
        refused.retain(|_, refused| refused.until.is_none_or(|until| until > now));
        let all = refused.iter();
        all.map(|(path, refused)| (path.clone(), refused.content))
            .collect()
    }

    /// Checks that a file could be put in place, and looks for its content on
    /// this device. A copy needs no transfer.
    fn prepare(&self, action: &Action, claim: Claim) -> Result<(Need, Option<Claim>)> {
        self.ensure_not_home()?;
        let path = action.path();
        let nothing = |got| Ok((Need::Nothing(got), None));
        let Some(entry) = action.wants() else {
            return nothing(Got::Later("it needs no content"));
        };
        let content = &entry.sha256;
        let (record, source, twin) = {
            let state = self.state.blocking_lock();
            match state.store.seen() {
                Seen::Ours => {}
                Seen::Other => return nothing(Got::Later(OTHER)),
                Seen::Gone => return Err(store::gone()),
            }
            let index = &state.index;
            let source = index.copy_of(content);
            let source = source.filter(|(_, record)| record.entry.size == entry.size);
            (
                index.get(path).cloned(),
                source.map(|(path, record)| (path.to_owned(), record.disk)),
                index.other_form(path).is_some(),
            )
        };
        let mut finder = self.finder();
        let parent = if action.adds() {
            // The other device may be about to change the name itself.
            let (unheard, hurry) = match action {
                Action::Pull { unheard, hurry, .. } => (*unheard, *hurry),
                _ => (false, false),
            };
            let left = |stored: &str| {
                let index = &self.state.blocking_lock().index;
                self.may_move(index, stored, first_parts(path, stored))
            };
            match finder.look(path)? {
                Spot::File(..) if !twin => return nothing(Got::Later(HERE)),
                Spot::File(..) | Spot::OtherCase(..) if unheard && !hurry => {
                    return nothing(Got::Later(CASE));
                }
                Spot::FolderOtherCase(Some(stored)) if !hurry && left(&stored) => {
                    return nothing(Got::Later(CASE));
                }
                Spot::LeftOut => return nothing(Got::LeftOut),
                // The scan would not find this.
                Spot::Taken => return Err(taken()),
                Spot::Free(_) | Spot::NoFolder => finder.make_folder(path)?,
                // Something else has to go first. The content waits next to it.
                _ => finder.nearest_folder(path)?,
            }
        } else {
            let same = record.map(|record| unchanged(&mut finder, path, &record));
            if same.transpose()?.flatten().is_none() {
                self.note_changed(path);
                return nothing(Got::Later(HERE));
            }
            finder.make_folder(path)?
        };

        let part = PartName::new(&parent, path, entry);
        let have = self.parts.have(&part);
        let missing = entry.size.saturating_sub(have);
        let promise = match self.room.promise(&parent, entry.size, missing) {
            Ok(promise) => promise,
            Err(Refusal::NotNow) => return nothing(Got::Later("other files need the room")),
            Err(Refusal::NoRoom) => return Err(NO_ROOM.into()),
            Err(Refusal::TooLarge) => {
                self.refuse(path, entry, ErrorKind::FileTooLarge);
                return Err(TOO_LARGE.into());
            }
        };
        // What belongs to a file here can be as private as that.
        let kept_private = !action.adds() || entry.rights.rights().private;
        let mut found = None;
        if entry.size == 0 {
            let (temp, _) = disk::create_temp(&parent, kept_private)?;
            // An empty file has only one digest.
            if *content != Sha::of(b"") {
                return Err(Error::Packet.into());
            }
            found = Some(temp);
        } else if have < entry.size
            && let Some((from, stamp)) = source
            && let Ok(Some((_, mut file, meta))) = finder.open(&from)
            && stamp.is_some_and(|stamp| stamp.same_file(&disk::DiskStamp::of_file(&file, &meta)))
        {
            found = disk::copy(&mut file, &parent, entry)?;
        }
        if found.is_none() {
            let opened = self.parts.open(part, kept_private)?;
            let Some((part, file, have)) = opened else {
                return nothing(Got::Later(BUSY));
            };
            if have < entry.size {
                return Ok((Need::Rest(part, file, have, promise), Some(claim)));
            }
            // All of it arrived before, or too much.
            found = part.finish(file, None, entry)?;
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
            Outcome::Later(_) | Outcome::Noted | Outcome::LeftOut => return,
            Outcome::Synced(_) => format!("Synced {folder}/{path} from {peer}."),
            Outcome::Moved(old) => {
                let old = shown(old);
                format!("Moved {folder}/{old} to {folder}/{path} (moved on {peer}).")
            }
            Outcome::Removed => format!("Removed {folder}/{path} (deleted on {peer})."),
            Outcome::Conflict(aside) => {
                let aside = shown(aside);
                eprintln!("Conflict in {folder}/{path}: saved {folder}/{aside}.");
                return;
            }
            Outcome::Collision(aside) => {
                let aside = shown(aside);
                format!("Case collision in {folder}/{path}: preserved as {folder}/{aside}.")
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
    use super::super::index::tests::{long, set_most};
    use super::super::plan::{Verdict, judge};
    use super::super::rights::{Agreed, Rights};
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
        assert!(matches!(ask, Need::Rest(_, _, 0, _)));

        // All of it arrived before a crash, or something else did.
        for (data, whole) in [(&b"new file"[..], true), (b"odd file", false)] {
            let new = live(b"new file", 1, B, &[(B, 1)]);
            let Need::Rest(part, mut file, 0, _) = need(&folder, "new", &new).await? else {
                panic!("nothing is here yet");
            };
            file.write_all(&data[..3])?;
            drop((part, file));
            let Need::Rest(part, mut file, 3, _) = need(&folder, "new", &new).await? else {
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
        let newer = live(b"two", 1, B, &[(A, 1), (B, 1)]);
        let new = live(b"new", 1, B, &[(B, 1)]);
        for (path, sent) in [("known", &newer), ("unknown", &new)] {
            let need = need(&folder, path, sent).await?;
            assert!(matches!(need, Need::Nothing(Got::Later(why)) if why == HERE));
        }

        // Here the other name may be the same file. Then it arrives once.
        write("Readme", b"mine")?;
        folder.refresh().await?;
        if folder.root.join("README").exists() {
            let action = Action::Pull {
                path: "README".into(),
                entry: new.clone(),
                replaces: None,
                from: None,
                unheard: false,
                hurry: false,
            };
            let (temp, mut file) = disk::create_temp(&folder.root, false)?;
            file.write_all(b"new")?;
            drop(file);
            let ready = Ready {
                action,
                temp: Some(temp),
                claims: Vec::new(),
                as_sent: true,
            };
            let saving = folder.clone();
            let device = super::super::entry::tests::device(B);
            let done = blocking(move || Ok(saving.commit(vec![ready], device))).await?;
            // "README" sorts before "Readme", so it stays.
            assert!(matches!(&done[0].1, Ok(Outcome::Synced(3))));
            assert_eq!(fs::read(folder.root.join("README"))?, b"new");
            // The same content comes from here.
            fs::create_dir(folder.root.join("Sub"))?;
            write("Sub/x", b"x")?;
            folder.refresh().await?;
            let inside = need(&folder, "sub/y", &new).await?;
            assert!(matches!(inside, Need::Nothing(Got::Ready(..))));
        }
        Ok(())
    }

    fn parts(folder: &Folder) -> usize {
        let names = fs::read_dir(&folder.root).expect("folder").flatten();
        let names = names.map(|entry| entry.file_name().to_string_lossy().into_owned());
        names.filter(|name| name.ends_with(".part")).count()
    }

    #[tokio::test]
    async fn a_file_without_room_is_not_asked_for() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let mut film = live(b"film", 1, B, &[(B, 1)]);
        let film_now = || need(&folder, "film", &film);
        assert!(matches!(film_now().await?, Need::Rest(_, _, 0, _)));
        film.size = 1 << 60;
        let Err(e) = need(&folder, "film", &film).await else {
            panic!("no disk is so large");
        };
        assert_eq!(e.to_string(), NO_ROOM);
        assert_eq!(parts(&folder), 0);
        // It is checked again soon, and comes as soon as there is room.
        folder.refuse("film", &film, ErrorKind::StorageFull);
        assert!(folder.refused().is_empty());
        // Something else than the free space can be the limit.
        film.size = 4;
        let all = HashMap::from([("film".to_owned(), film.sha256)]);
        folder.refuse("film", &film, ErrorKind::QuotaExceeded);
        assert_eq!(folder.refused(), all);
        let ends = |folder: &Folder| -> Vec<_> {
            let refused = folder.refused.lock().expect("lock");
            refused.values().map(|refused| refused.until).collect()
        };
        assert!(ends(&folder)[0].is_some_and(|end| end > Instant::now()));
        if let Ok(mut refused) = folder.refused.lock() {
            refused
                .values_mut()
                .for_each(|r| r.until = Some(Instant::now()));
        }
        assert!(folder.refused().is_empty());
        folder.refuse("film", &film, ErrorKind::FileTooLarge);
        assert_eq!((folder.refused(), ends(&folder)), (all, vec![None]));
        folder.refuse("other", &film, ErrorKind::PermissionDenied);
        assert_eq!(folder.refused().len(), 1);
        Ok(())
    }

    /// The last file of a folder ends while another one is on its way there.
    #[tokio::test]
    async fn a_folder_that_goes_away_is_made_again() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let new = live(b"new", 1, B, &[(B, 1)]);
        let Verdict::Do(action) = judge(&folder.state.lock().await.index, "a/b", &new, 1) else {
            panic!("a new file");
        };
        for round in 0..2 {
            let Need::Rest(part, file, 0, _) = need(&folder, "a/b", &new).await? else {
                panic!("it has not arrived");
            };
            let temp = part.fill(file, b"new", &new)?;
            if round == 0 {
                fs::remove_dir_all(folder.root.join("a"))?;
            }
            let ready = Ready {
                action: action.clone(),
                temp,
                claims: Vec::new(),
                as_sent: true,
            };
            let (saving, device) = (folder.clone(), super::super::entry::tests::device(B));
            let done = blocking(move || Ok(saving.commit(vec![ready], device))).await?;
            let wanted = [Outcome::Later(GONE), Outcome::Synced(3)];
            assert!(matches!(&done[0].1, Ok(outcome) if *outcome == wanted[round]));
        }
        assert_eq!(fs::read(folder.root.join("a/b"))?, b"new");
        Ok(())
    }

    #[tokio::test]
    async fn the_content_comes_before_its_place_is_free() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let write = |name: &str, data: &[u8]| fs::write(folder.root.join(name), data);
        write("page", b"a file")?;
        fs::create_dir(folder.root.join("pack"))?;
        write("pack/part", b"part")?;
        folder.refresh().await?;
        let new = live(b"new", 1, B, &[(B, 1)]);
        for path in ["page/index", "pack"] {
            let Need::Rest(part, mut file, 0, _) = need(&folder, path, &new).await? else {
                panic!("{path} can be asked for");
            };
            file.write_all(b"new")?;
            drop((part, file));
            // It is not asked for twice.
            assert_eq!(
                content(need(&folder, path, &new).await?),
                Some(b"new".to_vec())
            );
        }
        assert_eq!(fs::read(folder.root.join("page"))?, b"a file");
        assert_eq!(fs::read(folder.root.join("pack/part"))?, b"part");
        Ok(())
    }

    #[test]
    fn a_file_waits_for_what_still_has_its_name() {
        let ending = ["docs/a", "page", "pack/deep/x"].map(str::to_owned).into();
        for path in [
            "docs/a",
            "Docs/A",
            "page/index",
            "Page/deep/x",
            "pack",
            "pack/Deep",
        ] {
            assert!(is_in_the_way(&ending, path), "{path}");
        }
        for path in ["docs", "docs/ab", "pages", "pack/deeper", "pack/x", "new"] {
            assert_eq!(is_in_the_way(&ending, path), path == "docs", "{path}");
        }
        assert!(!is_in_the_way(&BTreeSet::new(), "page"));
    }

    #[tokio::test]
    async fn a_file_waits_until_the_other_device_hears_of_its_new_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::write(at("Read.me"), b"one")?;
        folder.refresh().await?;
        fs::rename(at("Read.me"), at("READ.me"))?;
        folder.refresh().await?;
        // It changed there under the old name.
        let sent = live(b"edited", 9, B, &[(A, 1), (B, 1)]);
        let need = need(&folder, "Read.me", &sent).await?;
        if !at("read.ME").exists() {
            assert!(matches!(need, Need::Rest(..)), "both names have a place");
            return Ok(());
        }
        assert!(matches!(need, Need::Nothing(Got::Later(CASE))));
        // The other device may never answer. Then it is saved in some way.
        let all = BTreeMap::from([("Read.me".to_owned(), sent)]);
        let mut plan = plan(&folder.state.lock().await.index, &all, 1, |_, _| false);
        let (mut action, claim) = (plan.actions.remove(0), folder.claim("Read.me"));
        action.hurry();
        let (preparing, claim) = (folder.clone(), claim.ok_or("free")?);
        let need = blocking(move || preparing.prepare(&action, claim)).await?.0;
        assert!(matches!(need, Need::Rest(..)));
        Ok(())
    }

    /// Does what one device asks for that hears of everything another one has.
    /// Returns what it changed.
    async fn hear(to: &Arc<Folder>, from: &Arc<Folder>, long: bool) -> Result<Vec<String>> {
        let other = from.state.lock().await;
        let sent = other.index.iter();
        let sent: BTreeMap<_, _> = sent
            .map(|(path, record)| (path.to_string(), record.entry.clone()))
            .collect();
        drop(other);
        let mut state = to.state.lock().await;
        if sent.iter().any(|(path, e)| state.index.is_stale(path, e)) {
            state.index.renew()?;
        }
        let room = state.index.room().files;
        let mut plan = plan(&state.index, &sent, room, |_, _| false);
        drop(state);
        if long {
            plan.actions.iter_mut().for_each(Action::hurry);
        }
        let mut work = Vec::new();
        for action in plan.actions {
            let names = [Some(action.path()), action.old_name()].into_iter();
            let names = names.flatten().filter(|_| action.ending().is_some());
            let mut claims: Vec<_> = names.filter_map(|name| to.claim(name)).collect();
            let mut temp = None;
            if let Some(entry) = action.wants() {
                let claim = to.claim(action.path()).ok_or("free")?;
                let (preparing, planned) = (to.clone(), action.clone());
                let got = blocking(move || preparing.prepare(&planned, claim)).await;
                match got {
                    Ok((Need::Nothing(Got::Ready(ready, claim)), _)) => {
                        temp = Some(ready);
                        claims.push(claim);
                    }
                    Ok((Need::Rest(part, mut file, have, _), claim)) => {
                        let Ok(text) = fs::read(from.root.join(action.path())) else {
                            continue;
                        };
                        file.write_all(text.get(have as usize..).unwrap_or_default())?;
                        temp = part.finish(file, None, entry)?;
                        claims.extend(claim);
                        if temp.is_none() {
                            continue;
                        }
                    }
                    _ => continue,
                }
            }
            let as_sent = action.is_as_sent(&sent);
            work.push(Ready {
                action,
                temp,
                claims,
                as_sent,
            });
        }
        work.sort_by_key(|work| match work.action.ending() {
            Some(_) => usize::from(work.action.old_name().is_some()),
            None => 2,
        });
        let (saving, from) = (to.clone(), from.own);
        let done = blocking(move || Ok(saving.commit(work, from))).await?;
        let done = done.into_iter().filter_map(|(path, outcome)| {
            let outcome = outcome.ok()?;
            let waits = matches!(outcome, Outcome::Later(_) | Outcome::LeftOut);
            (!waits).then(|| format!("  {path}: {outcome:?}"))
        });
        Ok(done.collect())
    }

    /// All visible files with their texts.
    fn texts(root: &std::path::Path) -> BTreeMap<String, String> {
        let (mut out, mut folders) = (BTreeMap::new(), vec![(root.to_owned(), String::new())]);
        while let Some((folder, prefix)) = folders.pop() {
            for entry in fs::read_dir(folder).expect("folder").flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                } else if entry.path().is_dir() {
                    folders.push((entry.path(), format!("{prefix}{name}/")));
                } else {
                    let text = fs::read_to_string(entry.path()).expect("text");
                    out.insert(format!("{prefix}{name}"), text);
                }
            }
        }
        out
    }

    /// Makes a file executable or private, or takes that back.
    fn turn_a_right(path: &std::path::Path, run: bool) {
        #[cfg(unix)]
        if let Ok(meta) = path.symlink_metadata().map(|meta| (meta.is_file(), meta))
            && let (true, meta) = meta
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            let mode = match (run, mode & 0o100, mode & 0o044) {
                (true, 0, _) => mode | (mode & 0o444) >> 2,
                (true, ..) => mode & 0o666,
                (_, _, 0) => mode | (mode & 0o700) >> 3 & 0o055 | (mode & 0o700) >> 6 & 0o055,
                _ => mode & 0o700,
            };
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        let _ = (path, run);
    }

    /// Scans a folder. If its disk keeps no rights, that must never change those
    /// that this device has heard of.
    async fn look_again(folder: &Arc<Folder>) -> Result<()> {
        let one = std::slice::from_ref(folder);
        let before = rights(one).await;
        let live: HashSet<_> = {
            let state = folder.state.lock().await;
            let live = state.index.iter().filter(|(_, r)| !r.entry.deleted);
            live.map(|(path, _)| path.to_string()).collect()
        };
        folder.refresh().await?;
        if folder.usual.is_some() {
            return Ok(());
        }
        let state = folder.state.lock().await;
        for (path, _, then) in &before {
            let record = state.index.get(path).ok_or("it is still known")?;
            // A new file can get those of the name that it had.
            let new = Agreed::default().changed(record.entry.rights.rights());
            let moved = new.is_usual() || before.iter().any(|(.., r)| r.rights() == new.rights());
            let same = record.entry.rights == *then;
            let was_there = live.contains(path) && !record.entry.deleted;
            assert!(same || moved && !was_there, "{path}: {then:?} {record:?}");
        }
        Ok(())
    }

    /// Of every file on every device: its path, its rights on the disk if that
    /// keeps them, and those that the list has.
    async fn rights(all: &[Arc<Folder>]) -> Vec<(String, Option<Rights>, Agreed)> {
        let mut out = Vec::new();
        for folder in all {
            let state = folder.state.lock().await;
            for (path, record) in state.index.iter() {
                let meta = fs::metadata(folder.root.join(&**path)).ok();
                let meta = meta.filter(|_| folder.usual.is_some() && !record.entry.deleted);
                let on_disk = meta.as_ref().and_then(Rights::of);
                out.push((path.to_string(), on_disk, record.entry.rights));
            }
        }
        out
    }

    /// Three devices do whatever people do with files and folders, and hear of
    /// each other at any time.
    async fn a_busy_day(seed: u64, exact: Option<&std::path::Path>) -> Result<()> {
        const NAMES: [&str; 15] = [
            "doc", "Doc", "dir/doc", "Dir/doc", "dir/b", "Dir/B", "pack", "pack/x", "pack/y/z",
            // The same as others but for the case, as files, folders and in them.
            "Pack", "PACK/x", "pack/Y/z", "Pack/y", "DOC/a", "dir",
        ];
        const FOLDERS: [&str; 7] = ["dir", "Dir", "pack", "pack/y", "Pack", "pack/Y", "DOC"];
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        // Every mix of disks gets its turn.
        let dirs = [0, 1, 2].map(|n| match exact.filter(|_| seed >> n & 1 == 1) {
            Some(disk) => tempfile::tempdir_in(disk).expect("folder"),
            None => tempfile::tempdir().expect("folder"),
        });
        let mut all = Vec::new();
        for (dir, own) in dirs.iter().zip([A, B, "00112233445566ff"]) {
            let root = super::super::find::init_sync_root(dir.path())?;
            let own = super::super::entry::tests::device(own);
            let mut folder = Folder::start("notes".into(), root, own, Default::default())?;
            // Some disks and systems keep no rights.
            folder.usual = folder
                .usual
                .filter(|_| all.len() < 2 || seed.is_multiple_of(2));
            all.push(Arc::new(folder));
        }
        let (mut written, mut over) = (Vec::new(), HashSet::new());
        let mut history = Vec::new();
        for n in 0..26 {
            let at = random(3);
            let root = &all[at].root;
            let name = root.join(NAMES[random(NAMES.len())]);
            let before = texts(root);
            let what = random(15);
            history.push(format!("{n}: {at} does {what} with {}", name.display()));
            // What makes no sense at the moment fails, and nothing happens.
            match what {
                0..4 => {
                    let text = format!("text {n}");
                    if let Some(folder) = name.parent()
                        && fs::create_dir_all(folder).is_ok()
                        && fs::write(&name, &text).is_ok()
                    {
                        written.push(text);
                    }
                }
                4 => drop(fs::remove_file(&name)),
                5 => {
                    let folder = root.join(FOLDERS[random(FOLDERS.len())]);
                    drop(fs::rename(
                        folder,
                        root.join(FOLDERS[random(FOLDERS.len())]),
                    ));
                }
                6 => drop(fs::rename(&name, root.join(NAMES[random(NAMES.len())]))),
                7 => {
                    // Something else gets the name.
                    let pack = root.join("pack");
                    if pack.is_dir() {
                        fs::remove_dir_all(&pack)?;
                    } else if fs::remove_file(&pack).is_ok() {
                        fs::create_dir(&pack)?;
                    }
                }
                8 => look_again(&all[at]).await?,
                12 | 13 => turn_a_right(&name, what == 12),
                // Somebody gives the first second file its first name back.
                14 => {
                    let second = before.keys().find(|name| name.contains(".conflict-"));
                    if let Some(second) = second {
                        let first = second.split(".conflict-").next().unwrap_or_default();
                        drop(fs::rename(root.join(second), root.join(first)));
                    }
                }
                _ => {
                    look_again(&all[at]).await?;
                    let other = (at + 1 + random(2)) % 3;
                    history.push(format!("  hears {other}"));
                    history.extend(hear(&all[at], &all[other], false).await?);
                }
            }
            // Only a person can decide that a text is not needed any more.
            if what < 8 || what == 14 {
                let after = texts(&all[at].root);
                let there = |text: &String| after.values().any(|t| t == text);
                over.extend(before.into_values().filter(|text| !there(text)));
            }
        }
        let (mut wrong, mut chosen) = (None, Vec::new());
        for round in 0.. {
            let mut news = false;
            for at in 0..3 {
                let before = all[at].state.lock().await.index.revision();
                look_again(&all[at]).await?;
                for other in [(at + 1) % 3, (at + 2) % 3] {
                    let done = hear(&all[at], &all[other], round > 12).await?;
                    if !done.is_empty() {
                        history.push(format!("round {round}: {at} hears {other}"));
                        history.extend(done);
                    }
                }
                news |= all[at].state.lock().await.index.revision() != before;
            }
            if round == 1 {
                // By now everybody has seen what people did. A file that gets
                // another name after that starts to count anew.
                let now = rights(&all).await.into_iter();
                chosen = now.map(|(.., agreed)| agreed.rights()).collect();
            }
            if !news && round > 14 {
                break;
            } else if round > 60 {
                wrong = Some("it never comes to an end".to_owned());
                break;
            }
        }
        let mut agreed = HashMap::new();
        for (path, on_disk, rights) in rights(&all).await {
            if !chosen.contains(&rights.rights()) {
                wrong = Some(format!("nobody chose the rights of {path}: {rights:?}"));
            } else if *agreed.entry(path.clone()).or_insert(rights) != rights {
                wrong = Some(format!("the devices have different rights for {path}"));
            } else if on_disk.is_some_and(|on_disk| on_disk != rights.rights()) {
                wrong = Some(format!("{path} has other rights than {rights:?}"));
            }
        }
        written.retain(|text| !over.contains(text));
        let found: Vec<_> = all.iter().map(|folder| texts(&folder.root)).collect();
        let together: HashSet<_> = found.iter().flat_map(BTreeMap::values).collect();
        for here in &found {
            let kept: HashSet<_> = here.values().collect();
            if here.len() > 2 * kept.len() {
                wrong = Some("there are copies of copies".to_owned());
            }
            if let Some(lost) = written.iter().find(|text| !kept.contains(text)) {
                wrong = Some(format!("{lost} is lost"));
            } else if kept != together || *here != found[0] {
                wrong = Some("the devices have different files".to_owned());
            }
        }
        for folder in &all {
            if let Some(part) = disk::tests::a_part_in(&folder.root) {
                wrong = Some(format!("{} is left over", part.display()));
            }
        }
        let Some(wrong) = wrong else {
            return Ok(());
        };
        let mut lists = String::new();
        for folder in &all {
            lists += "\n";
            for (path, record) in folder.state.lock().await.index.iter() {
                let SyncEntry {
                    deleted,
                    version,
                    rights,
                    ..
                } = &record.entry;
                lists += &format!(
                    "{path}: {version:?} {rights:?}{}\n",
                    if *deleted { " gone" } else { "" }
                );
            }
        }
        history.drain(..history.len().saturating_sub(150));
        panic!("seed {seed}: {wrong}\n{history:#?}\n{found:#?}{lists}");
    }

    /// A disk that tells names apart which differ only in case. Macs usually have
    /// none, but can make one. It ends with this value.
    #[cfg(target_os = "macos")]
    struct ExactDisk(tempfile::TempDir);

    #[cfg(target_os = "macos")]
    impl ExactDisk {
        fn new() -> Self {
            Self::with("Case-sensitive APFS")
        }
        /// The same with some other file system.
        fn with(system: &str) -> Self {
            let dir = tempfile::tempdir().expect("folder");
            let image = dir.path().join("disk.sparseimage");
            let make = ["create", "-size", "200m", "-type", "SPARSE", "-fs"];
            Self::run(std::process::Command::new("hdiutil").args(make).args([
                system.as_ref(),
                "-volname".as_ref(),
                "leynet-test".as_ref(),
                image.as_os_str(),
            ]));
            let disk = Self(dir);
            let mut attach = std::process::Command::new("hdiutil");
            attach.args(["attach", "-nobrowse", "-mountpoint"]);
            Self::run(attach.arg(disk.path()).arg(image));
            disk
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.path().join("disk")
        }
        fn run(command: &mut std::process::Command) {
            let mut said = String::new();
            // Now and then the system says that something is busy.
            for _ in 0..10 {
                let output = command.output().expect("hdiutil");
                if output.status.success() {
                    return;
                }
                said = String::from_utf8_lossy(&output.stderr).into_owned();
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            panic!("{command:?}: {said}");
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for ExactDisk {
        fn drop(&mut self) {
            let mut detach = std::process::Command::new("hdiutil");
            let _ = detach.args(["detach", "-force"]).arg(self.path()).output();
        }
    }

    /// Macs list the names on such a disk in another form than the one that removes
    /// them. A folder with nothing in it but empty ones gives way to a file.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn empty_folders_with_any_name_give_way_on_an_exfat_drive() -> Result<()> {
        let drive = ExactDisk::with("ExFAT");
        let folder = folder(&drive.path())?;
        let at = |name: &str| folder.root.join(name);
        for name in [
            "plain/inside",
            "one/\u{e9}",
            "two/\u{e9}/\u{fc}",
            "u\u{308}/a",
        ] {
            fs::create_dir_all(at(name))?;
        }
        fs::write(at("two/\u{e9}/.DS_Store"), b"junk")?;
        folder.refresh().await?;
        for name in ["plain", "one", "two", "\u{fc}"] {
            let new = live(name.as_bytes(), 1, B, &[(B, 1)]);
            let (need, claim) = {
                let action = Action::Pull {
                    path: name.into(),
                    entry: new.clone(),
                    replaces: None,
                    from: None,
                    unheard: false,
                    hurry: false,
                };
                let (preparing, claim) = (folder.clone(), folder.claim(name).ok_or("free")?);
                let planned = action.clone();
                let (need, claim) = blocking(move || preparing.prepare(&planned, claim)).await?;
                ((need, action), claim)
            };
            let (need, action) = need;
            let (part, mut file) = match need {
                Need::Rest(part, file, 0, _) => (part, file),
                Need::Rest(..) => panic!("{name}: a part of it is there"),
                Need::Nothing(Got::Later(why)) => panic!("{name}: {why}"),
                Need::Nothing(_) => panic!("{name} is here already"),
            };
            file.write_all(name.as_bytes())?;
            let work = Ready {
                action,
                temp: part.finish(file, None, &new)?,
                claims: claim.into_iter().collect(),
                as_sent: true,
            };
            let (saving, from) = (folder.clone(), super::super::entry::tests::device(B));
            let done = blocking(move || Ok(saving.commit(vec![work], from))).await?;
            assert!(
                matches!(&done[..], [(_, Ok(Outcome::Synced(_)))]),
                "{name}: {done:?}"
            );
            assert_eq!(fs::read(at(name))?, name.as_bytes());
        }
        // A file that some program has made with either form of its name can end.
        let other = folder.root.join("deep/u\u{308}");
        fs::create_dir_all(&other)?;
        for name in ["deep/\u{e9}", "deep/o\u{308}", "deep/u\u{308}/a\u{308}"] {
            fs::write(at(name), name)?;
        }
        folder.refresh().await?;
        let found = texts(&folder.root);
        let found = found.keys().filter(|name| name.starts_with("deep/"));
        let usual = |name: &String| super::super::names::composed(name).into_owned();
        let found: Vec<String> = found.map(usual).collect();
        assert_eq!(found, ["deep/\u{e9}", "deep/\u{f6}", "deep/\u{fc}/\u{e4}"]);
        let mut gone = Vec::new();
        for path in found {
            let state = folder.state.lock().await;
            let entry = state.index.get(&path).ok_or("listed")?.entry.clone();
            let end = entry.removed(
                super::super::entry::tests::device(B),
                super::super::entry::tests::device(B),
                9,
            );
            gone.push(Ready {
                action: Action::Delete {
                    path,
                    entry: end,
                    replaces: Some(entry.sha256),
                },
                temp: None,
                claims: Vec::new(),
                as_sent: true,
            });
        }
        let (saving, from) = (folder.clone(), super::super::entry::tests::device(B));
        let done = blocking(move || Ok(saving.commit(gone, from))).await?;
        let removed = |(_, done): &(_, Result<Outcome>)| matches!(done, Ok(Outcome::Removed));
        assert!(done.len() == 3 && done.iter().all(removed), "{done:?}");
        assert!(!at("deep").exists());
        // Attributes alone may be all that is left of something.
        fs::create_dir(at("last"))?;
        fs::write(at("last/._photo"), b"a comment")?;
        assert!(!disk::remove_leftovers(&at("last"))? && at("last/._photo").exists());
        Ok(())
    }

    /// Both folders have as many files as a list takes.
    #[tokio::test]
    async fn a_full_folder_moves_on_other_devices_too() -> Result<()> {
        const MOST: usize = 40;
        let dirs = [(); 2].map(|()| tempfile::tempdir().expect("folder"));
        let mut all = Vec::new();
        for (dir, own) in dirs.iter().zip([A, B]) {
            let root = super::super::find::init_sync_root(dir.path())?;
            let own = super::super::entry::tests::device(own);
            let folder = Folder::start("notes".into(), root, own, Default::default())?;
            set_most(&mut folder.state.lock().await.index, MOST);
            all.push(Arc::new(folder));
        }
        let (one, two) = (&all[0], &all[1]);
        fs::create_dir(one.root.join("top"))?;
        for i in 0..MOST {
            fs::write(one.root.join(format!("top/{i}")), format!("text {i}"))?;
        }
        one.refresh().await?;
        assert_eq!(hear(two, one, false).await?.len(), MOST);
        let place = |name: &str| disk::place(&fs::metadata(two.root.join(name)).expect("file"));
        let before = place("top/7");
        fs::rename(one.root.join("top"), one.root.join("moved"))?;
        one.refresh().await?;
        let done = hear(two, one, false).await?;
        assert!(
            done.len() == MOST && done.iter().all(|d| d.contains("Moved")),
            "{done:?}"
        );
        assert_eq!(texts(&two.root), texts(&one.root));
        assert!(place("moved/7") == before, "it was not sent again");

        // Everything is replaced at once by files with other texts.
        for i in 0..MOST {
            fs::remove_file(one.root.join(format!("moved/{i}")))?;
            fs::write(
                one.root.join(format!("new {i}")),
                format!("another text {i}"),
            )?;
        }
        one.refresh().await?;
        assert_eq!(texts(&one.root).len(), MOST);
        hear(two, one, false).await?;
        assert_eq!(texts(&two.root), texts(&one.root));
        Ok(())
    }

    /// `leynet` never says these things, but somebody can write a program that
    /// does.
    #[tokio::test]
    async fn keys_and_endless_histories_are_dropped_on_arrival() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        super::super::tests::put(&folder, "ours", live(b"ours", 1, A, &[(A, 1)])).await;
        let key = live(&[7; 32], 1, B, &[(B, 1)]);
        let protected = live(&[7; 96], 1, B, &[(B, 1)]);
        let end = |entry| long(SyncEntry { size: 0, ..entry }, 1024, u64::MAX);
        let mut page = BTreeMap::new();
        for (path, entry) in [
            ("identity.key", &key),
            ("sub/Identity.Key", &key),
            ("sub/identity.next", &key),
            ("identity.enc", &protected),
            ("sub/identity.keys", &key),
            ("identity.key.txt", &key),
        ] {
            page.insert(path.to_owned(), entry.clone());
        }
        page.insert("other/identity.key".into(), live(b"short", 1, B, &[(B, 1)]));
        let gone = super::super::entry::tests::gone(b"x", 1, B, &[]);
        page.insert("never seen".into(), end(gone.clone()));
        page.insert("ours".into(), end(gone.clone()));
        page.insert("usual end".into(), long(gone, 3, 1));
        let left = weed(&folder, "laptop", BTreeMap::new().iter(), page).await;
        let left: Vec<_> = left.keys().map(String::as_str).collect();
        let fine = [
            "identity.key.txt",
            "other/identity.key",
            "ours",
            "sub/identity.keys",
            "usual end",
        ];
        assert_eq!(left, fine);
        // One hint for all of them.
        let said = || folder.warned.lock().expect("lock").len();
        assert_eq!(said(), 1);

        // Real files with an endless history wait only up to a limit. All others
        // are taken as before.
        let file = |counts| long(live(b"x", 1, B, &[]), counts, u64::MAX);
        let page = |from: usize| -> BTreeMap<_, _> {
            let some = (from..from + 500).map(|i| (format!("f{i}"), file(1024)));
            some.chain([(format!("short{from}"), file(3))]).collect()
        };
        let mut waiting = BTreeMap::new();
        for from in [0, 500, 1000] {
            let new = weed(&folder, "laptop", waiting.iter(), page(from)).await;
            assert!(new.contains_key(&format!("short{from}")));
            waiting.extend(new);
        }
        let bulk: usize = waiting.iter().map(|(path, e)| e.bulk(path)).sum();
        assert!(bulk <= MAX_BULK && bulk > MAX_BULK / 10 * 9, "{bulk}");
        assert_eq!(said(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn nothing_is_lost_on_a_busy_day() -> Result<()> {
        // More of them can run by hand.
        let days = std::env::var("LEYNET_TEST_DAYS").ok();
        let days = days.and_then(|days| days.parse().ok()).unwrap_or(12);
        let first = std::env::var("LEYNET_TEST_DAY").ok();
        let first = first.and_then(|day| day.parse().ok()).unwrap_or(1);
        #[cfg(target_os = "macos")]
        let disk = ExactDisk::new();
        #[cfg(target_os = "macos")]
        let exact = Some(disk.path());
        // Elsewhere all folders are on the same kind of disk.
        #[cfg(not(target_os = "macos"))]
        let exact: Option<std::path::PathBuf> = None;
        for seed in first..first + days {
            a_busy_day(seed, exact.as_deref()).await?;
        }
        Ok(())
    }
}
