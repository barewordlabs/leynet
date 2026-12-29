//! Bidirectional, conflict-safe encrypted folder synchronization (`leynet up --sync`).
//!
//! Each device keeps a list of its files ([`index`], saved by [`store`]) and
//! compares it with the folder ([`scan`], [`find`], [`disk`]). The others follow the changes in
//! that list ([`wire`], [`peer`]), decide what they need ([`plan`]), and put
//! what arrived in place in one step ([`commit`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use leynet_host::{Error, identity::Id};
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};

use crate::node::Node;
use crate::{Failure, Result};

#[cfg(target_os = "macos")]
mod apfs;
#[cfg(target_vendor = "apple")]
mod apple;
mod commit;
mod disk;
mod entry;
mod find;
mod index;
mod names;
mod notices;
mod own;
mod peer;
mod plan;
mod rights;
mod room;
mod scan;
mod store;
#[cfg(target_os = "macos")]
mod vnodes;
mod wire;

use disk::{Folders, Parts, shown};
pub use disk::{
    KEY, OWN, Safe, Temp, create_temp_at, hash as hash_file, open_nofollow_read, set_time,
    set_time_of, settle, settle_all, settle_names,
};
use entry::{Device, Summary};
pub use entry::{MAX_DEPTH, MAX_PATH, Sha};
use find::{Finder, init_sync_root};
use index::{Index, Update};
pub use names::folded;
use own::Own;
pub use own::{Homes, is_home, is_key};
use rights::Usual;
pub use rights::{Rights, set_mode};
pub use room::{Promise, Refusal, Room, on as room_on};
use store::{STATE_FILE, Store};

const SUPERVISOR_INTERVAL: Duration = Duration::from_millis(500);
/// How long a folder rests before it starts over with another list.
const AGAIN: Duration = Duration::from_secs(1);
/// The longest pause before a folder that cannot be synced is tried again.
const LONGEST_REFUSAL: Duration = Duration::from_secs(30);
/// Files that arrive at the same time in one folder, from all devices.
const ARRIVING: usize = 60;
/// Shown when an active synced folder or one of its ancestors becomes a LeyNet home.
pub(super) const ROOT_IS_HOME: &str = "A synced folder holds LeyNet's own keys now.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSpec {
    name: String,
    dir: PathBuf,
}

impl SyncSpec {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl FromStr for SyncSpec {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let (name, dir) = text.split_once('=').ok_or("use NAME=DIR")?;
        if !(1..=32).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("use lowercase letters, digits and - in the sync name".into());
        }
        if dir.is_empty() {
            return Err("use NAME=DIR".into());
        }
        Ok(Self {
            name: name.to_owned(),
            dir: crate::home::from_home(dir.into())?,
        })
    }
}

/// The list in memory and on the disk. They change together.
struct State {
    index: Index,
    store: Store,
    /// The list in short, and the revision that it is about.
    summary: Option<(u64, Summary)>,
}

impl State {
    fn summary(&mut self) -> &Summary {
        let now = self.index.revision();
        let old = self.summary.take().filter(|(revision, _)| *revision == now);
        let sums = old.unwrap_or_else(|| (now, self.index.summary()));
        &self.summary.insert(sums).1
    }

    /// Forgets the files in folders that are left out. Such a folder can go away
    /// at any time, for example with its drive. Its files must not be taken for
    /// deleted then.
    fn leave(&mut self, folders: &[String]) -> Result<()> {
        let files = folders.iter().flat_map(|f| self.index.live_below(f));
        self.forget(files.collect())
    }

    fn forget(&mut self, files: Vec<Arc<str>>) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        files.iter().for_each(|path| self.index.leave(path));
        self.summary = None;
        self.store.rewrite(&self.index, &[])
    }
}

struct Folder {
    name: String,
    root: PathBuf,
    own: Device,
    homes: Homes,
    /// LeyNet's own folders in here, as the last scan saw them.
    private: Mutex<Arc<Own>>,
    /// The disk of the folder, as the last scan saw it.
    drive: AtomicU64,
    /// How new files are made here. `None` if the disk keeps no rights.
    usual: Option<Usual>,
    /// Tells this run's revisions from those of others.
    epoch: u64,
    state: tokio::sync::Mutex<State>,
    /// The latest revision, for those who wait for news.
    latest: watch::Sender<u64>,
    /// Whether the folder was compared with the list at least once.
    scanned: watch::Sender<bool>,
    folders: Mutex<Folders>,
    reading: tokio::sync::Mutex<Option<scan::Reading>>,
    parts: Arc<Parts>,
    arriving: tokio::sync::Semaphore,
    claims: Arc<Mutex<HashSet<String>>>,
    /// Files that are changing on the disk because of another device, before
    /// the list says so. The scan must not take them for changes made here.
    saving: Mutex<HashMap<String, usize>>,
    /// Paths whose on-disk content differed from the list despite matching
    /// metadata; the next scan must hash them unconditionally.
    recheck: Mutex<HashSet<String>>,
    /// Wakes the scan loop promptly when commit or fetch detects a local edit.
    scan_wake: tokio::sync::Notify,
    views: Mutex<HashMap<Device, Arc<tokio::sync::Mutex<peer::View>>>>,
    room: Arc<Room>,
    reports: Reports,
    /// Files that the disk did not take.
    refused: Mutex<HashMap<String, peer::Refused>>,
    /// Folders that kept their name here, and the same one in another case that
    /// they did not get. No other file has to wait for that.
    chosen: Mutex<HashSet<(String, String)>>,
    warned: Mutex<BTreeSet<String>>,
}

/// While this exists, no other task gets the same file.
struct Claim(Arc<Mutex<HashSet<String>>>, String);

impl Drop for Claim {
    fn drop(&mut self) {
        if let Ok(mut claims) = self.0.lock() {
            claims.remove(&self.1);
        }
    }
}

/// What people should know about one synced folder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub folder: String,
    /// Nothing is synced until somebody solves this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    pub files: usize,
    /// Second versions of files. Somebody has to choose what stays.
    pub conflicts: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<String>,
    pub left_out: Vec<LeftOut>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    pub why: String,
    pub count: usize,
    pub example: String,
}

/// All folders that this program syncs, by their names.
pub type Reports = Arc<Mutex<BTreeMap<String, Report>>>;

impl Folder {
    /// The same folder with the list that is in it now. It never starts a new
    /// one, because the folder may just have lost its drive.
    fn again(&self) -> Result<Self> {
        if self.is_home_root() {
            return Err(Failure::Message(ROOT_IS_HOME.into()));
        }
        if !self.root.join(STATE_FILE).is_file() {
            return Err(store::gone());
        }
        let (name, root) = (self.name.clone(), self.root.clone());
        Self::start(name, root, self.own, self.homes.clone())
    }

    fn start(name: String, root: PathBuf, own: Device, homes: Homes) -> Result<Self> {
        if homes.hold(&root) || root.ancestors().any(own::is_home) {
            return Err(Failure::Message(format!(
                "{} is in LeyNet's own folder, which holds a device's key and is never synced.",
                root.display()
            )));
        }
        let (store, index) = Store::open(&root)?;
        let mut state = State {
            index,
            store,
            summary: None,
        };
        let private = homes.inside(&root);
        // A folder can become LeyNet's own while this program does not run.
        let files = state.index.iter();
        let files = files
            .filter(|(path, record)| private.covers(path) || own::is_key(path, record.entry.size));
        let files = files.map(|(path, _)| path.clone()).collect();
        state.forget(files)?;
        let mut epoch = [0; 8];
        getrandom::fill(&mut epoch).map_err(|_| Error::Entropy)?;
        Ok(Self {
            name,
            parts: Arc::new(Parts::find(&root)),
            drive: AtomicU64::new(disk::drive(&root.symlink_metadata()?)),
            usual: Usual::find(&root),
            room: room::on(&root),
            root,
            own,
            homes,
            private: Mutex::new(Arc::new(private)),
            epoch: u64::from_be_bytes(epoch),
            latest: watch::Sender::new(state.index.revision()),
            state: tokio::sync::Mutex::new(state),
            scanned: watch::Sender::new(false),
            folders: Mutex::default(),
            reading: tokio::sync::Mutex::default(),
            arriving: tokio::sync::Semaphore::new(ARRIVING),
            claims: Arc::default(),
            saving: Mutex::default(),
            recheck: Mutex::default(),
            scan_wake: tokio::sync::Notify::new(),
            views: Mutex::default(),
            reports: Reports::default(),
            refused: Mutex::default(),
            chosen: Mutex::default(),
            warned: Mutex::default(),
        })
    }

    /// Whether this synced folder or any of its ancestors is now a LeyNet home.
    pub(super) fn is_home_root(&self) -> bool {
        self.root.ancestors().any(own::is_home) || self.homes.hold(&self.root)
    }

    /// Fails closed, records `problem` for `status --json`, and wakes `watch`
    /// to tear down sync tasks if this folder or an ancestor became a LeyNet home.
    pub(super) fn ensure_not_home(&self) -> Result<()> {
        if self.is_home_root() {
            self.report(|report| {
                report.problem = Some(ROOT_IS_HOME.into());
            });
            self.scan_wake.notify_one();
            return Err(Failure::Message(ROOT_IS_HOME.into()));
        }
        Ok(())
    }

    /// Notes what people should hear about this folder.
    fn report(&self, change: impl FnOnce(&mut Report)) {
        let mut all = self.reports.lock().unwrap_or_else(|e| e.into_inner());
        let report = all.entry(self.name.clone()).or_default();
        report.folder = self.root.display().to_string();
        report.problem = None;
        change(report);
    }

    fn private(&self) -> Arc<Own> {
        let private = self.private.lock();
        private.map_or_else(|e| e.into_inner().clone(), |own| own.clone())
    }

    fn finder(&self) -> Finder<'_> {
        let finder = Finder::new(&self.root, self.private());
        finder.on_drive(self.drive.load(Ordering::Relaxed))
    }

    /// Saves new states of files, and only then tells the others.
    fn save(&self, state: &mut State, updates: Vec<Update>, safe: Safe) -> Result<()> {
        let State { index, store, .. } = state;
        let news = |u: &&Update| {
            let known = index.get(&u.path);
            known.is_none_or(|known| known.entry != u.entry || known.disk != u.disk)
        };
        let lines: Vec<_> = updates.iter().filter(news).collect();
        store.append(index, &lines, safe)?;
        for update in updates {
            self.parts.settle(&update.path, &update.entry);
            index.put(update);
        }
        index.prune();
        self.latest.send_if_modified(|latest| {
            let news = *latest != index.revision();
            *latest = index.revision();
            news
        });
        Ok(())
    }

    fn claim(&self, path: &str) -> Option<Claim> {
        let mut claims = self.claims.lock().ok()?;
        let free = claims.insert(path.to_owned());
        free.then(|| Claim(self.claims.clone(), path.to_owned()))
    }

    /// Marks a path for unconditional content re-hashing on the next scan and
    /// wakes the scanner immediately.
    fn note_changed(&self, path: &str) {
        if let Ok(mut recheck) = self.recheck.lock() {
            recheck.insert(path.to_owned());
        }
        self.scan_wake.notify_one();
    }

    fn has_recheck(&self) -> bool {
        self.recheck.lock().is_ok_and(|r| !r.is_empty())
    }

    fn take_recheck(&self) -> HashSet<String> {
        self.recheck
            .lock()
            .map_or_else(|_| HashSet::new(), |mut r| std::mem::take(&mut *r))
    }

    fn requeue_recheck(&self, paths: impl IntoIterator<Item = String>) {
        if let Ok(mut recheck) = self.recheck.lock() {
            recheck.extend(paths);
        }
    }

    /// Whether the other device may be about to move a file out of a folder that
    /// has the name `stored` here by now, and once was called `wanted`.
    fn may_move(&self, index: &Index, stored: &str, wanted: &str) -> bool {
        let choice = (names::composed(stored).into_owned(), wanted.to_owned());
        let chosen = self.chosen.lock().is_ok_and(|all| all.contains(&choice));
        !chosen && index.was_used(wanted) && index.has_files(stored)
    }

    fn view(&self, device: Device) -> Arc<tokio::sync::Mutex<peer::View>> {
        let views = self.views.lock();
        let mut views = views.unwrap_or_else(std::sync::PoisonError::into_inner);
        views.entry(device).or_default().clone()
    }

    fn warn_once(&self, message: String) {
        self.warn_about(message.clone(), &message);
    }

    /// Says one thing about a topic, however many different ones follow.
    fn warn_about(&self, topic: String, message: &str) {
        if let Ok(mut seen) = self.warned.lock() {
            if seen.len() > 256 {
                seen.clear();
            }
            if seen.insert(topic) {
                eprintln!("Sync {}: {message}", self.name);
            }
        }
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Error::State)?
}

/// Follows every device that is online and may use this folder.
async fn supervise(node: Arc<Node>, folder: Arc<Folder>, allowed: BTreeSet<Id>) -> Result<()> {
    // Until then this device does not know what it has.
    let mut scanned = folder.scanned.subscribe();
    let _ = scanned.wait_for(|scanned| *scanned).await;
    let calls = node.net.resource_budget().calls_per_service;
    let right = format!("sync:{}", folder.name);
    // They end together with this task.
    let mut following = JoinSet::new();
    let mut workers: HashMap<Id, (AbortHandle, u8)> = HashMap::new();
    let mut tick = tokio::time::interval(SUPERVISOR_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        while following.try_join_next().is_some() {}
        let mut online: BTreeMap<Id, String> = BTreeMap::new();
        for device in node.devices()?.into_iter().filter(|device| device.online) {
            if let Ok(id) = Id::parse(&device.id)
                && (allowed.is_empty() || allowed.contains(&id))
            {
                online.insert(id, device.name);
            }
        }
        // To follow a device means to do what it says. A guest that may not read
        // this folder may not change it either.
        workers.retain(|id, (worker, refused)| {
            // A single refusal does not count, as in `GrantStore::ended`.
            *refused = match node.grants.permits(*id, &right) {
                true => 0,
                false => *refused + 1,
            };
            let keep = online.contains_key(id) && *refused < 2 && !worker.is_finished();
            if !keep {
                worker.abort();
            }
            keep
        });
        for (id, name) in online {
            if workers.contains_key(&id) || !node.grants.permits(id, &right) {
                continue;
            }
            if let Ok(peer) = node.net.peer(id) {
                let follow = peer::follow(folder.clone(), peer, id.into(), name, calls);
                workers.insert(id, (following.spawn(follow), 0));
            }
        }
    }
}

/// Whether one of the folders is the other one or lies in it.
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn is_ours(spec: &SyncSpec) -> Failure {
    Failure::Message(format!(
        "{} is in LeyNet's own folder, which holds a device's key and is never synced.",
        spec.dir().display()
    ))
}

/// Looks at every synced folder before `leynet up` starts anything. Nobody means
/// to sync LeyNet's own folder, so that ends the command. Any other problem only
/// concerns its folder. The files in there can change while nobody looks, and
/// everything else has to go on.
pub fn prepare(specs: &mut Vec<SyncSpec>) -> Result<()> {
    let homes = Homes::new(crate::home::own_folders());
    if let Some(spec) = specs.iter().find(|spec| homes.hold(spec.dir())) {
        return Err(is_ours(spec));
    }
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    let mut kept = Vec::with_capacity(specs.len());
    for mut spec in std::mem::take(specs) {
        // Without an answer, `keep` tries again and says what is wrong.
        if let Ok(root) = init_sync_root(spec.dir()) {
            if homes.hold(&root) || root.ancestors().any(own::is_home) {
                return Err(is_ours(&spec));
            }
            spec.dir = root;
        }
        if let Some((other, _)) = roots.iter().find(|(_, root)| overlap(root, spec.dir())) {
            eprintln!(
                "Not syncing {}: {} is in the same place as {other}, or inside it. \
                 A file can only be in one synced folder.",
                spec.name,
                shown(&spec.dir().display().to_string())
            );
            continue;
        }
        roots.push((spec.name.clone(), spec.dir.clone()));
        kept.push(spec);
    }
    *specs = kept;
    Ok(())
}

/// The folders of this program, with their real paths as soon as they are known.
type Specs = Arc<Mutex<Vec<SyncSpec>>>;

pub async fn run(node: Arc<Node>, specs: Vec<SyncSpec>, allowed: BTreeSet<Id>) -> Result<()> {
    if specs.is_empty() {
        std::future::pending::<()>().await;
        return Ok(());
    }

    // Wait until this device knows its own network ID (same as `serve::Server::attend`).
    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break Id::parse(&snapshot.id)?.into();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let all: Specs = Arc::new(Mutex::new(specs.clone()));
    let mut tasks = JoinSet::new();
    for spec in specs {
        tasks.spawn(keep(node.clone(), spec, own, all.clone(), allowed.clone()));
    }
    while let Some(res) = tasks.join_next().await {
        res.map_err(|_| Error::State)??;
    }
    Ok(())
}

/// Opens a folder that may have been missing at the start. By now it can be
/// something that must not be synced.
fn open(spec: &SyncSpec, own: Device, all: &Mutex<Vec<SyncSpec>>) -> Result<Folder> {
    let homes = Homes::new(crate::home::own_folders());
    if homes.hold(spec.dir()) {
        return Err(is_ours(spec));
    }
    let root = init_sync_root(spec.dir())?;
    if homes.hold(&root) || root.ancestors().any(own::is_home) {
        return Err(is_ours(spec));
    }
    {
        let mut all = all.lock().map_err(|_| Error::State)?;
        for other in all.iter_mut() {
            if other.name == spec.name {
                other.dir = root.clone();
            } else if overlap(&root, other.dir()) {
                let text = format!("It is in the same place as {}, or inside it.", other.name);
                return Err(Failure::Message(text));
            }
        }
    }
    Folder::start(spec.name.clone(), root, own, homes)
}

/// Waits until a folder can be synced. Its drive may be missing, or somebody has
/// to put something right. Everything else goes on in the meantime.
async fn wait_for(spec: SyncSpec, own: Device, all: Specs, reports: &Reports) -> Folder {
    let (mut said, mut pause) = (String::new(), AGAIN);
    loop {
        let (one, all) = (spec.clone(), all.clone());
        let e = match blocking(move || open(&one, own, &all)).await {
            Ok(folder) => return folder,
            Err(e) => e.to_string(),
        };
        if let Ok(mut all) = reports.lock() {
            let report = all.entry(spec.name.clone()).or_default();
            report.folder = spec.dir().display().to_string();
            report.problem = Some(e.clone());
        }
        if e != said {
            let dir = shown(&spec.dir().display().to_string());
            eprintln!(
                "Not syncing {} ({dir}) until this is solved: {e}",
                spec.name
            );
            said = e;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_REFUSAL);
    }
}

/// Syncs one folder. It starts over when another list of files is in its place,
/// for example because its drive was mounted only now.
async fn keep(
    node: Arc<Node>,
    spec: SyncSpec,
    own: Device,
    all: Specs,
    allowed: BTreeSet<Id>,
) -> Result<()> {
    let mut folder = wait_for(spec, own, all, &node.syncs).await;
    folder.reports = node.syncs.clone();
    let mut folder = Arc::new(folder);
    loop {
        eprintln!("Syncing {} ({}).", folder.name, folder.root.display());
        let mut tasks = JoinSet::new();
        tasks.spawn(folder.clone().watch());
        tasks.spawn(wire::serve(node.clone(), folder.clone(), allowed.clone()));
        tasks.spawn(supervise(node.clone(), folder.clone(), allowed.clone()));
        if let Some(ended) = tasks.join_next().await {
            ended.map_err(|_| Error::State)??;
        }
        // Only the watch ends without an error.
        tasks.shutdown().await;
        if folder.is_home_root() {
            folder.report(|report| {
                report.problem = Some(ROOT_IS_HOME.into());
            });
            folder.warn_once(ROOT_IS_HOME.into());
        } else {
            eprintln!(
                "Sync {}: there are other files in the folder now.",
                folder.name
            );
        }
        // A step that is still running belongs to the old list.
        for _ in 0..60 {
            tokio::time::sleep(AGAIN).await;
            if Arc::strong_count(&folder) == 1 {
                break;
            }
        }
        folder = loop {
            let old = folder.clone();
            match blocking(move || old.again()).await {
                Ok(mut folder) => {
                    folder.reports = node.syncs.clone();
                    break Arc::new(folder);
                }
                Err(e) => {
                    let text = e.to_string();
                    folder.report(|report| {
                        report.problem = Some(text.clone());
                    });
                    folder.warn_once(format!("Could not read the folder: {text}"));
                }
            }
            tokio::time::sleep(AGAIN).await;
        };
    }
}

#[cfg(test)]
mod tests {
    use super::entry::SyncEntry;
    use super::entry::tests::{A, device};
    use super::*;

    pub fn folder(root: &Path) -> Result<Arc<Folder>> {
        folder_with(root, Homes::default())
    }
    /// It counts changes made here under a name that is easy to compare.
    pub fn folder_with(root: &Path, homes: Homes) -> Result<Arc<Folder>> {
        let root = init_sync_root(root)?;
        let mut folder = Folder::start("notes".into(), root, device(A), homes)?;
        let State { index, store, .. } = folder.state.get_mut();
        index.set_writers(vec![device(A)]);
        store.rewrite(index, &[])?;
        Ok(Arc::new(folder))
    }
    pub async fn entry(folder: &Folder, path: &str) -> Option<SyncEntry> {
        let state = folder.state.lock().await;
        state.index.get(path).map(|record| record.entry.clone())
    }
    pub async fn put(folder: &Folder, path: &str, entry: SyncEntry) {
        put_from(folder, path, entry, None).await;
    }
    pub async fn put_from(folder: &Folder, path: &str, entry: SyncEntry, from: Option<Device>) {
        put_all(folder, vec![(path.into(), entry)], from).await;
    }
    pub async fn put_all(folder: &Folder, all: Vec<(String, SyncEntry)>, from: Option<Device>) {
        let mut state = folder.state.lock().await;
        let updates = all.into_iter().map(|(path, entry)| Update {
            path,
            entry,
            disk: None,
            fresh: false,
            from,
        });
        let updates = updates.collect();
        let saved = folder.save(&mut state, updates, Safe::InOrder);
        saved.expect("saved");
    }

    #[test]
    fn sync_spec_parsing_and_validation() {
        let ok = SyncSpec::from_str("notes-1=/tmp/notes").expect("valid spec");
        assert_eq!(ok.name(), "notes-1");
        assert_eq!(ok.dir(), Path::new("/tmp/notes"));

        assert!(SyncSpec::from_str("no-equals").is_err());
        assert!(SyncSpec::from_str("=dir").is_err());
        assert!(SyncSpec::from_str("name=").is_err());
        assert!(SyncSpec::from_str("BadCase=/tmp/a").is_err());
        assert!(SyncSpec::from_str("has_under=/tmp/a").is_err());
        assert!(SyncSpec::from_str(&format!("{}=/tmp/a", "a".repeat(33))).is_err());
    }

    /// One folder that cannot be synced must not keep the others from it.
    #[test]
    fn a_folder_with_a_problem_is_left_out_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        std::fs::write(root.join("file"), b"x")?;
        let spec = |name: &str, path: &str| SyncSpec {
            name: name.into(),
            dir: root.join(path),
        };
        let mut specs = vec![
            spec("one", "a"),
            spec("same", "a"),
            spec("inside", "a/sub"),
            spec("beside", "ab"),
            spec("file", "file"),
        ];
        prepare(&mut specs)?;
        let names: Vec<_> = specs.iter().map(SyncSpec::name).collect();
        assert_eq!(names, ["one", "beside", "file"]);
        let all = Mutex::new(specs.clone());
        let open = |spec: &SyncSpec| open(spec, device(A), &all);
        assert!(open(&specs[0]).is_ok());
        assert!(open(&specs[2]).is_err());
        // Whatever takes its place is checked again.
        std::fs::remove_file(root.join("file"))?;
        std::fs::create_dir(root.join("file"))?;
        assert!(open(&specs[2]).is_ok());
        assert!(open(&spec("late", "a/late")).is_err());
        // Another program's key is no reason for anything.
        std::fs::write(root.join("a/identity.key"), [7; 32])?;
        assert!(prepare(&mut specs).is_ok() && specs.len() == 3);
        assert!(open(&specs[0]).is_ok());

        // LeyNet's own folder on the command line can only be a mistake.
        std::fs::write(root.join("a").join(crate::home::MARK), b"")?;
        assert!(prepare(&mut vec![spec("sub", "a/deep/er")]).is_err());
        assert!(!root.join("a/deep").exists());
        assert!(open(&specs[0]).is_err());
        Ok(())
    }

    #[test]
    fn one_task_at_a_time_gets_a_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let claim = folder.claim("a").ok_or("free")?;
        assert!(folder.claim("a").is_none());
        assert!(folder.claim("b").is_some());
        drop(claim);
        assert!(folder.claim("a").is_some());
        Ok(())
    }
}
