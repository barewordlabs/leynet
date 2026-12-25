//! Bidirectional, conflict-safe encrypted folder synchronization (`leynet up --sync`).
//!
//! Each device keeps a list of its files ([`index`], saved by [`store`]) and
//! compares it with the folder ([`scan`], [`find`], [`disk`]). The others follow the changes in
//! that list ([`wire`], [`peer`]), decide what they need ([`plan`]), and put
//! what arrived in place in one step ([`commit`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use leynet_host::{Error, identity::Id};
use tokio::sync::watch;

use crate::Result;
use crate::node::Node;

mod commit;
mod disk;
mod entry;
mod find;
mod index;
mod peer;
mod plan;
mod scan;
mod store;
mod wire;

use disk::{Folders, Parts, Safe};
use entry::{Device, Summary};
use find::init_sync_root;
use index::{Index, Update};
use store::Store;

const SUPERVISOR_INTERVAL: Duration = Duration::from_millis(500);
/// Files that arrive at the same time in one folder, from all devices.
const ARRIVING: usize = 60;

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
}

struct Folder {
    name: String,
    root: PathBuf,
    own: Device,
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
    views: Mutex<HashMap<Device, Arc<tokio::sync::Mutex<peer::View>>>>,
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

impl Folder {
    fn open(spec: &SyncSpec, own: Device) -> Result<Self> {
        let root = init_sync_root(spec.dir())?;
        let (store, index) = Store::open(&root)?;
        let mut epoch = [0; 8];
        getrandom::fill(&mut epoch).map_err(|_| Error::Entropy)?;
        Ok(Self {
            name: spec.name().to_owned(),
            parts: Arc::new(Parts::find(&root)),
            root,
            own,
            epoch: u64::from_be_bytes(epoch),
            latest: watch::Sender::new(index.revision()),
            state: tokio::sync::Mutex::new(State {
                index,
                store,
                summary: None,
            }),
            scanned: watch::Sender::new(false),
            folders: Mutex::default(),
            reading: tokio::sync::Mutex::default(),
            arriving: tokio::sync::Semaphore::new(ARRIVING),
            claims: Arc::default(),
            saving: Mutex::default(),
            views: Mutex::default(),
            warned: Mutex::default(),
        })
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
        updates.into_iter().for_each(|update| index.put(update));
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

    fn view(&self, device: Device) -> Arc<tokio::sync::Mutex<peer::View>> {
        let views = self.views.lock();
        let mut views = views.unwrap_or_else(std::sync::PoisonError::into_inner);
        views.entry(device).or_default().clone()
    }

    fn warn_once(&self, message: String) {
        if let Ok(mut seen) = self.warned.lock() {
            if seen.len() > 256 {
                seen.clear();
            }
            if seen.insert(message.clone()) {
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

/// Follows every allowed device that is online.
async fn supervise(node: Arc<Node>, folder: Arc<Folder>, allowed: BTreeSet<Id>) -> Result<()> {
    // Until then this device does not know what it has.
    let mut scanned = folder.scanned.subscribe();
    let _ = scanned.wait_for(|scanned| *scanned).await;
    let calls = node.net.resource_budget().calls_per_service;
    let mut workers: HashMap<Id, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut tick = tokio::time::interval(SUPERVISOR_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let mut online: BTreeMap<Id, String> = BTreeMap::new();
        for device in node.devices()?.into_iter().filter(|device| device.online) {
            if let Ok(id) = Id::parse(&device.id)
                && (allowed.is_empty() || allowed.contains(&id))
            {
                online.insert(id, device.name);
            }
        }
        workers.retain(|id, worker| {
            let keep = online.contains_key(id) && !worker.is_finished();
            if !keep {
                worker.abort();
            }
            keep
        });
        for (id, name) in online {
            if workers.contains_key(&id) {
                continue;
            }
            if let Ok(peer) = node.net.peer(id) {
                let following = peer::follow(folder.clone(), peer, id.into(), name, calls);
                workers.insert(id, tokio::spawn(following));
            }
        }
    }
}

fn check_no_overlapping_roots(roots: &[PathBuf]) -> Result<()> {
    for (i, a) in roots.iter().enumerate() {
        for b in roots.iter().skip(i + 1) {
            if a == b || a.starts_with(b) || b.starts_with(a) {
                return Err(
                    "Synced folders cannot be the same directory or nested inside each other."
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// Validate and create every configured sync directory up front so bad or
/// overlapping paths fail before `leynet up` binds sockets or announces readiness.
pub fn prepare(specs: &mut [SyncSpec]) -> Result<()> {
    let mut roots = Vec::with_capacity(specs.len());
    for spec in specs.iter_mut() {
        let root = init_sync_root(spec.dir())?;
        spec.dir = root.clone();
        roots.push(root);
    }
    check_no_overlapping_roots(&roots)
}

pub async fn run(node: Arc<Node>, mut specs: Vec<SyncSpec>, allowed: BTreeSet<Id>) -> Result<()> {
    if specs.is_empty() {
        std::future::pending::<()>().await;
        return Ok(());
    }

    // Re-validate in case `run` is invoked without calling `prepare` first.
    prepare(&mut specs)?;

    // Wait until this device knows its own network ID (same as `serve::Server::attend`).
    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break Id::parse(&snapshot.id)?.into();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let mut tasks = tokio::task::JoinSet::new();
    for spec in specs {
        let folder = Arc::new(blocking(move || Folder::open(&spec, own)).await?);
        eprintln!("Syncing {} ({}).", folder.name, folder.root.display());
        tasks.spawn(folder.clone().watch());
        tasks.spawn(wire::serve(node.clone(), folder.clone(), allowed.clone()));
        tasks.spawn(supervise(node.clone(), folder, allowed.clone()));
    }

    while let Some(res) = tasks.join_next().await {
        res.map_err(|_| Error::State)??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::entry::SyncEntry;
    use super::entry::tests::{A, device};
    use super::*;

    pub fn folder(root: &Path) -> Result<Arc<Folder>> {
        let spec = SyncSpec {
            name: "notes".into(),
            dir: root.to_owned(),
        };
        Ok(Arc::new(Folder::open(&spec, device(A))?))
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

    #[test]
    fn folders_inside_each_other_are_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        assert!(check_no_overlapping_roots(&[root.clone(), root.join("sub")]).is_err());
        assert!(check_no_overlapping_roots(&[root.clone(), root.clone()]).is_err());
        assert!(check_no_overlapping_roots(&[root.join("a"), root.join("ab")]).is_ok());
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
