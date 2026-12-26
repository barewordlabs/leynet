//! One writer owns a store for its whole lifetime. The identity stays with
//! the embedding application. Profiles are published before enrollment ACK.
use super::{PayloadStore, payloads};
use crate::{Error, PROFILE_BYTES, Profiles, Result, lock_profiles};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const MAX: usize = PROFILE_BYTES + 1024;

/// The backing store must atomically replace the whole record or fail.
/// Implementations may block and are only called on blocking threads.
pub trait Storage: Send + 'static {
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Return the same exclusive object store on every open, or use inline jobs.
    fn payloads(&mut self) -> Option<&mut dyn PayloadStore> {
        None
    }
    /// Opt in if an administrator can reopen this exact store after retirement.
    fn supports_succession(&self) -> bool {
        false
    }
    /// Opt in only if append_record extends the same exclusive record durably.
    fn incremental(&self) -> bool {
        false
    }
    fn append_record(&mut self, _data: &[u8]) -> Result<()> {
        Err(Error::Denied)
    }
    fn capacity(&self) -> usize {
        usize::MAX
    }
    fn commit(&mut self, data: &[u8]) -> Result<()>;
    /// A copy of the owner's directory beside the record, up to
    /// [`crate::DIRECTORY_BYTES`]. Losing it costs nothing but the ability to
    /// restart while the owner is away, which is what the default does.
    fn load_directory(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn save_directory(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    /// Whether the two methods above keep a copy across restarts. People see
    /// this in [`LeyNet::health`].
    fn keeps_directory(&self) -> bool {
        false
    }
}

/// Ephemeral sessions only. Drop loses all enrollment state.
#[derive(Default)]
pub struct MemoryStorage(
    Option<Zeroizing<Vec<u8>>>,
    std::collections::BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>,
);
impl PayloadStore for MemoryStorage {
    fn get(&mut self, id: [u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.1.get(&id).cloned().ok_or(Error::Configuration)
    }
    fn put(&mut self, id: [u8; 32], bytes: &[u8]) -> Result<()> {
        if bytes.len() > crate::STORE_BYTES {
            return Err(Error::Capacity);
        }
        self.1.insert(id, Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
    fn retain(&mut self, live: &payloads::References) -> Result<()> {
        self.1.retain(|id, _| live.contains(id));
        Ok(())
    }
}
impl Storage for MemoryStorage {
    fn payloads(&mut self) -> Option<&mut dyn PayloadStore> {
        Some(self)
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.0.clone())
    }
    fn commit(&mut self, data: &[u8]) -> Result<()> {
        self.0 = Some(Zeroizing::new(data.to_vec()));
        Ok(())
    }
}

/// A private application-owned directory, exclusively locked until shutdown.
pub struct FileStorage {
    directory: PathBuf,
    file: &'static str,
    _lock: File,
    #[cfg(unix)]
    dir_handle: File,
    append_file: Option<(File, u64)>,
}
impl FileStorage {
    /// A separate, exclusively locked directory for a broadcast sequencer.
    pub fn open_broadcast(directory: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self::open(directory)?;
        store.file = "broadcast.bin";
        Ok(store)
    }
    /// A private directory dedicated to a single GroupJob.
    pub fn open_publication(directory: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self::open(directory)?;
        store.file = "publication.json";
        Ok(store)
    }
    pub(crate) fn open_operations(directory: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self::open(directory)?;
        store.file = "operations.json";
        Ok(store)
    }
    pub(crate) fn open_job(directory: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self::open(directory)?;
        store.file = "job.json";
        Ok(store)
    }
    pub fn open(directory: impl AsRef<Path>) -> Result<Self> {
        let dir = directory.as_ref();
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(dir);
        if let Err(e) = created
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(Error::Configuration);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "others can open the storage folder. Allow only its owner to (mode 0700).",
                )));
            }
        }
        let directory = fs::canonicalize(dir)?;
        let lock = lock_profiles(&directory, true)?;
        #[cfg(unix)]
        let dir_handle = File::open(&directory)?;
        Ok(Self {
            directory,
            file: "network.json",
            _lock: lock,
            #[cfg(unix)]
            dir_handle,
            append_file: None,
        })
    }
}
const PREFIX: &str = "network.payload.";
impl PayloadStore for FileStorage {
    fn get(&mut self, id: [u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let path = self.directory.join(format!("{PREFIX}{}", hex::encode(id)));
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.len() > crate::STORE_BYTES as u64 + 4 {
            return Err(Error::Configuration);
        }
        let mut file = File::open(path)?;
        let mut magic = [0; 4];
        file.read_exact(&mut magic)?;
        if &magic != b"LNP1" {
            return Err(Error::Configuration);
        }
        let mut data = Zeroizing::new(Vec::new());
        file.take(crate::STORE_BYTES as u64 + 1)
            .read_to_end(&mut data)?;
        if data.len() > crate::STORE_BYTES {
            return Err(Error::Capacity);
        }
        Ok(data)
    }
    fn put(&mut self, id: [u8; 32], bytes: &[u8]) -> Result<()> {
        if bytes.len() > crate::STORE_BYTES {
            return Err(Error::Capacity);
        }
        let path = self.directory.join(format!("{PREFIX}{}", hex::encode(id)));
        if path.try_exists()? {
            if self.get(id)?.as_slice() != bytes {
                return Err(Error::Configuration);
            }
            return Ok(());
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
        tmp.write_all(b"LNP1")?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        self.dir_handle.sync_all()?;
        Ok(())
    }
    fn retain(&mut self, live: &payloads::References) -> Result<()> {
        use sha2::{Digest, Sha256};
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
                continue;
            };
            let mut id = [0; 32];
            if hex::decode_to_slice(suffix, &mut id).is_err()
                || suffix != hex::encode(id)
                || live.contains(&id)
            {
                continue;
            }
            if let Ok(data) = self.get(id)
                && Sha256::digest(&*data)[..] == id
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}
impl Storage for FileStorage {
    fn payloads(&mut self) -> Option<&mut dyn PayloadStore> {
        if self.file == "network.json" {
            Some(self)
        } else {
            None
        }
    }
    fn supports_succession(&self) -> bool {
        self.file == "network.json"
    }
    fn capacity(&self) -> usize {
        MAX
    }
    fn incremental(&self) -> bool {
        self.file == "broadcast.bin"
    }
    fn append_record(&mut self, data: &[u8]) -> Result<()> {
        if !self.incremental() {
            return Err(Error::Denied);
        }
        if self.append_file.is_none() {
            let path = self.directory.join(self.file);
            let meta = path.symlink_metadata()?;
            if !meta.is_file() {
                return Err(Error::Capacity);
            }
            let file = fs::OpenOptions::new().append(true).open(&path)?;
            self.append_file = Some((file, meta.len()));
        }
        let Some((file, size)) = self.append_file.as_mut() else {
            return Err(Error::State);
        };
        if size.saturating_add(data.len() as u64) > MAX as u64 {
            return Err(Error::Capacity);
        }
        if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
            self.append_file = None;
            return Err(e.into());
        }
        *size = size.saturating_add(data.len() as u64);
        Ok(())
    }
    fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let file = self.directory.join(self.file);
        match file.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_file() || m.len() > MAX as u64 => return Err(Error::Configuration),
            _ => {}
        }
        let mut bytes = Zeroizing::new(Vec::new());
        File::open(file)?
            .take(MAX as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX {
            return Err(Error::Capacity);
        }
        Ok(Some(bytes))
    }
    fn commit(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX {
            return Err(Error::Capacity);
        }
        // Replacing the file invalidates any cached append handle.
        self.append_file = None;
        self.publish(self.file, data)
    }
    fn load_directory(&mut self) -> Result<Option<Vec<u8>>> {
        let file = self.directory.join(DIRECTORY);
        match file.symlink_metadata() {
            Ok(m) if m.is_file() && m.len() <= crate::DIRECTORY_BYTES as u64 => {
                let mut bytes = Vec::new();
                File::open(file)?
                    .take(crate::DIRECTORY_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > crate::DIRECTORY_BYTES {
                    return Ok(None);
                }
                Ok(Some(bytes))
            }
            _ => Ok(None),
        }
    }
    fn keeps_directory(&self) -> bool {
        true
    }
    fn save_directory(&mut self, data: &[u8]) -> Result<()> {
        self.publish(DIRECTORY, data)
    }
}
const DIRECTORY: &str = "directory.bin";
impl FileStorage {
    fn publish(&self, file: &str, data: &[u8]) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
        tmp.write_all(data)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join(file))
            .map_err(|e| e.error)?;
        #[cfg(unix)]
        self.dir_handle.sync_all()?;
        Ok(())
    }
}

const FORMAT: u16 = 1;

// Empty fields are omitted. An unknown field or version never loads.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(default, skip_serializing_if = "super::recovery::Lifecycle::empty")]
    lifecycle: super::recovery::Lifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interests: Option<Vec<(String, String)>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    jobs: super::recovery::Entries,
    format_version: u16,
    namespace: String,
    root: String,
    local: bool,
    profiles: Profiles,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cards: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    devices: Vec<(String, String, bool)>,
}

pub(super) const MAX_REVOKED: usize = 4096;
pub(super) struct Store {
    pub(super) logical_bytes: usize,
    pub(super) references: Option<payloads::References>,
    pub(super) lifecycle: super::recovery::Lifecycle,
    pub(super) poisoned: bool,
    pub(super) interests: Option<std::sync::Arc<crate::Interests>>,
    pub(super) jobs: super::recovery::Entries,
    pub(super) devices: std::collections::BTreeMap<crate::identity::Id, (String, bool)>,
    pub(super) revoked: std::collections::BTreeSet<crate::identity::Id>,
    pub(super) pending: Vec<crate::identity::Id>,
    pub(super) namespace: String,
    pub(super) local: bool,
    pub(super) root: String,
    pub(super) slots: Option<std::sync::Arc<crate::profiles::Root>>,
    pub(super) storage: Option<Box<dyn Storage>>,
}

impl Store {
    pub(super) fn restore(&mut self) -> Result<Profiles> {
        let Some(bytes) = self.storage.as_mut().ok_or(Error::State)?.load()? else {
            return Ok(Profiles::personal(vec![]));
        };
        if bytes.len() > MAX {
            return Err(Error::Capacity);
        }
        let mut record: Record =
            serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        if record.format_version != FORMAT
            || record.namespace != self.namespace
            || record.root != self.root
            || record
                .profiles
                .group()
                .is_none_or(|g| g.meeting.is_empty() || record.local && !g.owner)
        {
            return Err(Error::Configuration);
        }
        if record.cards != self.cards(&record.profiles)? {
            return Err(Error::Configuration);
        }
        if record.revoked.len() > MAX_REVOKED
            || !record.revoked.is_empty() && !record.profiles.group().is_some_and(|g| g.owner)
        {
            return Err(Error::Configuration);
        }
        if record.pending.len() > record.profiles.peers().len() {
            return Err(Error::Configuration);
        }
        // Parse every card once even when a large restore contains thousands
        // of pending enrollments and historical revocations.
        let mut active: BTreeSet<_> = record
            .profiles
            .peers()
            .iter()
            .filter_map(crate::mesh::contact_id)
            .collect();
        if record.devices.len() > active.len()
            || !record.devices.is_empty() && !record.profiles.group().is_some_and(|g| g.owner)
        {
            return Err(Error::Configuration);
        }
        for (device, account, delegate) in record.devices {
            let id = crate::identity::Id::parse(&device)?;
            if !active.contains(&id)
                || !super::trust::valid_account(&account)
                || self.devices.insert(id, (account, delegate)).is_some()
            {
                return Err(Error::Configuration);
            }
        }
        for text in record.revoked {
            let id = crate::identity::Id::parse(&text)?;
            if !self.revoked.insert(id) || active.contains(&id) {
                return Err(Error::Configuration);
            }
        }
        for text in record.pending {
            let id = crate::identity::Id::parse(&text)?;
            if !active.remove(&id) {
                return Err(Error::Configuration);
            }
            self.pending.push(id);
        }
        if let Some(pairs) = record.interests {
            if !record.profiles.group().is_some_and(|g| g.owner) {
                return Err(Error::Configuration);
            }
            let mut graph = crate::Interests::default();
            for (a, b) in pairs {
                let (a, b) = (
                    crate::identity::Id::parse(&a)?,
                    crate::identity::Id::parse(&b)?,
                );
                if a >= b || graph.contains(a, b) {
                    return Err(Error::Configuration);
                }
                graph.connect(a, b)?;
            }
            if self.interests.as_ref().is_some_and(|g| **g != graph) {
                return Err(Error::Configuration);
            }
            self.interests = Some(std::sync::Arc::new(graph));
        }
        payloads::restore(
            &mut record.jobs,
            self.storage.as_deref_mut().ok_or(Error::State)?,
            MAX - bytes.len(),
        )?;
        super::recovery::validate(&record.jobs)?;
        self.logical_bytes = bytes.len()
            + record
                .jobs
                .values()
                .filter(|e| e.payload.is_some())
                .map(|e| e.data.len())
                .sum::<usize>();
        self.jobs = record.jobs;
        self.lifecycle = record.lifecycle;
        if self.lifecycle.successor.is_some() {
            return Err(Error::Denied);
        }
        for (id, card) in &self.lifecycle.retired {
            if crate::identity::card_id(card) != Some(crate::identity::Id::parse(id)?) {
                return Err(Error::Configuration);
            }
        }
        self.lifecycle.validate(&self.jobs)?;
        self.local = record.local;
        Ok(record.profiles)
    }
    fn cards(&self, profiles: &Profiles) -> Result<Vec<String>> {
        match &self.slots {
            Some(root) => profiles.cards(root),
            None => Ok(vec![]),
        }
    }
    pub(super) fn save(&mut self, profiles: &Profiles) -> Result<()> {
        self.commit(profiles, self.pending.clone())
    }
    pub(super) fn withdraw_services(
        &mut self,
        profiles: &Profiles,
        id: crate::identity::Id,
    ) -> Result<()> {
        let mut jobs = self.jobs.clone();
        let mut blocked = self.lifecycle.blocked.clone();
        let removed = BTreeSet::from([id]);
        for (key, entry) in &mut jobs {
            if entry.apply_revocations(&removed)? {
                blocked.insert(key.clone());
            }
        }
        std::mem::swap(&mut self.jobs, &mut jobs);
        std::mem::swap(&mut self.lifecycle.blocked, &mut blocked);
        let binding = self
            .devices
            .get_mut(&id)
            .map(|(_, delegate)| std::mem::take(delegate));
        let result = self.save(profiles);
        if result.is_err() {
            self.jobs = jobs;
            self.lifecycle.blocked = blocked;
            if let (Some(old), Some((_, delegate))) = (binding, self.devices.get_mut(&id)) {
                *delegate = old;
            }
        }
        result
    }
    /// Whether one more device can be blocked. Ask before the roster changes: a
    /// removal that cannot be saved stops the network.
    pub(super) fn check_block(&self) -> Result<()> {
        if self.revoked.len() >= MAX_REVOKED {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    pub(super) fn retire(
        &mut self,
        profiles: &Profiles,
        old: crate::identity::Id,
        card: String,
        new: Option<crate::identity::Id>,
        deny_reentry: bool,
    ) -> Result<()> {
        if deny_reentry {
            self.check_block()?;
        }
        if self.revoked.contains(&old) || crate::identity::card_id(&card) != Some(old) {
            return Err(Error::Denied);
        }
        let mut jobs = self.jobs.clone();
        let mut lifecycle = self.lifecycle.clone();
        lifecycle.retire(old, card, &jobs);
        let removed = BTreeSet::from([old]);
        for (key, entry) in &mut jobs {
            if entry.apply_revocations(&removed)? {
                lifecycle.blocked.insert(key.clone());
            }
        }
        let mut interests = None;
        if let Some(previous) = &self.interests {
            let mut graph = crate::Interests::default();
            for (a, b) in previous.pairs() {
                if a != old && b != old {
                    graph.connect(a, b)?;
                } else if let Some(id) = new {
                    let other = if a == old { b } else { a };
                    if id != other {
                        graph.connect(id, other)?;
                    }
                }
            }
            interests = Some(std::sync::Arc::new(graph));
        }
        if deny_reentry {
            self.revoked.insert(old);
        }
        std::mem::swap(&mut self.lifecycle, &mut lifecycle);
        std::mem::swap(&mut self.jobs, &mut jobs);
        std::mem::swap(&mut self.interests, &mut interests);
        let old_device = self.devices.remove(&old);
        if let (Some(id), Some(binding)) = (new, old_device.as_ref()) {
            self.devices.insert(id, binding.clone());
        }
        let result = match new {
            Some(id) => self.stage(profiles, id),
            None => self.save(profiles),
        };
        if result.is_err() {
            self.revoked.remove(&old);
            self.jobs = jobs;
            self.lifecycle = lifecycle;
            self.interests = interests;
            if let Some(id) = new {
                self.devices.remove(&id);
            }
            if let Some(binding) = old_device {
                self.devices.insert(old, binding);
            }
        }
        result
    }
    pub(super) fn allow(&mut self, profiles: &Profiles, id: crate::identity::Id) -> Result<()> {
        if !self.revoked.remove(&id) {
            return Err(Error::Denied);
        }
        let result = self.save(profiles);
        if result.is_err() {
            self.revoked.insert(id);
        }
        result
    }
    pub(super) fn stage(&mut self, profiles: &Profiles, id: crate::identity::Id) -> Result<()> {
        let mut pending = self.pending.clone();
        if !pending.contains(&id) {
            pending.push(id);
        }
        self.commit(profiles, pending)
    }
    pub(super) fn confirm(&mut self, profiles: &Profiles, id: crate::identity::Id) -> Result<()> {
        let mut pending = self.pending.clone();
        pending.retain(|peer| *peer != id);
        self.commit(profiles, pending)
    }
    fn commit(&mut self, profiles: &Profiles, mut pending: Vec<crate::identity::Id>) -> Result<()> {
        if self.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        if !self.revoked.is_empty() || !pending.is_empty() {
            let active: BTreeSet<_> = profiles
                .peers()
                .iter()
                .filter_map(crate::mesh::contact_id)
                .collect();
            if !active.is_disjoint(&self.revoked) {
                return Err(Error::Denied);
            }
            pending.retain(|id| active.contains(id));
        }
        let mut devices = self.devices.clone();
        if !devices.is_empty() {
            let active: BTreeSet<_> = profiles
                .peers()
                .iter()
                .filter_map(crate::mesh::contact_id)
                .collect();
            devices.retain(|id, _| active.contains(id));
        }
        if self.interests.is_some() && !profiles.group().is_some_and(|g| g.owner) {
            return Err(Error::Denied);
        }
        let storage = self.storage.as_deref_mut().ok_or(Error::State)?;
        let manifest = payloads::Manifest::prepare(&mut self.jobs, storage)
            .inspect_err(|_| self.references = None)?;
        let record = Record {
            interests: self
                .interests
                .as_ref()
                .map(|g| g.pairs().map(|(a, b)| (a.text(), b.text())).collect()),
            devices: devices
                .iter()
                .map(|(id, (name, delegate))| (id.text(), name.clone(), *delegate))
                .collect(),
            cards: self.cards(profiles)?,
            revoked: self.revoked.iter().map(|id| id.text()).collect(),
            jobs: manifest.jobs,
            lifecycle: self.lifecycle.clone(),
            format_version: FORMAT,
            pending: pending.iter().map(|id| id.text()).collect(),
            namespace: self.namespace.clone(),
            root: self.root.clone(),
            local: self.local,
            profiles: profiles.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| Error::Configuration)?);
        let storage = self.storage.as_mut().ok_or(Error::State)?;
        if bytes.len() + manifest.external > MAX || bytes.len() > storage.capacity() {
            self.references = None;
            return Err(Error::Capacity);
        }
        // Publish objects only after the complete replacement has passed
        // capacity checks. Never collect on an ambiguous commit.
        for (key, id, data) in manifest.staged {
            storage
                .payloads()
                .ok_or(Error::Configuration)?
                .put(id, &data)
                .inspect_err(|_| self.references = None)?;
            self.jobs.get_mut(&key).ok_or(Error::State)?.payload = Some(id);
        }
        if let Err(e) = storage.commit(&bytes) {
            self.poisoned = true;
            return Err(e);
        }
        if self.references.as_ref() != Some(&manifest.live)
            && let Some(blobs) = storage.payloads()
        {
            // Reclamation is post-commit. Retry a failed sweep on the next save.
            self.references = blobs.retain(&manifest.live).ok().map(|()| manifest.live);
        }
        self.devices = devices;
        self.logical_bytes = bytes.len() + manifest.external;
        self.pending = pending;
        Ok(())
    }
}

// Administrator-controlled, offline ownership succession. The retired record
// is the durable handoff. It contains no private key and remains fenced if
// the destination crashes, fails validation, or has to repeat the import.
use super::{LeyNet, NetworkEvent, Options, State};
use crate::identity::{Id, card_id, parse_contact_card};
use std::sync::{Arc, atomic::Ordering};

impl State {
    fn quiescent(&mut self, retiring: bool) -> Result<()> {
        self.broadcasts.retain(|_, v| v.strong_count() != 0);
        if !self.broadcasts.is_empty()
            || self.host.is_inviting()
            || !self.store.pending.is_empty()
            || (retiring
                && self
                    .store
                    .jobs
                    .values()
                    .any(|e| !matches!(e.terminal(), Ok(true))))
            || !self.busy.is_empty()
            || self.store.poisoned
            || self.carrier.is_some()
            || self.store.storage.is_none()
        {
            return Err(Error::State);
        }
        Ok(())
    }
}

impl LeyNet {
    /// Public card of the selected workspace identity, including hardware slots.
    pub fn contact_card(&self) -> Result<String> {
        Ok(self.lock()?.host.key_handle()?.contact())
    }

    /// Fence this profile permanently for a confirmed full-access successor.
    /// Retain its store for assume_ownership. Drain work and close topics first.
    pub async fn retire_owner(&self, successor: Id) -> Result<()> {
        let rt = self.runtime.clone();
        let (station, store) = self
            .update(move |s| {
                s.quiescent(true)?;
                let profiles = s.host.profiles();
                if !profiles.group().is_some_and(|g| g.owner)
                    || !s
                        .store
                        .storage
                        .as_ref()
                        .is_some_and(|store| store.supports_succession())
                    || s.store.revoked.len() >= MAX_REVOKED
                {
                    return Err(Error::Denied);
                }
                let target = profiles
                    .peers()
                    .iter()
                    .find(|c| {
                        c.access == crate::mesh::Access::Full
                            && crate::mesh::contact_id(c) == Some(successor)
                    })
                    .ok_or(Error::Denied)?;
                let previous = s.host.key_handle()?;
                if !rt.policy.approve_replacement(
                    previous.id,
                    &parse_contact_card(&target.card)?,
                    target.access,
                ) {
                    return Err(Error::Denied);
                }
                let old = s.store.compact(&s.busy, None)?;
                if !s.store.jobs.is_empty() {
                    old.restore(&mut s.store);
                    return Err(Error::State);
                }
                s.store.lifecycle.successor = Some((previous.contact(), target.card.clone()));
                if let Err(e) = s.store.save(profiles) {
                    old.restore(&mut s.store);
                    s.store.lifecycle.successor = None;
                    // An ambiguous commit must not leave an active second owner.
                    if s.store.poisoned || !matches!(e, Error::Capacity) {
                        s.store.poisoned = true;
                        s.resigned = true;
                        s.host.stop();
                        return Err(Error::DeliveryUncertain);
                    }
                    return Err(e);
                }
                rt.epoch.fetch_add(1, Ordering::Release);
                s.closed = true;
                s.host.stop();
                rt.signal(NetworkEvent::Shutdown);
                Ok((s.station.take(), s.store.storage.take()))
            })
            .await?;
        Self::finish_shutdown(station, store).await
    }

    /// Import a retired owner's authoritative store over a trusted admin
    /// channel. Never use a profile supplied by an untrusted peer.
    pub async fn assume_ownership(&self, mut source: impl Storage) -> Result<()> {
        let record = super::blocking(move || {
            let data = source.load()?.ok_or(Error::State)?;
            if data.len() > MAX {
                return Err(Error::Capacity);
            }
            serde_json::from_slice::<Record>(&data).map_err(|_| Error::Configuration)
        })
        .await?;
        self.install_owner(Some(record), None).await
    }

    /// Approve a new owner after independently verifying its full card.
    pub async fn follow_owner(&self, previous: Id, verified_card: &str) -> Result<()> {
        self.install_owner(None, Some((previous, verified_card.to_owned())))
            .await
    }

    async fn install_owner(
        &self,
        source: Option<Record>,
        follow: Option<(Id, String)>,
    ) -> Result<()> {
        let rt = self.runtime.clone();
        self.update(move |s| {
            s.quiescent(false)?;
            let profiles = s.host.profiles();
            let group = profiles.group().filter(|g| !g.owner).ok_or(Error::Denied)?;
            let mut contact = profiles.peers().first().ok_or(Error::Denied)?.clone();
            let previous_card = contact.card.clone();
            let previous = crate::mesh::contact_id(&contact).ok_or(Error::Denied)?;
            let key = s.host.key_handle()?;
            let mut devices = Default::default();
            let mut revoked = BTreeSet::new();
            let mut graph = None;
            let mut station = None;
            let owner = source.is_some();
            let peers = if let Some(mut r) = source {
                if !s
                    .store
                    .storage
                    .as_ref()
                    .is_some_and(|store| store.supports_succession())
                    || r.format_version != FORMAT
                    || r.namespace != s.store.namespace
                    || !r
                        .profiles
                        .group()
                        .is_some_and(|g| g.owner && g.meeting == group.meeting)
                    || !r.pending.is_empty()
                    || !r.jobs.is_empty()
                    || r.lifecycle.successor.take() != Some((contact.card.clone(), key.contact()))
                    || r.revoked.len() >= MAX_REVOKED
                    || !r
                        .profiles
                        .peers()
                        .iter()
                        .any(|c| c.card == key.contact() && c.access == crate::mesh::Access::Full)
                {
                    return Err(Error::Denied);
                }
                let mut active = BTreeSet::new();
                let mut peers = vec![];
                for c in r.profiles.peers() {
                    let id = crate::mesh::contact_id(c).ok_or(Error::Configuration)?;
                    if !active.insert(id) || id == previous {
                        return Err(Error::Denied);
                    }
                    if id != key.id {
                        if !rt.policy.approve(&parse_contact_card(&c.card)?, c.access) {
                            return Err(Error::Denied);
                        }
                        peers.push(c.clone());
                    }
                }
                revoked.insert(previous);
                for id in r.revoked {
                    let id = Id::parse(&id)?;
                    if active.contains(&id) || !revoked.insert(id) {
                        return Err(Error::Denied);
                    }
                }
                let mut bindings = std::collections::BTreeMap::new();
                for (id, account, delegate) in r.devices {
                    let id = Id::parse(&id)?;
                    if !active.contains(&id)
                        || !super::trust::valid_account(&account)
                        || bindings.insert(id, (account, delegate)).is_some()
                    {
                        return Err(Error::Configuration);
                    }
                }
                bindings.remove(&key.id);
                devices = bindings;
                if let Some(edges) = r.interests {
                    let mut next = crate::Interests::default();
                    for (a, b) in edges {
                        let (a, b) = (Id::parse(&a)?, Id::parse(&b)?);
                        if a >= b || next.contains(a, b) {
                            return Err(Error::Configuration);
                        }
                        if ![a, b].iter().any(|&id| id == key.id || id == previous) {
                            next.connect(a, b)?;
                        }
                    }
                    graph = Some(Arc::new(next));
                }
                if r.local {
                    let addr: std::net::SocketAddr =
                        group.meeting.parse().map_err(|_| Error::Configuration)?;
                    if !addr.ip().is_loopback() || s.host.config().network.is_some() {
                        return Err(Error::Denied);
                    }
                    station = Some(crate::meeting::Server::bind(addr)?);
                }
                peers
            } else {
                let (old, card) = follow.ok_or(Error::Denied)?;
                let id = card_id(&card).ok_or(Error::Configuration)?;
                if old != previous
                    || id == old
                    || id == key.id
                    || !rt.policy.approve_replacement(
                        old,
                        &parse_contact_card(&card)?,
                        contact.access,
                    )
                {
                    return Err(Error::Denied);
                }
                contact.card = card;
                vec![contact]
            };
            // Freeze the old pins in the same commit as the new authority.
            // Only dormant jobs pass quiescent. Uncertainty survives retirement.
            let mut jobs = s.store.jobs.clone();
            let mut lifecycle = s.store.lifecycle.clone();
            lifecycle.retire(previous, previous_card, &jobs);
            let mut withdrawn = revoked.clone();
            withdrawn.insert(previous);
            for (key, entry) in &mut jobs {
                if entry.apply_revocations(&withdrawn)? {
                    lifecycle.blocked.insert(key.clone());
                }
            }
            let mut local = station.is_some();
            let mut graph_next = graph.clone();
            s.host.change_role(owner, peers, graph, |profiles| {
                let store = &mut s.store;
                std::mem::swap(&mut store.jobs, &mut jobs);
                std::mem::swap(&mut store.lifecycle, &mut lifecycle);
                std::mem::swap(&mut store.devices, &mut devices);
                std::mem::swap(&mut store.revoked, &mut revoked);
                std::mem::swap(&mut store.interests, &mut graph_next);
                std::mem::swap(&mut store.local, &mut local);
                if let Err(e) = store.save(profiles) {
                    store.lifecycle = lifecycle;
                    store.jobs = jobs;
                    store.devices = devices;
                    store.revoked = revoked;
                    store.interests = graph_next;
                    store.local = local;
                    return Err(e);
                }
                Ok(())
            })?;
            s.station = station;
            rt.epoch.fetch_add(1, Ordering::Release);
            rt.signal(NetworkEvent::Forgotten {
                peer: previous.text(),
            });
            if !rt.suspended.load(Ordering::Acquire) {
                s.host.start(Options::default())?;
            }
            Ok(())
        })
        .await
    }
}
