//! Single-sequencer atomic broadcast. One durable commit makes a publication
//! readable by the entire fixed cohort. Cursors belong to authenticated peers.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_BODY: usize = 60 * 1024;
const ROWS: usize = 256;
const BYTES: usize = 4 * 1024 * 1024;
// A bare checkpoint, or a checkpoint followed by appended journal frames.
const CHECKPOINT: &[u8; 4] = b"LNO1";
const JOURNAL: &[u8; 4] = b"LNW1";
const APPEND: u8 = 1;
const READ: u8 = 2;
const ACK: u8 = 3;
const PREVIOUS: u8 = 4;
const HISTORY: u8 = 5;
const MAX_DEPTH: usize = 32;
pub const DEFAULT_RECEIPT_DEPTH: usize = 8;

#[derive(Default, Clone)]
struct Cursor {
    ack: u64,
    sequence: u64,
    position: u64,
    digest: [u8; 32],
}

/// Process in position order. Acknowledge only after saving the result.
#[derive(PartialEq, Eq)]
pub struct Publication {
    pub position: u64,
    pub author: Id,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

pub(super) struct Log {
    scope: [u8; 32],
    high: u64,
    readers: BTreeMap<Id, Cursor>,
    rows: VecDeque<Publication>,
    bytes: usize,
    store: Box<dyn Storage>,
    poisoned: bool,
    journal: Journal,
    removed: BTreeSet<Id>,
    previous: Vec<BTreeMap<Id, Cursor>>,
    changed: tokio::sync::watch::Sender<()>,
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (part, rest) = input.split_first_chunk::<N>().ok_or(Error::Packet)?;
    *input = rest;
    Ok(*part)
}

impl Publication {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.position.to_be_bytes());
        out.extend(self.author.as_bytes());
        out.extend(self.sequence.to_be_bytes());
        out.extend((self.payload.len() as u32).to_be_bytes());
        out.extend(&self.payload);
    }
    fn decode(input: &mut &[u8]) -> Result<Self> {
        let position = u64::from_be_bytes(take(input)?);
        let author = Id::from_bytes(take(input)?);
        let sequence = u64::from_be_bytes(take(input)?);
        let len = u32::from_be_bytes(take(input)?) as usize;
        if position == 0 || sequence == 0 || len > MAX_BODY || len > input.len() {
            return Err(Error::Packet);
        }
        let (body, rest) = input.split_at(len);
        *input = rest;
        Ok(Self {
            position,
            author,
            sequence,
            payload: body.to_vec(),
        })
    }
}

#[derive(Default)]
struct Journal {
    chain: Option<[u8; 32]>,
    size: usize,
    replay: bool,
}
const ROLLOVER: usize = 8 * 1024 * 1024;
impl Log {
    pub(super) fn resources(&self, name: &str, rows: &mut Vec<ResourceUse>) -> Result<()> {
        let mut add = |kind, peer, used, limit| {
            rows.push(ResourceUse::new(
                kind,
                peer,
                Some(name.to_owned()),
                used,
                limit,
                "Check reader lag. Acknowledge only after applying a row.",
            ))
        };
        add(ResourceKind::TopicRows, None, self.rows.len(), ROWS);
        add(ResourceKind::TopicBytes, None, self.bytes, BYTES);
        for (id, c) in &self.readers {
            if !self.removed.contains(id) {
                add(
                    ResourceKind::ReaderLag,
                    Some(id.text()),
                    usize::try_from(self.high.checked_sub(c.ack).ok_or(Error::State)?)
                        .map_err(|_| Error::State)?,
                    ROWS,
                );
            }
        }
        Ok(())
    }
    fn change(&mut self, id: Id, request: &[u8]) -> Result<()> {
        if self.journal.replay {
            return Ok(());
        }
        if self.journal.size + request.len() + 44 > ROLLOVER.min(self.store.capacity()) {
            return self.persist();
        }
        let Some(chain) = self.journal.chain else {
            return self.persist();
        };
        let mut frame = Zeroizing::new(Vec::with_capacity(44 + request.len()));
        frame.extend((request.len() as u32).to_be_bytes());
        frame.extend(id.as_bytes());
        frame.extend(request);
        let digest: [u8; 32] = Sha256::new()
            .chain_update(chain)
            .chain_update(&*frame)
            .finalize()
            .into();
        frame.extend(digest);
        self.poisoned = true;
        self.store
            .append_record(&frame)
            .map_err(|_| Error::DeliveryUncertain)?;
        self.poisoned = false;
        self.journal.chain = Some(digest);
        self.journal.size += frame.len();
        Ok(())
    }
    // The digest covers the version, pins, writer receipts, cursors and rows.
    // Storage is trusted. This detects torn records, not malicious rollback.
    fn persist(&mut self) -> Result<()> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            self.bytes + 128 + self.readers.len() * 64 + self.rows.len() * 28,
        ));
        out.extend(CHECKPOINT);
        out.extend(self.scope);
        out.extend(self.high.to_be_bytes());
        out.extend((self.removed.len() as u16).to_be_bytes());
        for id in &self.removed {
            out.extend(id.as_bytes());
        }
        out.push(self.previous.len() as u8);
        for generation in &self.previous {
            out.extend((generation.len() as u16).to_be_bytes());
            for (id, c) in generation {
                out.extend(id.as_bytes());
                out.extend(c.sequence.to_be_bytes());
                out.extend(c.position.to_be_bytes());
                out.extend(c.digest);
            }
        }
        for (id, c) in &self.readers {
            out.extend(id.as_bytes());
            out.extend(c.ack.to_be_bytes());
            out.extend(c.sequence.to_be_bytes());
            out.extend(c.position.to_be_bytes());
            out.extend(c.digest);
        }
        for row in &self.rows {
            row.encode(&mut out);
        }
        let sum = Sha256::digest(&*out);
        out.extend(sum);
        if out.len() + usize::from(self.store.incremental()) * 8 > self.store.capacity() {
            return Err(Error::Capacity);
        }
        if self.store.incremental() {
            let mut frame = Zeroizing::new(JOURNAL.to_vec());
            frame.extend((out.len() as u32).to_be_bytes());
            frame.extend(&*out);
            out = frame;
            self.journal.chain = Some(sum.into());
            self.journal.size = out.len();
        }
        self.poisoned = true;
        self.store
            .commit(&out)
            .map_err(|_| Error::DeliveryUncertain)?;
        self.poisoned = false;
        Ok(())
    }

    fn floor(&self) -> Result<u64> {
        if self.readers.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(self
            .readers
            .iter()
            .filter(|(id, _)| !self.removed.contains(id))
            .map(|(_, c)| c.ack)
            .min()
            .unwrap_or(self.high))
    }
    fn compact(&mut self) -> Result<()> {
        let floor = self.floor()?;
        while self.rows.front().is_some_and(|r| r.position <= floor) {
            self.bytes -= self.rows.pop_front().ok_or(Error::State)?.payload.len();
        }
        Ok(())
    }
    // Withdrawal is durable. Never advance the removed reader's actual ACK.
    pub(super) fn evict(&mut self, id: Id) -> Result<()> {
        if self.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        if !self.readers.contains_key(&id) || !self.removed.insert(id) {
            return Ok(());
        }
        self.compact()?;
        let result = self.persist();
        if result.is_err() {
            self.poisoned = true;
        }
        self.changed.send_replace(());
        result
    }
    fn check(&self, scope: [u8; 32]) -> Result<()> {
        if self.poisoned {
            Err(Error::DeliveryUncertain)
        } else if self.scope != scope {
            Err(Error::Superseded)
        } else {
            Ok(())
        }
    }
    fn restore(&mut self, existing: bool) -> Result<()> {
        let Some(data) = self.store.load()? else {
            return if existing {
                Err(Error::Denied)
            } else {
                self.persist()
            };
        };
        if let Some(mut rest) = data.strip_prefix(JOURNAL) {
            if data.len() > ROLLOVER {
                return Err(Error::Capacity);
            }
            let n = u32::from_be_bytes(take(&mut rest)?) as usize;
            let (base, mut frames) = rest.split_at_checked(n).ok_or(Error::Packet)?;
            self.snapshot(base)?;
            let mut chain: [u8; 32] = base[n - 32..].try_into().map_err(|_| Error::Packet)?;
            self.journal.replay = true;
            let mut torn = false;
            while !frames.is_empty() {
                // A full disk or a power cut can end the file inside its last
                // record. No writer got a receipt for that one.
                let whole = frames.first_chunk::<4>().map(|n| u32::from_be_bytes(*n));
                torn = match whole {
                    Some(n) if n as usize > 9 + MAX_BODY => return Err(Error::Packet),
                    Some(n) => frames.len() < 44 + n as usize,
                    None => true,
                };
                if torn {
                    break;
                }
                let start = frames;
                let len = u32::from_be_bytes(take(&mut frames)?) as usize;
                let id = Id::from_bytes(take(&mut frames)?);
                let (command, tail) = frames.split_at_checked(len).ok_or(Error::Packet)?;
                frames = tail;
                let expected: [u8; 32] = take(&mut frames)?;
                chain = Sha256::new()
                    .chain_update(chain)
                    .chain_update(&start[..12 + len])
                    .finalize()
                    .into();
                if expected != chain || !matches!(command.first(), Some(&APPEND | &ACK)) {
                    return Err(Error::State);
                }
                self.execute(id, command)?;
            }
            self.journal = Journal {
                chain: self.store.incremental().then_some(chain),
                size: data.len(),
                replay: false,
            };
            if torn { self.persist() } else { Ok(()) }
        } else {
            // Written by a store without appends. The next write starts a journal.
            self.snapshot(&data)
        }
    }
    fn snapshot(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 79
            || data.len()
                > 79 + 2 * MAX_DEPTH
                    + self.readers.len() * (72 + 56 * MAX_DEPTH)
                    + ROWS * 28
                    + BYTES
        {
            return Err(Error::Packet);
        }
        let (mut input, sum) = data.split_at(data.len() - 32);
        if &Sha256::digest(input)[..] != sum {
            return Err(Error::State);
        }
        let magic = take::<4>(&mut input)?;
        if &magic != CHECKPOINT || take::<32>(&mut input)? != self.scope {
            return Err(Error::State);
        }
        self.high = u64::from_be_bytes(take(&mut input)?);
        let count = u16::from_be_bytes(take(&mut input)?) as usize;
        if count > self.readers.len() {
            return Err(Error::Packet);
        }
        for _ in 0..count {
            let id = Id::from_bytes(take(&mut input)?);
            if !self.readers.contains_key(&id) || !self.removed.insert(id) {
                return Err(Error::Packet);
            }
        }
        let [depth] = take(&mut input)?;
        if depth as usize > MAX_DEPTH {
            return Err(Error::Packet);
        }
        for _ in 0..depth {
            let mut generation = BTreeMap::new();
            let count = u16::from_be_bytes(take(&mut input)?) as usize;
            if count == 0 || count > self.readers.len() {
                return Err(Error::Packet);
            }
            for _ in 0..count {
                let id = Id::from_bytes(take(&mut input)?);
                let c = Cursor {
                    ack: 0,
                    sequence: u64::from_be_bytes(take(&mut input)?),
                    position: u64::from_be_bytes(take(&mut input)?),
                    digest: take(&mut input)?,
                };
                if !self.readers.contains_key(&id)
                    || c.sequence > c.position
                    || (c.sequence == 0 && (c.position != 0 || c.digest != [0; 32]))
                    || self
                        .previous
                        .last()
                        .is_some_and(|newer| !newer.contains_key(&id))
                    || generation.insert(id, c).is_some()
                {
                    return Err(Error::Packet);
                }
            }
            self.previous.push(generation);
        }
        for (id, c) in &mut self.readers {
            if take::<8>(&mut input)? != *id.as_bytes() {
                return Err(Error::State);
            }
            c.ack = u64::from_be_bytes(take(&mut input)?);
            c.sequence = u64::from_be_bytes(take(&mut input)?);
            c.position = u64::from_be_bytes(take(&mut input)?);
            c.digest = take(&mut input)?;
            if c.ack > self.high
                || c.position > self.high
                || c.sequence > c.position
                || (c.sequence == 0 && (c.position != 0 || c.digest != [0; 32]))
            {
                return Err(Error::State);
            }
        }
        let floor = self.floor()?;
        if self.high - floor > ROWS as u64
            || self
                .readers
                .values()
                .try_fold(0u64, |n, c| n.checked_add(c.sequence))
                != Some(self.high)
        {
            return Err(Error::State);
        }
        for i in 0..self.high - floor {
            let row = Publication::decode(&mut input)?;
            self.bytes += row.payload.len();
            if self.bytes > BYTES || row.position != floor + i + 1 {
                return Err(Error::State);
            }
            self.rows.push_back(row);
        }
        let mut receipts = BTreeMap::new();
        for row in self.rows.iter().rev() {
            let c = self.readers.get(&row.author).ok_or(Error::State)?;
            let expected = receipts.entry(row.author).or_insert(c.sequence);
            if row.sequence != *expected
                || (row.sequence == c.sequence
                    && (row.position != c.position || Sha256::digest(&row.payload)[..] != c.digest))
            {
                return Err(Error::State);
            }
            *expected -= 1;
        }
        if !input.is_empty()
            || self
                .readers
                .iter()
                .any(|(id, c)| c.position > floor && !receipts.contains_key(id))
        {
            return Err(Error::State);
        }
        Ok(())
    }
    fn execute(&mut self, id: Id, mut input: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(Error::DeliveryUncertain);
        }
        if self.removed.contains(&id) {
            return Err(Error::Denied);
        }
        let request = input;
        let [op] = take(&mut input)?;
        let n = u64::from_be_bytes(take(&mut input)?);
        let overhead = 79
            + self
                .previous
                .iter()
                .map(|g| 2 + 56 * g.len())
                .sum::<usize>()
            + self.readers.len() * 64
            + self.rows.len() * 28
            // Reserve room to retire every reader, even when the log is full.
            + 8 * self.readers.len()
            + 8 * usize::from(self.store.incremental());
        let c = self.readers.get_mut(&id).ok_or(Error::Denied)?;
        let mut reply = vec![0];
        match op {
            PREVIOUS | HISTORY
                if input.is_empty() && ((op == PREVIOUS && n == 0) || (op == HISTORY && n > 0)) =>
            {
                let index = usize::try_from(n).map_err(|_| Error::DeliveryUncertain)?;
                let old = self
                    .previous
                    .get(index)
                    .and_then(|g| g.get(&id))
                    .ok_or(Error::DeliveryUncertain)?;
                reply.extend(old.sequence.to_be_bytes());
                reply.extend(old.position.to_be_bytes());
                reply.extend(old.digest);
            }
            APPEND if n != 0 && input.len() <= MAX_BODY => {
                let digest: [u8; 32] = Sha256::digest(input).into();
                if c.sequence == n && digest == c.digest {
                    reply.extend(c.position.to_be_bytes());
                    return Ok(reply);
                }
                if c.sequence.checked_add(1) != Some(n) {
                    return Err(Error::Denied);
                }
                if self.rows.len() >= ROWS
                    || self.bytes + input.len() > BYTES
                    || overhead + 28 + self.bytes + input.len() > self.store.capacity()
                {
                    return Err(Error::Capacity);
                }
                self.high = self.high.checked_add(1).ok_or(Error::Capacity)?;
                c.sequence = n;
                c.position = self.high;
                c.digest = digest;
                self.bytes += input.len();
                self.rows.push_back(Publication {
                    position: self.high,
                    author: id,
                    sequence: n,
                    payload: input.to_vec(),
                });
                if self.change(id, request).is_err() {
                    self.poisoned = true;
                    return Err(Error::DeliveryUncertain);
                }
                reply.extend(self.high.to_be_bytes());
            }
            READ if n == 0 && input.is_empty() => {
                if let Some(row) = self.rows.iter().find(|r| r.position > c.ack) {
                    row.encode(&mut reply);
                }
            }
            ACK if n != 0 && input.is_empty() => {
                if n == c.ack {
                    return Ok(reply);
                }
                if c.ack.checked_add(1) != Some(n) || n > self.high {
                    return Err(Error::Denied);
                }
                c.ack = n;
                self.compact()?;
                if self.change(id, request).is_err() {
                    self.poisoned = true;
                    return Err(Error::DeliveryUncertain);
                }
            }
            _ => return Err(Error::Packet),
        }
        Ok(reply)
    }
}

fn epoch_service(name: &str, epoch: u64) -> Result<String> {
    if epoch == 0 {
        return service(name);
    }
    if name.len() > 80 {
        return Err(Error::Configuration);
    }
    service(name)?;
    Ok(format!("leynet.broadcast.v2.{epoch}.{name}"))
}
fn service(name: &str) -> Result<String> {
    if !(1..=96).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Configuration);
    }
    Ok(format!("leynet.broadcast.v1.{name}"))
}

type Pins = BTreeMap<Id, (String, String, String)>;

/// Run one serve future per participant. Keep one authoritative store per topic.
#[derive(Clone)]
pub struct Broadcast {
    scope: [u8; 32],
    network: LeyNet,
    service: String,
    name: String,
    epoch: u64,
    pins: Arc<Pins>,
    log: Arc<Mutex<Log>>,
}

impl LeyNet {
    fn topic_members(
        &self,
        ids: impl IntoIterator<Item = Id>,
        restore: bool,
    ) -> Result<(Pins, BTreeSet<Id>)> {
        let state = self.lock()?;
        let mut pins = Pins::new();
        let mut retired = BTreeSet::new();
        let local = state.host.key_handle()?.contact();
        let contacts: BTreeMap<_, _> = state
            .host
            .profiles()
            .peers()
            .iter()
            .filter_map(|c| crate::mesh::contact_id(c).map(|id| (id, c)))
            .collect();
        for id in ids {
            if pins.len() >= self.resource_budget().channels {
                return Err(Error::Capacity);
            }
            let card = match contacts.get(&id) {
                Some(c) if c.access.service() && !state.store.pending.contains(&id) => {
                    c.card.clone()
                }
                Some(c) if restore && !c.access.service() => {
                    retired.insert(id);
                    c.card.clone()
                }
                Some(_) => return Err(Error::Denied),
                None if restore => {
                    let card = state
                        .store
                        .lifecycle
                        .retired
                        .get(&id.text())
                        .ok_or(Error::NoRoute)?;
                    retired.insert(id);
                    card.clone()
                }
                None => return Err(Error::NoRoute),
            };
            if pins
                .insert(id, (state.store.namespace.clone(), local.clone(), card))
                .is_some()
            {
                return Err(Error::Configuration);
            }
        }
        if pins.is_empty() {
            return Err(Error::Configuration);
        }
        Ok((pins, retired))
    }

    /// Open or resume a fixed cohort using an exclusive durable store.
    pub async fn broadcast(
        &self,
        name: &str,
        ids: impl IntoIterator<Item = Id>,
        store: impl Storage,
    ) -> Result<Broadcast> {
        self.broadcast_at(name, 0, ids, store).await
    }
    pub async fn broadcast_at(
        &self,
        name: &str,
        epoch: u64,
        ids: impl IntoIterator<Item = Id>,
        store: impl Storage,
    ) -> Result<Broadcast> {
        let service = epoch_service(name, epoch)?;
        let (pins, retired) = self.topic_members(ids, true)?;
        let scope = scope_hash(&service, &pins)?;
        let readers = pins.keys().map(|id| (*id, Cursor::default())).collect();
        let log = Arc::new(Mutex::new(Log {
            scope,
            high: 0,
            readers,
            rows: VecDeque::new(),
            bytes: 0,
            store: Box::new(store),
            poisoned: false,
            journal: Default::default(),
            removed: BTreeSet::new(),
            previous: Vec::new(),
            changed: tokio::sync::watch::channel(()).0,
        }));
        {
            let mut s = self.lock()?;
            s.broadcasts.retain(|_, v| v.strong_count() != 0);
            if s.broadcasts.contains_key(name) {
                return Err(Error::State);
            }
            if s.broadcasts.len() >= self.resource_budget().channels {
                return Err(Error::Capacity);
            }
            s.broadcasts.insert(name.to_owned(), Arc::downgrade(&log));
        }
        let init = log.clone();
        blocking(move || {
            let mut log = init.lock().map_err(|_| Error::State)?;
            log.restore(!retired.is_empty())?;
            if log.previous.len() as u64 > epoch {
                return Err(Error::Configuration);
            }
            for id in retired {
                log.evict(id)?;
            }
            Ok(())
        })
        .await?;
        Ok(Broadcast {
            scope,
            network: self.clone(),
            service,
            name: name.to_owned(),
            epoch,
            pins: Arc::new(pins),
            log,
        })
    }
}

fn scope_hash(service: &str, pins: &BTreeMap<Id, (String, String, String)>) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update((service.len() as u16).to_be_bytes());
    hash.update(service.as_bytes());
    for (id, pin) in pins {
        hash.update(id.as_bytes());
        hash.update(serde_json::to_vec(pin).map_err(|_| Error::State)?);
    }
    Ok(hash.finalize().into())
}

impl Broadcast {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Advance a drained topic. Prefer advance when retaining the old handle on failure.
    pub async fn next_epoch(self, ids: impl IntoIterator<Item = Id>) -> Result<Self> {
        self.advance(ids).await
    }

    /// Validate the new membership before touching the running service.
    /// A successful checkpoint fences every old listener under the same lock.
    pub async fn advance(&self, ids: impl IntoIterator<Item = Id>) -> Result<Self> {
        self.advance_with_history(ids, DEFAULT_RECEIPT_DEPTH).await
    }
    /// Choose the number of preceding epochs to preserve on this advance (1..=32).
    pub async fn advance_with_history(
        &self,
        ids: impl IntoIterator<Item = Id>,
        depth: usize,
    ) -> Result<Self> {
        if !(1..=MAX_DEPTH).contains(&depth) {
            return Err(Error::Configuration);
        }
        let epoch = self.epoch.checked_add(1).ok_or(Error::Capacity)?;
        let service = epoch_service(&self.name, epoch)?;
        let ids = ids
            .into_iter()
            .take(self.network.resource_budget().channels + 1)
            .collect::<Vec<_>>();
        let mut next = self.clone();
        blocking(move || {
            let mut log = next.log.lock().map_err(|_| Error::State)?;
            log.check(next.scope)?;
            let (pins, _) = next.network.topic_members(ids, false)?;
            if !log.rows.is_empty() {
                return Err(Error::State);
            }
            let scope = scope_hash(&service, &pins)?;
            let fresh = pins.keys().map(|&id| (id, Cursor::default())).collect();
            let readers = std::mem::replace(&mut log.readers, fresh);
            let removed = std::mem::take(&mut log.removed);
            let receipts: BTreeMap<_, _> = readers
                .iter()
                .filter(|(id, _)| !removed.contains(*id) && pins.get(*id) == next.pins.get(*id))
                .map(|(id, c)| (*id, c.clone()))
                .collect();
            let mut history = Vec::new();
            if !receipts.is_empty() {
                for old in log.previous.iter().take(depth - 1) {
                    let kept: BTreeMap<_, _> = old
                        .iter()
                        .filter(|(id, _)| receipts.contains_key(*id))
                        .map(|(&id, c)| (id, c.clone()))
                        .collect();
                    if kept.is_empty() {
                        break;
                    }
                    history.push(kept);
                }
                history.insert(0, receipts);
            }
            let previous = std::mem::replace(&mut log.previous, history);
            let high = std::mem::take(&mut log.high);
            log.scope = scope;
            if let Err(e) = log.persist() {
                log.scope = next.scope;
                log.high = high;
                log.readers = readers;
                log.previous = previous;
                log.removed = removed;
                if log.poisoned {
                    log.changed.send_replace(());
                }
                return Err(e);
            }
            log.changed.send_replace(());
            drop(log);
            next.scope = scope;
            next.epoch = epoch;
            next.service = service;
            next.pins = Arc::new(pins);
            Ok(next)
        })
        .await
    }

    /// Explicitly end a reader's rights for this epoch, relinquishing unread rows.
    /// Other readers keep their exact cursors. Re-admission requires a new epoch.
    pub async fn evict(&self, id: Id) -> Result<()> {
        if !self.pins.contains_key(&id) {
            return Err(Error::NoRoute);
        }
        let shared = self.log.clone();
        let scope = self.scope;
        blocking(move || {
            let mut log = shared.lock().map_err(|_| Error::State)?;
            log.check(scope)?;
            log.evict(id)
        })
        .await
    }

    /// High-water position and outstanding rows per reader.
    pub fn lag(&self) -> Result<(u64, BTreeMap<Id, u64>)> {
        let log = self.log.lock().map_err(|_| Error::State)?;
        log.check(self.scope)?;
        Ok((
            log.high,
            log.readers
                .iter()
                .filter(|(id, _)| !log.removed.contains(id))
                .map(|(&id, c)| (id, log.high - c.ack))
                .collect(),
        ))
    }

    /// Supervise all listeners. Dropping the future stops admission.
    pub async fn run(&self) -> Result<()> {
        futures_util::future::try_join_all(self.pins.keys().map(|&id| self.supervise(id))).await?;
        Ok(())
    }

    fn active(&self, id: Id) -> Result<bool> {
        let log = self.log.lock().map_err(|_| Error::State)?;
        if log.scope != self.scope {
            return Ok(false);
        }
        log.check(self.scope)?;
        Ok(!log.removed.contains(&id))
    }

    async fn supervise(&self, id: Id) -> Result<()> {
        let mut changes = self
            .log
            .lock()
            .map_err(|_| Error::State)?
            .changed
            .subscribe();
        while self.active(id)? {
            let admission = self.network.runtime.changes.subscribe();
            let result = tokio::select! {
                result=async {
                    self.network.wait_admission(id,ChannelKind::Rpc).await?;
                    self.serve(id).await
                }=>result,
                _=async {
                    while changes.changed().await.is_ok() {
                        if !matches!(self.active(id),Ok(true)){break;}
                    }
                }=>continue
            };
            match result {
                Err(
                    Error::Unavailable
                    | Error::State
                    | Error::NoRoute
                    | Error::Capacity
                    | Error::ServiceUnavailable
                    | Error::Cancelled,
                ) => {
                    self.network.lock().map(drop)?;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(Error::Superseded) => return Ok(()),
                Err(Error::Denied) => {
                    // A withdrawal is final. An application pause is reversible,
                    // and a permanent builder refusal must be visible to run().
                    if !self.active(id)? {
                        return Ok(());
                    }
                    if !admission.has_changed().unwrap_or(false)
                        && self.network.runtime.permits(id, ChannelKind::Rpc)?
                    {
                        return Err(Error::Denied);
                    }
                }
                other => return other,
            }
        }
        Ok(())
    }

    pub async fn serve(&self, id: Id) -> Result<()> {
        {
            let log = self.log.lock().map_err(|_| Error::State)?;
            log.check(self.scope)?;
            if log.removed.contains(&id) {
                return Err(Error::Denied);
            }
        }
        let peer = self.network.peer(id)?;
        if self.pins.get(&id) != Some(&peer.job_scope()?) {
            return Err(Error::Denied);
        }
        let mut listener = peer.listen_service(&self.service).await?;
        loop {
            let mut request = listener.accept().await?;
            let body = std::mem::take(&mut request.body);
            let log = self.log.clone();
            let pins = self.pins.clone();
            let scope = self.scope;
            let peer = peer.clone();
            let reply = blocking(move || {
                let mut log = log.lock().map_err(|_| Error::State)?;
                log.check(scope)?;
                if pins.get(&id) != Some(&peer.job_scope()?) {
                    return Err(Error::Denied);
                }
                Ok(match log.execute(id, &body) {
                    Ok(reply) => reply,
                    Err(Error::Capacity) => vec![2],
                    Err(Error::DeliveryUncertain) => vec![3],
                    Err(_) => vec![1],
                })
            })
            .await?;
            // Cancellation cannot undo a committed row. A retry gets its receipt.
            if let Err(e) = request.respond(reply).await
                && !matches!(
                    e,
                    Error::Cancelled | Error::Unavailable | Error::DeliveryUncertain
                )
            {
                return Err(e);
            }
        }
    }
}

pub struct BroadcastClient(crate::ServiceClient, String, u64);
impl Peer {
    pub async fn broadcast_client(&self, name: &str) -> Result<BroadcastClient> {
        self.broadcast_client_at(name, 0).await
    }
    pub async fn broadcast_client_at(&self, name: &str, epoch: u64) -> Result<BroadcastClient> {
        Ok(BroadcastClient(
            self.service_client(&epoch_service(name, epoch)?).await?,
            name.to_owned(),
            epoch,
        ))
    }
}
impl BroadcastClient {
    /// Auto-sequenced durable publication. Retry an unresolved key with the same payload.
    pub async fn send(&self, key: &str, body: impl AsRef<[u8]>) -> Result<u64> {
        let body = body.as_ref();
        if body.len() > MAX_BODY {
            return Err(Error::Capacity);
        }
        let (writer, slot) =
            recovery::Writer::reserve(&self.0.peer, &self.0.name, key, Operation::Broadcast, body)
                .await?;
        let reply = self.exchange(APPEND, writer.sequence, body).await;
        if matches!(reply.as_deref(), Ok([2])) {
            writer.settle(slot, false).await?;
            self.0
                .peer
                .network
                .runtime
                .problem(Operation::Broadcast, "refused", &Error::Capacity);
            return Err(Error::Capacity);
        }
        let pos = reply
            .and_then(Self::decode)
            .and_then(Self::position)
            .inspect_err(|e| {
                self.0
                    .peer
                    .network
                    .runtime
                    .problem(Operation::Broadcast, "writer", e)
            })?;
        writer.confirm(slot).await?;
        Ok(pos)
    }
    /// Reconcile an outstanding write on the immediately preceding epoch.
    /// Some(position) is committed. None is a definitive non-commit.
    /// Unknown, missing and conflicting evidence preserve the reservation.
    pub async fn reconcile_previous(&self, key: &str) -> Result<Option<u64>> {
        let previous = self.2.checked_sub(1).ok_or(Error::State)?;
        self.reconcile_epoch(key, previous).await
    }
    /// Resolve a reservation from an earlier epoch on this same pinned topic.
    /// No write is sent. Missing history leaves the original reservation intact.
    pub async fn reconcile_epoch(&self, key: &str, epoch: u64) -> Result<Option<u64>> {
        let age = self
            .2
            .checked_sub(epoch)
            .filter(|age| *age > 0)
            .ok_or(Error::State)?;
        if age > MAX_DEPTH as u64 {
            return Err(Error::DeliveryUncertain);
        }
        let (writer, slot) =
            recovery::Writer::previous(&self.0.peer, &epoch_service(&self.1, epoch)?, key)?;
        let reply = self
            .call(if age == 1 { PREVIOUS } else { HISTORY }, age - 1, &[])
            .await?;
        let mut input = &reply[1..];
        let sequence = u64::from_be_bytes(take(&mut input)?);
        let position = u64::from_be_bytes(take(&mut input)?);
        let digest = take::<32>(&mut input)?;
        if !input.is_empty()
            || position < sequence
            || (sequence == 0 && (position != 0 || digest != [0; 32]))
        {
            return Err(Error::ServiceReply);
        }
        let result = if sequence == writer.sequence && digest == writer.digest {
            Some(position)
        } else if sequence.checked_add(1) == Some(writer.sequence) {
            None
        } else {
            return Err(Error::DeliveryUncertain);
        };
        writer.settle(slot, true).await?;
        Ok(result)
    }
    async fn call(&self, op: u8, n: u64, body: &[u8]) -> Result<Vec<u8>> {
        Self::decode(self.exchange(op, n, body).await?)
    }
    async fn exchange(&self, op: u8, n: u64, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() > MAX_BODY {
            return Err(Error::Capacity);
        }
        let bytes = [&[op][..], &n.to_be_bytes(), body].concat();
        let mut stream = self.0.call(bytes, Duration::from_secs(30)).await?;
        let reply = stream.next().await?.ok_or(Error::ServiceReply)?;
        if stream.next().await?.is_some() {
            return Err(Error::ServiceReply);
        }
        Ok(reply)
    }
    fn decode(reply: Vec<u8>) -> Result<Vec<u8>> {
        match reply.as_slice() {
            [0, ..] => Ok(reply),
            [1] => Err(Error::Denied),
            [2] => Err(Error::Capacity),
            [3] => Err(Error::DeliveryUncertain),
            _ => Err(Error::ServiceReply),
        }
    }
    /// Start at sequence one per writer. Retry the latest sequence with identical bytes.
    pub async fn publish(&self, sequence: u64, body: impl AsRef<[u8]>) -> Result<u64> {
        let reply = self.call(APPEND, sequence, body.as_ref()).await?;
        Self::position(reply)
    }
    fn position(reply: Vec<u8>) -> Result<u64> {
        let position = u64::from_be_bytes(reply[1..].try_into().map_err(|_| Error::ServiceReply)?);
        if position == 0 {
            return Err(Error::ServiceReply);
        }
        Ok(position)
    }
    /// Return the first unacknowledged publication, or None when caught up.
    pub async fn next(&self) -> Result<Option<Publication>> {
        let reply = self.call(READ, 0, &[]).await?;
        let mut input = &reply[1..];
        if input.is_empty() {
            return Ok(None);
        }
        let row = Publication::decode(&mut input)?;
        if !input.is_empty() {
            return Err(Error::ServiceReply);
        }
        Ok(Some(row))
    }
    pub async fn acknowledge(&self, position: u64) -> Result<()> {
        if self.call(ACK, position, &[]).await?.len() != 1 {
            return Err(Error::ServiceReply);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UncertainCommit(FileStorage, usize);
    impl Storage for UncertainCommit {
        fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, data: &[u8]) -> Result<()> {
            self.0.commit(data)?;
            self.1 += 1;
            if self.1 == 2 {
                return Err(Error::Unavailable);
            }
            Ok(())
        }
    }

    fn journal(store: impl Storage) -> Log {
        Log {
            scope: [1; 32],
            high: 0,
            readers: [1, 2]
                .map(|n| (Id::from_bytes([n; 8]), Cursor::default()))
                .into(),
            rows: VecDeque::new(),
            bytes: 0,
            store: Box::new(store),
            poisoned: false,
            journal: Default::default(),
            removed: BTreeSet::new(),
            previous: Vec::new(),
            changed: tokio::sync::watch::channel(()).0,
        }
    }

    fn request(op: u8, n: u64, payload: &[u8]) -> Vec<u8> {
        [&[op][..], &n.to_be_bytes(), payload].concat()
    }

    #[test]
    fn integration_receipt_history_boundaries_and_continuity() -> Result<()> {
        let first = Id::from_bytes([1; 8]);
        let other = Id::from_bytes([2; 8]);
        for depth in 0..=MAX_DEPTH {
            let mut log = journal(MemoryStorage::default());
            for index in 0..depth {
                let position = (index + 1) as u64;
                let receipt = Cursor {
                    sequence: 1,
                    position,
                    digest: [index as u8; 32],
                    ack: 0,
                };
                log.previous.push(BTreeMap::from([(first, receipt)]));
            }
            log.persist()?;
            let image = log.store.load()?.ok_or(Error::State)?;
            let mut reopened = journal(MemoryStorage::default());
            reopened.snapshot(&image)?;
            for index in 0..=depth {
                let query = request(
                    if index == 0 { PREVIOUS } else { HISTORY },
                    index as u64,
                    &[],
                );
                assert!(matches!(
                    reopened.execute(other, &query),
                    Err(Error::DeliveryUncertain)
                ));
                if index == depth {
                    assert!(matches!(
                        reopened.execute(first, &query),
                        Err(Error::DeliveryUncertain)
                    ));
                } else {
                    let reply = reopened.execute(first, &query)?;
                    assert_eq!(&reply[9..17], &((index + 1) as u64).to_be_bytes());
                    assert_eq!(&reply[17..], &[index as u8; 32]);
                }
            }
            reopened.evict(first)?;
            assert!(matches!(
                reopened.execute(first, &request(PREVIOUS, 0, &[])),
                Err(Error::Denied)
            ));
        }
        // A valid checksum alone cannot reintroduce a reader in an older table.
        let mut bad = journal(MemoryStorage::default());
        bad.previous = vec![
            BTreeMap::from([(first, Cursor::default())]),
            BTreeMap::from([(other, Cursor::default())]),
        ];
        bad.persist()?;
        let image = bad.store.load()?.ok_or(Error::State)?;
        assert!(matches!(
            journal(MemoryStorage::default()).snapshot(&image),
            Err(Error::Packet)
        ));
        Ok(())
    }

    #[test]
    fn ambiguous_append_fences_the_journal_and_recovers_one_commit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("topic");
        let id = Id::from_bytes([1; 8]);
        let write = request(APPEND, 1, b"edit");
        let mut log = journal(UncertainCommit(FileStorage::open_broadcast(&dir)?, 0));
        log.restore(false)?;
        assert!(matches!(
            log.execute(id, &write),
            Err(Error::DeliveryUncertain)
        ));
        assert!(matches!(
            log.execute(id, &request(READ, 0, &[])),
            Err(Error::DeliveryUncertain)
        ));
        drop(log);
        let mut log = journal(FileStorage::open_broadcast(&dir)?);
        log.restore(false)?;
        assert_eq!(log.execute(id, &write)?[1..], 1u64.to_be_bytes());
        assert_eq!(log.rows.len(), 1);
        assert_eq!(log.rows[0].payload, b"edit");
        drop(log);
        let path = dir.join("broadcast.bin");
        let mut bytes = std::fs::read(&path)?;
        bytes[50] ^= 1;
        std::fs::write(&path, bytes)?;
        assert!(
            journal(FileStorage::open_broadcast(&dir)?)
                .restore(false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn retention_is_bounded_by_the_slowest_subscriber() -> Result<()> {
        let mut log = journal(MemoryStorage::default());
        log.restore(false)?;
        let [a, b] = [1, 2].map(|n| Id::from_bytes([n; 8]));
        for i in 1..=ROWS as u64 {
            log.execute(a, &request(APPEND, i, &[]))?;
            log.execute(a, &request(ACK, i, &[]))?;
        }
        let next = request(APPEND, ROWS as u64 + 1, b"next");
        assert!(matches!(log.execute(a, &next), Err(Error::Capacity)));
        assert!(matches!(
            log.execute(b, &request(ACK, 2, &[])),
            Err(Error::Denied)
        ));
        log.execute(b, &request(ACK, 1, &[]))?;
        log.execute(a, &next)?;
        assert_eq!(log.rows.len(), ROWS);
        assert_eq!(log.rows[0].position, 2);
        assert_eq!(log.bytes, 4);
        Ok(())
    }

    /// A full disk or a power cut can end the file in the middle of a record.
    #[test]
    fn a_record_that_was_cut_off_does_not_lose_the_topic() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("topic");
        let id = Id::from_bytes([1; 8]);
        let path = dir.join("broadcast.bin");
        let mut log = journal(FileStorage::open_broadcast(&dir)?);
        log.restore(false)?;
        log.execute(id, &request(APPEND, 1, b"kept"))?;
        let kept = std::fs::read(&path)?.len();
        log.execute(id, &request(APPEND, 2, b"cut off"))?;
        drop(log);
        let whole = std::fs::read(&path)?;
        for end in kept + 1..whole.len() {
            std::fs::write(&path, &whole[..end])?;
            let mut log = journal(FileStorage::open_broadcast(&dir)?);
            log.restore(false)?;
            assert_eq!(log.high, 1, "{end}");
            // The writer never got a receipt, so it sends this again.
            log.execute(id, &request(APPEND, 2, b"cut off"))?;
            drop(log);
            let mut log = journal(FileStorage::open_broadcast(&dir)?);
            log.restore(false)?;
            assert_eq!(log.rows[1].payload, b"cut off");
        }
        // Damage inside a complete record is still refused.
        let mut damaged = whole;
        damaged[kept + 20] ^= 1;
        std::fs::write(&path, damaged)?;
        let mut log = journal(FileStorage::open_broadcast(&dir)?);
        assert!(log.restore(false).is_err());
        Ok(())
    }

    #[test]
    fn exact_capacity_boundary_append_never_poisons_log() -> Result<()> {
        struct BoundedStore {
            inner: MemoryStorage,
            cap: usize,
        }
        impl Storage for BoundedStore {
            fn load(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
                self.inner.load()
            }
            fn commit(&mut self, bytes: &[u8]) -> Result<()> {
                self.inner.commit(bytes)
            }
            fn capacity(&self) -> usize {
                self.cap
            }
        }
        let id = Id::from_bytes([1; 8]);
        let other = Id::from_bytes([2; 8]);
        // Exact checkpoint overhead for 2 readers + 1 row (10-byte payload) + eviction reserve:
        // 79 (fixed) + 2*64 (readers) + (28 + 10) (row) + 2*8 (eviction reserve) = 261 bytes.
        // With cap = 260, execute() must fail cleanly with Error::Capacity BEFORE persisting
        // (never poisoning the log). With cap = 261, append AND evicting both readers must fit.
        let payload = [7u8; 10];
        let mut tight = journal(BoundedStore {
            inner: MemoryStorage::default(),
            cap: 260,
        });
        tight.restore(false)?;
        assert!(matches!(
            tight.execute(id, &request(APPEND, 1, &payload)),
            Err(Error::Capacity)
        ));
        assert!(
            !tight.poisoned,
            "rejected boundary append must not poison log"
        );

        let mut exact = journal(BoundedStore {
            inner: MemoryStorage::default(),
            cap: 261,
        });
        exact.restore(false)?;
        assert_eq!(
            exact.execute(id, &request(APPEND, 1, &payload))?[1..],
            1u64.to_be_bytes()
        );
        exact.evict(id)?;
        exact.evict(other)?;
        assert!(!exact.poisoned);
        Ok(())
    }
}
