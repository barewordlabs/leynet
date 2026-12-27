//! Files on their way, in both directions, so that a restart continues them.
//! The network's own job record holds the digest and receipt of a larger file. This
//! list adds what only the client knows: paths, and where each incoming file goes.
//! Small files need no such record. They arrive as a whole or not at all.
//!
//! There can be many thousands, so nothing here looks at all of them for each
//! one, and a change of the list costs one line on the disk.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use leynet_host::{Error, Peer, TransferControl, TransferReceipt, identity::Id, mesh::Status};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::home::Home;
use crate::jobs::{Console, Event, file_channel};
use crate::node::Node;
use crate::serve::Call;
use crate::sync::{Homes, KEY, MAX_DEPTH, MAX_PATH, Rights, Safe, Sha, hash_file, is_key, settle};
use crate::{Failure, Result};

mod collect;
mod incoming;

pub use collect::{SendItem, collect_send_items};
use collect::{check_allowed_file, named, plain};
use incoming::{Incoming, NO_ROOM_NOW, TOO_LARGE};
pub use incoming::{NO_ROOM, Receiving, STALE, is_full};

const VERSION: u32 = 3;
/// Files that can wait to be sent at the same time.
const MAX_SENDING: usize = 50_000;
/// A file up to this size travels in one message with its content, together with
/// others. To agree on each one alone takes far longer than to send it.
pub const SMALL: u64 = 32 * 1024;
/// Most bytes of such a message. The network takes 64 KiB.
const TOGETHER: usize = 60 * 1024;
/// A file up to this size is sent beside others for the same device. Before and after
/// its content it waits several times for the other device and for the disk, and the
/// others can use that time.
const MEDIUM: u64 = 4 * 1024 * 1024;
/// How many of them, or messages with small ones, one device gets at the same time.
const BESIDE: usize = 4;
/// A device whose answer to a message with small files takes longer gets them one by
/// one. Whatever else somebody asks it for would have to wait behind them.
const SLOW: Duration = Duration::from_secs(1);
/// How many files such a one can overtake.
const AHEAD: usize = 4096;
/// Lines of the list that may be out of date before it is written again.
const SLACK: usize = 1024;
/// How long a file or device rests after a problem, until it is tried again.
const REST: Duration = Duration::from_secs(60);
/// How long a problem with a device counts for the other files of a command.
const SAME_PROBLEM: Duration = Duration::from_secs(5);

/// Keep a received file or folder segment inside the inbox and honest on screen.
pub fn file_name(name: &str) -> Option<&str> {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let device = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|d| stem.eq_ignore_ascii_case(d))
        || stem.len() == 4
            && stem.is_char_boundary(3)
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit());
    let hidden = |c: char| {
        c.is_control()
            || "/\\:*?\"<>|".contains(c)
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    };
    (!name.is_empty()
        && name.len() <= 200
        && !device
        && !name.starts_with('.')
        && !name.ends_with(['.', ' '])
        && !name.contains(hidden))
    .then_some(name)
}

/// Validate a relative slash-separated folder path such as `photos/day1`. The limits
/// are those of a synced folder.
pub fn folder_segments(folder: &str) -> Option<Vec<&str>> {
    if folder.len() > MAX_PATH {
        return None;
    }
    let parts: Vec<&str> = folder.split('/').take(MAX_DEPTH + 1).collect();
    let valid = parts.len() <= MAX_DEPTH && parts.iter().all(|part| file_name(part).is_some());
    valid.then_some(parts)
}

/// What a device says about a file before it sends it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub name: String,
    pub size: u64,
    /// The same one again means the same file, for example after a lost answer.
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// When it changed last, in milliseconds since 1970.
    pub modified: u64,
    /// Whether its owner can run it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
}

impl Offer {
    fn new(entry: &Sending, meta: &std::fs::Metadata) -> Self {
        Self {
            name: entry.name().to_owned(),
            size: entry.size,
            token: entry.token.clone(),
            folder: entry.folder.clone(),
            modified: entry.modified,
            executable: Rights::of(meta).is_some_and(|rights| rights.executable),
        }
    }
    /// Another device can say anything. `most` is the size of the largest file.
    pub fn check(&self, most: u64) -> Result<()> {
        if self.size > most {
            return Err("That file is larger than the other device accepts.".into());
        }
        if self.token.len() != 32 || !self.token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Packet.into());
        }
        file_name(&self.name).ok_or("That file name is not accepted.")?;
        if is_key(&self.name, self.size) {
            return Err(Failure::Message(format!(
                "That file cannot be received ({KEY})."
            )));
        }
        if let Some(folder) = &self.folder {
            let fits = folder.len() + self.name.len() < MAX_PATH;
            let parts = folder_segments(folder).filter(|_| fits);
            parts.ok_or("That folder name is not accepted.")?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sending {
    pub token: String,
    pub peer: String,
    pub device: String,
    pub path: PathBuf,
    pub size: u64,
    modified: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// It gets on the list only together with the other files of its command.
    #[serde(skip)]
    planned: bool,
}
/// The first line. Up to version 2 it was all there is.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sending: Vec<Sending>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    receiving: Vec<Receiving>,
}

/// What all versions of the first line have in common.
#[derive(Deserialize)]
struct Version {
    format_version: u32,
}

/// Every other line. The list is what all of them together say.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Send(Sending),
    /// The file with this token has arrived, or nobody wants to send it.
    Sent(String),
    /// A new incoming file, or a new state of one.
    Receive(Receiving),
    Forget {
        peer: String,
        token: String,
    },
}

/// An outgoing file, and who is busy with it.
struct Item {
    entry: Sending,
    active: bool,
    /// Commands that have asked for it and have not reached it yet.
    queued: usize,
    rests: Option<Instant>,
    /// Somebody has read that it waits, and why.
    told: bool,
}

#[derive(Default)]
struct List {
    /// In the order in which somebody asked for them.
    sending: BTreeMap<u64, Item>,
    next: u64,
    /// Where each token and path is in there.
    tokens: BTreeMap<String, u64>,
    paths: HashMap<PathBuf, Vec<u64>>,
    /// Those that nobody is busy with, by device.
    idle: BTreeSet<(String, u64)>,
    resting: BTreeSet<(Instant, u64)>,
    incoming: Incoming,
}

impl List {
    fn apply(&mut self, change: Change) {
        match change {
            Change::Send(entry) => {
                if self.tokens.contains_key(&entry.token) {
                    return;
                }
                let at = self.next;
                self.next += 1;
                self.tokens.insert(entry.token.clone(), at);
                self.paths.entry(entry.path.clone()).or_default().push(at);
                self.idle.insert((entry.peer.clone(), at));
                let entry = Sending {
                    planned: false,
                    ..entry
                };
                let item = Item {
                    entry,
                    active: false,
                    queued: 0,
                    rests: None,
                    told: false,
                };
                self.sending.insert(at, item);
            }
            Change::Sent(token) => {
                let at = self.tokens.remove(&token);
                let Some((at, item)) = at.and_then(|at| self.sending.remove_entry(&at)) else {
                    return;
                };
                if let Some(same) = self.paths.get_mut(&item.entry.path) {
                    same.retain(|other| *other != at);
                    if same.is_empty() {
                        self.paths.remove(&item.entry.path);
                    }
                }
                self.idle.remove(&(item.entry.peer, at));
            }
            Change::Receive(entry) => self.incoming.put(entry),
            Change::Forget { peer, token } => drop(self.incoming.remove(&peer, &token)),
        }
    }
    fn item(&mut self, token: &str) -> Option<&mut Item> {
        self.sending.get_mut(self.tokens.get(token)?)
    }
    /// How many commands ask for a file, if any does.
    fn queued(&self, token: &str) -> Option<usize> {
        let item = self.sending.get(self.tokens.get(token)?)?;
        Some(item.queued).filter(|queued| *queued > 0)
    }
    /// Changes who is busy with a file, and notes whether it is idle then.
    fn touch(&mut self, token: &str, change: impl FnOnce(&mut Item)) {
        let Some(at) = self.tokens.get(token).copied() else {
            return;
        };
        let Some(item) = self.sending.get_mut(&at) else {
            return;
        };
        change(item);
        let place = (item.entry.peer.clone(), at);
        if let Some(until) = item.rests {
            self.resting.insert((until, at));
        }
        match item.active || item.queued > 0 || item.rests.is_some() {
            true => self.idle.remove(&place),
            false => self.idle.insert(place),
        };
    }
    /// Ends the rest of all files that are due.
    fn wake(&mut self) {
        let now = Instant::now();
        while let Some((until, at)) = self.resting.pop_first() {
            if until > now {
                self.resting.insert((until, at));
                return;
            }
            let token = self.sending.get(&at).filter(|i| i.rests == Some(until));
            if let Some(token) = token.map(|item| item.entry.token.clone()) {
                self.touch(&token, |item| item.rests = None);
            }
        }
    }
    /// The first one for a device that nobody is busy with, of those that it takes.
    fn first_idle(&self, peer: &str, takes: impl Fn(u64) -> bool) -> Option<&Sending> {
        let own = self.idle.range((peer.to_owned(), 0)..);
        let own = own.take_while(|(other, _)| other == peer);
        let mut own = own.filter_map(|(_, at)| Some(&self.sending.get(at)?.entry));
        own.find(|entry| takes(entry.size))
    }
    /// Those whose token starts like this. More than one is no answer.
    fn by_token(&self, start: &str) -> Vec<Sending> {
        let from = self.tokens.range(start.to_owned()..);
        let found = from
            .take_while(|(token, _)| token.starts_with(start))
            .take(2);
        let found = found.filter_map(|(_, at)| self.sending.get(at));
        found.map(|item| item.entry.clone()).collect()
    }
    /// Everything that was sent as a part of this folder.
    fn by_folder(&self, folder: &str) -> Vec<Sending> {
        let folder = folder.trim_end_matches('/');
        let inside = |entry: &&Sending| {
            let rest = entry.folder.as_deref().and_then(|f| f.strip_prefix(folder));
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let all = self.sending.values().map(|item| &item.entry);
        all.filter(inside).cloned().collect()
    }
}

/// Redacted summary of damaged records in `transfers.json`. Carries ONLY line
/// numbers and counts — never file paths, file names, tokens, or peer IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct JournalDamage {
    lines: Vec<usize>,
    total: usize,
}

impl JournalDamage {
    fn record(&mut self, line: usize) {
        self.total += 1;
        if self.lines.len() < 5 {
            self.lines.push(line);
        }
    }

    fn message(&self) -> String {
        let location = match self.lines.as_slice() {
            [] => "an unknown line".to_owned(),
            [one] => format!("line {one}"),
            [a, b] if self.total == 2 => format!("lines {a} and {b}"),
            many => {
                let shown: Vec<_> = many.iter().map(usize::to_string).collect();
                if self.total > many.len() {
                    format!(
                        "lines {} and {} more",
                        shown.join(", "),
                        self.total - many.len()
                    )
                } else {
                    format!("lines {}", shown.join(", "))
                }
            }
        };
        let records = match self.total {
            1 => "1 unreadable or inconsistent record".to_owned(),
            n => format!("{n} unreadable or inconsistent records"),
        };
        format!(
            "Transfer journal is damaged at {location} ({records}). \
             Automatic transfer delivery is paused and transfers.json was left untouched. \
             Back up or remove transfers.json before sending or resuming files."
        )
    }
}

fn is_hex_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_change(list: &List, change: &Change) -> bool {
    match change {
        Change::Send(entry) => is_hex_token(&entry.token) && Id::parse(&entry.peer).is_ok(),
        Change::Sent(token) => is_hex_token(token) && list.tokens.contains_key(token),
        Change::Receive(entry) => !entry.token.is_empty() && Id::parse(&entry.peer).is_ok(),
        Change::Forget { peer, token } => {
            !token.is_empty() && Id::parse(peer).is_ok() && list.incoming.contains(peer, token)
        }
    }
}

/// The list on the disk.
struct Journal {
    path: PathBuf,
    /// `None` if it has to be written again: there is none yet, it has an older
    /// format, or an uncommitted incomplete tail was dropped.
    size: Option<u64>,
    lines: usize,
    /// Present when committed history is damaged; blocks all reads, dispatches,
    /// and mutations while preserving `transfers.json` untouched on disk.
    damage: Option<JournalDamage>,
}

impl Journal {
    fn open(path: PathBuf) -> Result<(Self, List)> {
        let (mut list, mut lines, mut whole) = (List::default(), 0, false);
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut parts = data.split_inclusive(|b| *b == b'\n').peekable();
        let mut damage = JournalDamage {
            lines: Vec::new(),
            total: 0,
        };
        if let Some(first) = parts.next() {
            let header = serde_json::from_slice(first).unwrap_or_else(|_| {
                damage.record(1);
                // A later version says at least which one it is.
                let version = serde_json::from_slice(first).map(|v: Version| v.format_version);
                Header {
                    format_version: version.unwrap_or(VERSION),
                    sending: Vec::new(),
                    receiving: Vec::new(),
                }
            });
            let old = |r: &Receiving| r.digest.is_none() && !r.discarded;
            let legacy = match header.format_version {
                1 if header.receiving.iter().all(old) => true,
                2 => true,
                VERSION if header.sending.is_empty() && header.receiving.is_empty() => {
                    whole = first.ends_with(b"\n");
                    if !whole && damage.total == 0 {
                        damage.record(1);
                    }
                    false
                }
                _ => return Err("Unsupported version of the transfer list.".into()),
            };
            let sending = header.sending.into_iter().map(Change::Send);
            let receiving = header.receiving.into_iter().map(Change::Receive);
            sending
                .chain(receiving)
                .for_each(|change| list.apply(change));
            let mut line_no = 1usize;
            while let Some(line) = parts.next() {
                line_no += 1;
                lines += 1;
                if legacy {
                    if !line.iter().all(u8::is_ascii_whitespace) {
                        damage.record(line_no);
                    }
                    continue;
                }
                let is_last = parts.peek().is_none();
                let has_newline = line.ends_with(b"\n");
                if !has_newline {
                    if is_last && damage.total == 0 {
                        // Incomplete trailing append without newline (crash mid-write).
                        // Drop only this uncommitted fragment; keep the file untouched
                        // until the next write atomically rewrites it.
                        whole = false;
                        continue;
                    }
                    damage.record(line_no);
                    continue;
                }
                match serde_json::from_slice::<Change>(line) {
                    Ok(change) if damage.total > 0 || valid_change(&list, &change) => {
                        if damage.total == 0 {
                            list.apply(change);
                        }
                    }
                    _ => {
                        damage.record(line_no);
                    }
                }
            }
        }
        let damage = (damage.total > 0).then_some(damage);
        if damage.is_some() {
            // Quarantine: never expose or dispatch any entries from a damaged journal.
            list = List::default();
            whole = false;
        }
        let size = whole.then_some(data.len() as u64);
        Ok((
            Self {
                path,
                size,
                lines,
                damage,
            },
            list,
        ))
    }

    /// Adds some lines, or writes the whole list again if most of it is out of
    /// date.
    fn append(&mut self, list: &List, changes: &[Change], safe: Safe) -> Result<()> {
        if let Some(damage) = &self.damage {
            return Err(Failure::Message(damage.message()));
        }
        let most = 2 * (list.sending.len() + list.incoming.all.len()) + SLACK;
        if self.size.is_none() || self.lines > most {
            return self.rewrite(list, changes);
        }
        let mut text = Vec::with_capacity(changes.len() * 256);
        for change in changes {
            write_line(&mut text, change)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
        let mut file = options.open(&self.path)?;
        let size = file.metadata()?.len();
        if self.size != Some(size) {
            return self.rewrite(list, changes);
        }
        if let Err(e) = file.write_all(&text).and_then(|()| settle(&file, safe)) {
            // A full disk may have taken a part.
            let _ = file.set_len(size);
            return Err(e.into());
        }
        self.size = Some(size + text.len() as u64);
        self.lines += changes.len();
        Ok(())
    }

    fn rewrite(&mut self, list: &List, changes: &[Change]) -> Result<()> {
        if let Some(damage) = &self.damage {
            return Err(Failure::Message(damage.message()));
        }
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Line<'a> {
            Send(&'a Sending),
            Receive(&'a Receiving),
        }
        let header = Header {
            format_version: VERSION,
            sending: Vec::new(),
            receiving: Vec::new(),
        };
        let size = crate::home::replace_with(&self.path, |file| {
            let mut out = BufWriter::new(file);
            write_line(&mut out, &header)?;
            for item in list.sending.values() {
                write_line(&mut out, &Line::Send(&item.entry))?;
            }
            for entry in list.incoming.all.values() {
                write_line(&mut out, &Line::Receive(entry))?;
            }
            for change in changes {
                write_line(&mut out, change)?;
            }
            out.flush()
        })?;
        self.size = Some(size);
        self.lines = list.sending.len() + list.incoming.all.len() + changes.len();
        Ok(())
    }
}

fn write_line(out: &mut impl Write, line: &impl Serialize) -> std::io::Result<()> {
    serde_json::to_writer(&mut *out, line)?;
    out.write_all(b"\n")
}

/// Which files cannot go to a device at the moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trouble {
    /// It is away. Everything goes on as soon as it is back.
    Away,
    /// It takes none of this size or larger. That can be all of them.
    From(u64),
}

impl Trouble {
    fn concerns(self, size: u64) -> bool {
        match self {
            Self::Away => true,
            Self::From(least) => size >= least,
        }
    }
}

struct Problem {
    since: Instant,
    trouble: Trouble,
    /// Nobody has read yet that all its files wait.
    news: bool,
}

struct State {
    list: List,
    journal: Journal,
    /// Files that have been sent and that a command still asks about, and how many
    /// commands do.
    delivered: HashMap<String, usize>,
    problems: HashMap<String, Problem>,
    /// Cancelled files of which the other device may have a part.
    begun: BTreeSet<String>,
    /// See [`SLOW`].
    slow: BTreeSet<String>,
    /// Offers that the disk did not take, although it seemed to have room, by device
    /// and token.
    full: HashMap<(String, String), Instant>,
}

pub struct Transfers {
    state: Mutex<State>,
    released: tokio::sync::Notify,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}
fn key(token: &str) -> String {
    format!("leynet.send.{token}")
}
impl Sending {
    pub fn name(&self) -> &str {
        self.path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
    }
    pub fn display_name(&self) -> String {
        match &self.folder {
            Some(folder) => format!("{folder}/{}", self.name()),
            None => self.name().to_owned(),
        }
    }
    /// Most bytes that it takes in a message with others. No name that is allowed
    /// needs an escape.
    fn bulk(&self) -> usize {
        let folder = self.folder.as_ref().map_or(0, String::len);
        self.size as usize + self.name().len() + folder + 200
    }
    /// Enough of the token to type.
    pub fn short(&self) -> &str {
        self.token.get(..8).unwrap_or(&self.token)
    }
}

/// Files that are sent in one go: one alone, or small ones together.
struct Parcel<'a> {
    entries: Vec<Sending>,
    running: Vec<Running<'a>>,
}
impl Parcel<'_> {
    fn new(first: Sending) -> Self {
        Self {
            entries: vec![first],
            running: Vec::new(),
        }
    }
    fn has_room(&self, entry: &Sending) -> bool {
        let taken: usize = self.entries.iter().map(Sending::bulk).sum();
        taken + entry.bulk() <= TOGETHER
    }
}

/// Marks a transfer as running until it is dropped.
struct Running<'a>(&'a Transfers, String);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.list.touch(&self.1, |item| item.active = false);
        }
        self.0.released.notify_waiters();
    }
}
/// Keeps files for one command until it is dropped.
pub struct Queue<'a>(&'a Transfers, BTreeSet<String>);
impl Drop for Queue<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            let State {
                list, delivered, ..
            } = &mut *state;
            for token in &self.1 {
                list.touch(token, |item| item.queued = item.queued.saturating_sub(1));
                if let Some(count) = delivered.get_mut(token) {
                    *count -= 1;
                    if *count == 0 {
                        delivered.remove(token);
                    }
                }
            }
        }
    }
}

impl State {
    /// Changes the list and saves it, or does neither.
    fn save(&mut self, changes: Vec<Change>, safe: Safe) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        self.journal.append(&self.list, &changes, safe)?;
        changes
            .into_iter()
            .for_each(|change| self.list.apply(change));
        Ok(())
    }
}

impl Transfers {
    /// Call while holding the network, so that no other process writes this.
    pub fn open(home: &Home) -> Result<Self> {
        let (journal, mut list) = Journal::open(home.path().join("transfers.json"))?;
        if list.sending.len() > MAX_SENDING {
            return Err(Error::Configuration.into());
        }
        list.incoming.renew()?;
        let state = State {
            list,
            journal,
            delivered: HashMap::new(),
            problems: HashMap::new(),
            begun: BTreeSet::new(),
            slow: BTreeSet::new(),
            full: HashMap::new(),
        };
        Ok(Self {
            state: Mutex::new(state),
            released: Default::default(),
        })
    }
    fn raw_state(&self) -> Result<MutexGuard<'_, State>> {
        Ok(self.state.lock().map_err(|_| Error::State)?)
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self.raw_state()?;
        if let Some(damage) = &state.journal.damage {
            return Err(Failure::Message(damage.message()));
        }
        Ok(state)
    }
    /// Diagnostic message if `transfers.json` has damaged committed history.
    pub fn damage(&self) -> Option<String> {
        self.raw_state()
            .ok()
            .and_then(|state| state.journal.damage.as_ref().map(JournalDamage::message))
    }

    pub fn sending(&self) -> Result<Vec<Sending>> {
        let state = self.state()?;
        let all = state.list.sending.values();
        Ok(all.map(|item| item.entry.clone()).collect())
    }
    /// The unfinished transfers whose ID starts with any of these, or all. The
    /// name of a folder stands for all files that were sent with it.
    pub fn select(&self, ids: &[String]) -> Result<Vec<Sending>> {
        if ids.is_empty() {
            return self.sending();
        }
        let state = self.state()?;
        let (mut found, mut seen) = (Vec::new(), BTreeSet::new());
        for id in ids {
            let (mut by_id, folder) = (Vec::new(), state.list.by_folder(id));
            if id.len() >= 4 {
                by_id = state.list.by_token(id);
            }
            let one = match (by_id.len(), folder.len()) {
                (1, 0) => by_id,
                (0, 1..) => folder,
                _ => {
                    return Err(Failure::Message(format!(
                        "No single transfer or folder is called {id}. Run leynet transfers to \
                         list them."
                    )));
                }
            };
            found.extend(one.into_iter().filter(|e| seen.insert(e.token.clone())));
        }
        Ok(found)
    }

    /// Prepares a new transfer, or finds the same one from before. A new one is
    /// not on the list until its command has all files (see [`Self::queue`]).
    #[cfg(test)]
    pub fn plan(&self, peer: &Status, path: &Path, folder: Option<&str>) -> Result<Sending> {
        // Fail closed before hashing if the journal itself is damaged.
        drop(self.state()?);
        let (size, modified, sha256) = prepare_file(path, folder)?;
        let state = self.state()?;
        plan_prepared(&state, peer, path, folder, size, modified, sha256)
    }

    /// Prepares every item of a command, hashing files off the async worker
    /// threads before acquiring the transfer journal lock.
    pub async fn plan_all(&self, peer: &Status, items: Vec<SendItem>) -> Result<Vec<Sending>> {
        drop(self.state()?);
        let prepared = tokio::task::spawn_blocking(move || {
            items
                .into_iter()
                .map(|item| {
                    let fp = prepare_file(&item.path, item.folder.as_deref())?;
                    Ok((item, fp))
                })
                .collect::<Result<Vec<_>>>()
        })
        .await
        .map_err(|_| Error::State)??;
        let state = self.state()?;
        prepared
            .into_iter()
            .map(|(item, (size, modified, sha256))| {
                plan_prepared(
                    &state,
                    peer,
                    &item.path,
                    item.folder.as_deref(),
                    size,
                    modified,
                    sha256,
                )
            })
            .collect()
    }

    /// None if someone else is sending this file.
    fn start(&self, token: &str) -> Result<Option<Running<'_>>> {
        let mut state = self.state()?;
        if state.list.item(token).is_some_and(|item| item.active) {
            return Ok(None);
        }
        state.list.touch(token, |item| item.active = true);
        Ok(Some(Running(self, token.to_owned())))
    }
    /// Wait until nobody else is sending this file.
    async fn claim(&self, token: &str) -> Result<Running<'_>> {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if let Some(running) = self.start(token)? {
                return Ok(running);
            }
            released.await;
        }
    }
    /// Reserve files for one command, so that nobody else starts them. New ones
    /// get on the list, all of them or none.
    pub fn queue(&self, entries: &[Sending]) -> Result<Queue<'_>> {
        let mut state = self.state()?;
        let new = entries
            .iter()
            .filter(|e| e.planned && !state.list.tokens.contains_key(&e.token));
        let new: Vec<_> = new.cloned().map(Change::Send).collect();
        if state.list.sending.len() + new.len() > MAX_SENDING {
            return Err("Too many transfers are unfinished. Cancel some first.".into());
        }
        state.save(new, Safe::InOrder)?;
        let tokens: BTreeSet<_> = entries.iter().map(|e| e.token.clone()).collect();
        for token in &tokens {
            state.list.touch(token, |item| item.queued += 1);
        }
        // Somebody may have solved it before asking again.
        for entry in entries {
            state.problems.remove(&entry.peer);
        }
        Ok(Queue(self, tokens))
    }
    /// The next file for a device that nobody is busy with.
    fn next(&self, peer: &str) -> Result<Option<Sending>> {
        let mut state = self.state()?;
        let problem = state.problems.get(peer);
        let least = match problem.map(|p| (p.trouble, p.since.elapsed() < REST)) {
            Some((Trouble::From(least), true)) => least,
            _ => u64::MAX,
        };
        if least == 0 {
            return Ok(None);
        }
        state.list.wake();
        let takes = |size| least == u64::MAX || size < least;
        Ok(state.list.first_idle(peer, takes).cloned())
    }
    /// More files for the same device that can be sent together with this one, or
    /// beside it: up to so many parcels, the first of them with this file. Nobody
    /// else sends them in the meantime.
    fn parcels(&self, first: &Sending, most: usize) -> Result<Vec<Parcel<'_>>> {
        let mut state = self.state()?;
        let list = &mut state.list;
        let at = list.tokens.get(&first.token).copied().unwrap_or(u64::MAX);
        // A command does not send what only `leynet up` is going to, or the reverse.
        let queued = list.sending.get(&at).is_some_and(|item| item.queued > 0);
        let small = first.size <= SMALL;
        let alike = |size| match small {
            true => size <= SMALL,
            false => size > SMALL && size <= MEDIUM && first.size <= MEDIUM,
        };
        let mut parcels = vec![Parcel::new(first.clone())];
        for (_, item) in list.sending.range(at..).skip(1).take(AHEAD) {
            let entry = &item.entry;
            let free = !item.active && (item.queued > 0) == queued;
            if !free
                || !queued && item.rests.is_some()
                || entry.peer != first.peer
                || !alike(entry.size)
            {
                continue;
            }
            let fits = small && parcels.last().is_some_and(|last| last.has_room(entry));
            if fits && let Some(last) = parcels.last_mut() {
                last.entries.push(entry.clone());
            } else if parcels.len() < most {
                parcels.push(Parcel::new(entry.clone()));
            } else {
                break;
            }
        }
        for (n, parcel) in parcels.iter_mut().enumerate() {
            // Whoever asks has claimed the first one.
            for entry in parcel.entries.iter().skip(usize::from(n == 0)) {
                list.touch(&entry.token, |item| item.active = true);
                let running = Running(self, entry.token.clone());
                parcel.running.push(running);
            }
        }
        Ok(parcels)
    }
    fn note_pace(&self, peer: &str, took: Duration) -> Result<()> {
        let slow = &mut self.state()?.slow;
        match took > SLOW {
            true => slow.insert(peer.to_owned()),
            false => slow.remove(peer),
        };
        Ok(())
    }
    /// Notes that a device, and not only one file, has a problem.
    fn refuse(&self, peer: &str, trouble: Trouble) -> Result<()> {
        let mut state = self.state()?;
        let old = state.problems.get(peer);
        let old = old
            .filter(|old| old.since.elapsed() < REST)
            .map(|old| old.trouble);
        let trouble = match (old, trouble) {
            (Some(Trouble::From(old)), Trouble::From(new)) => Trouble::From(old.min(new)),
            _ => trouble,
        };
        let problem = Problem {
            since: Instant::now(),
            trouble,
            news: true,
        };
        state.problems.insert(peer.to_owned(), problem);
        Ok(())
    }
    /// Whether the device of a file refused another one of the same command a
    /// moment ago. To try each of thousands could take days. Returns how many
    /// wait with this one, or zero if somebody has read that already.
    fn given_up(&self, entry: &Sending) -> Result<Option<usize>> {
        let mut state = self.state()?;
        let State { list, problems, .. } = &mut *state;
        if list.item(&entry.token).is_none_or(|item| item.queued == 0) {
            return Ok(None);
        }
        let recent = |problem: &&mut Problem| {
            problem.since.elapsed() < SAME_PROBLEM && problem.trouble.concerns(entry.size)
        };
        let Some(problem) = problems.get_mut(&entry.peer).filter(recent) else {
            return Ok(None);
        };
        if !std::mem::take(&mut problem.news) {
            return Ok(Some(0));
        }
        let trouble = problem.trouble;
        let waits = |item: &&Item| {
            let same = item.queued > 0 && item.entry.peer == entry.peer;
            same && trouble.concerns(item.entry.size)
        };
        // One of them has said what is wrong.
        Ok(Some(list.sending.values().filter(waits).count() - 1))
    }
    /// Lets a file rest that could not be sent, unless the problem is one of its
    /// device. Returns how many files have it, or zero if somebody has read that
    /// already.
    fn rest(&self, entry: &Sending, trouble: Option<Trouble>) -> Result<usize> {
        let mut state = self.state()?;
        let (list, mut told) = (&mut state.list, true);
        list.touch(&entry.token, |item| {
            told = std::mem::replace(&mut item.told, true);
            item.rests = trouble.is_none().then(|| Instant::now() + REST);
        });
        Ok(match (told, trouble) {
            (true, _) => 0,
            (_, None) => 1,
            (_, Some(trouble)) => {
                let same = |item: &&Item| {
                    item.entry.peer == entry.peer && trouble.concerns(item.entry.size)
                };
                list.sending.values().filter(same).count()
            }
        })
    }
    fn finish(&self, tokens: &[&str], sent: bool) -> Result<()> {
        let mut state = self.state()?;
        let live: Vec<&str> = tokens
            .iter()
            .copied()
            .filter(|token| state.list.tokens.contains_key(*token))
            .collect();
        if live.is_empty() {
            return Ok(());
        }
        let queued = |token: &&str| Some((token.to_string(), state.list.queued(token)?));
        let asked: Vec<_> = live.iter().filter_map(queued).collect();
        // Cancellations are durably committed before telling the user that the
        // file will not be sent. If a power cut undoes a completion, the other
        // device already knows the file arrived.
        let safe = if sent { Safe::Later } else { Safe::ForGood };
        let changes = live.iter().map(|token| Change::Sent(token.to_string()));
        state.save(changes.collect(), safe)?;
        if sent {
            state.delivered.extend(asked);
        }
        Ok(())
    }
}

fn prepare_file(path: &Path, folder: Option<&str>) -> Result<(u64, u64, Sha)> {
    let name = path.file_name().and_then(|name| name.to_str());
    let Some(name) = name.and_then(file_name) else {
        return Err(Failure::Message(format!(
            "{} cannot be sent (hidden or unsupported name).",
            plain(path)
        )));
    };
    if folder.is_some_and(|folder| folder_segments(folder).is_none()) {
        return Err(Failure::Message(format!(
            "{} cannot be sent (hidden or unsupported name).",
            plain(path)
        )));
    }
    fingerprint(path, name)
}

fn plan_prepared(
    state: &State,
    peer: &Status,
    path: &Path,
    folder: Option<&str>,
    size: u64,
    modified: u64,
    sha256: Sha,
) -> Result<Sending> {
    let places = state.list.paths.get(path).into_iter().flatten();
    let mut known = places.filter_map(|at| state.list.sending.get(at));
    let known = known.find(|Item { entry: s, .. }| {
        s.peer == peer.id
            && s.folder.as_deref() == folder
            && s.size == size
            && match s.sha256 {
                Some(expected) => expected == sha256 && s.modified == modified,
                None => s.modified == modified,
            }
    });
    if let Some(known) = known {
        return Ok(known.entry.clone());
    }
    let mut token = [0u8; 16];
    getrandom::fill(&mut token).map_err(|_| Error::Entropy)?;
    Ok(Sending {
        token: hex::encode(token),
        peer: peer.id.clone(),
        device: peer.name.clone(),
        path: path.to_owned(),
        size,
        modified,
        sha256: Some(sha256),
        folder: folder.map(str::to_owned),
        planned: true,
    })
}

/// Validates policy exclusions, reads `(size, modified)`, and computes the full
/// SHA-256 content digest of a regular file without trusting metadata alone.
fn fingerprint(path: &Path, name: &str) -> Result<(u64, u64, Sha)> {
    // Windows cannot open a folder like that, and a pipe would never open.
    if !named(path, std::fs::metadata(path))?.is_file() {
        return Err(Failure::Message(format!("{} is not a file.", plain(path))));
    }
    let mut file = named(path, std::fs::File::open(path))?;
    let meta = named(path, file.metadata())?;
    if !meta.is_file() {
        return Err(Failure::Message(format!("{} is not a file.", plain(path))));
    }
    let (size, modified) = version_of(&meta);
    let homes = Homes::new(crate::home::own_folders());
    check_allowed_file(path, name, size, &homes)?;
    let (sha, read_size) = hash_file(&mut file)?;
    let after = named(path, file.metadata())?;
    if read_size != size || version_of(&after) != (size, modified) {
        return Err(Failure::Message(format!(
            "{} changed while being prepared. Try sending it again.",
            plain(path)
        )));
    }
    Ok((size, modified, sha))
}

/// Verifies a queued file still satisfies exclusion policy and matches its
/// recorded size, modification time, and, if `content` is set, SHA-256 digest.
fn verify_queued_file(entry: &Sending, content: bool) -> Result<()> {
    let homes = Homes::new(crate::home::own_folders());
    check_allowed_file(&entry.path, entry.name(), entry.size, &homes)?;
    let mut file = std::fs::File::open(&entry.path).map_err(|_| changed(entry))?;
    let meta = file.metadata()?;
    let same = |meta: &std::fs::Metadata| {
        meta.is_file() && version_of(meta) == (entry.size, entry.modified)
    };
    if !same(&meta) {
        return Err(changed(entry));
    }
    if let Some(expected) = entry.sha256.filter(|_| content) {
        let (sha, read_size) = hash_file(&mut file)?;
        if read_size != entry.size || sha != expected || !same(&file.metadata()?) {
            return Err(changed(entry));
        }
    }
    Ok(())
}

/// Size and time of the last change, to notice a different file at the path.
#[cfg(test)]
fn version(path: &Path) -> Result<(u64, u64)> {
    let meta = named(path, std::fs::metadata(path))?;
    if !meta.is_file() {
        return Err(Failure::Message(format!("{} is not a file.", plain(path))));
    }
    Ok(version_of(&meta))
}

fn version_of(meta: &std::fs::Metadata) -> (u64, u64) {
    let modified = meta.modified().ok();
    let modified = modified.and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    (meta.len(), modified.map_or(0, |t| t.as_millis() as u64))
}

/// Send one recorded file, from wherever it stopped. It stays on the list
/// until the other device has verified and saved it. False if there was
/// nothing left to do, because another command sent or cancelled it, or because
/// its device has just refused another file of the same command.
pub async fn deliver(node: &Node, entry: &Sending, console: &mut Console) -> Result<bool> {
    let mut sent = Vec::new();
    deliver_some(node, entry, &mut sent, console).await?;
    Ok(!sent.is_empty())
}

/// The same with files that go along with this one, and adds all that have arrived to
/// `sent`. A command that asks for one of those later hears that it was sent.
async fn deliver_some(
    node: &Node,
    entry: &Sending,
    sent: &mut Vec<Sending>,
    console: &mut Console,
) -> Result<()> {
    if let Some(count) = node.transfers.given_up(entry)? {
        if count > 0 {
            let files = if count == 1 {
                "file waits"
            } else {
                "files wait"
            };
            let text = format!("\r{count} more {files} for {}.", entry.device);
            console.emit(Event::Note(text)).await?;
        }
        return Ok(());
    }
    let _running = node.transfers.claim(&entry.token).await?;
    let _permit = node.outgoing.acquire().await.map_err(|_| Error::State)?;
    let (listed, told, slow) = {
        let mut state = node.transfers.state()?;
        let listed = state.list.item(&entry.token).is_some();
        let slow = entry.size <= SMALL && state.slow.contains(&entry.peer);
        (listed, state.delivered.contains_key(&entry.token), slow)
    };
    if !listed {
        let text = match told {
            true => format!("\rSent {} to {}.", entry.display_name(), entry.device),
            false => format!("\r{} was cancelled.", entry.display_name()),
        };
        return console.emit(Event::Note(text)).await;
    }
    // Half of the places stay free, so that other devices need not wait.
    let (most, mut more) = (if slow { 1 } else { BESIDE }, Vec::new());
    while more.len() + 1 < most && node.outgoing.available_permits() > node.parallelism() / 2 {
        match node.outgoing.try_acquire() {
            Ok(permit) => more.push(permit),
            Err(_) => break,
        }
    }
    let mut parcels = node.transfers.parcels(entry, more.len() + 1)?.into_iter();
    let first = parcels.next().ok_or(Error::State)?;
    let others = parcels.map(|parcel| async {
        // Each of them gets its own turn if it did not work.
        let sent = send_parcel(node, parcel, &mut Console::Quiet).await;
        sent.map_or_else(|_| Vec::new(), |(sent, _)| sent)
    });
    let others = futures_util::future::join_all(others);
    let (first, others) = tokio::join!(send_parcel(node, first, console), others);
    sent.extend(others.into_iter().flatten());
    let from = match first {
        Ok((first, from)) => {
            sent.extend(first);
            from
        }
        Err(e) => {
            if let Some(trouble) = trouble(node, entry, &e) {
                node.transfers.refuse(&entry.peer, trouble)?;
            }
            return Err(e);
        }
    };
    let text = format!("\rSent {} to {}{from}.", entry.display_name(), entry.device);
    console.emit(Event::Note(text)).await
}

/// Returns the files that have arrived, and where a single one was continued.
async fn send_parcel(
    node: &Node,
    parcel: Parcel<'_>,
    console: &mut Console,
) -> Result<(Vec<Sending>, String)> {
    let Parcel { entries, running } = parcel;
    let entry = entries.first().ok_or(Error::State)?;
    if entry.size <= SMALL {
        let sent = send_together(node, entries).await?;
        drop(running);
        return Ok((sent, String::new()));
    }
    let mut offered = false;
    let receipt = match send(node, entry, &mut offered, console).await {
        Ok(receipt) => receipt,
        Err(e) => {
            if !offered {
                forget_unused(node, entry).await;
            }
            return Err(e);
        }
    };
    node.net.recovery().retire(&key(&entry.token)).await?;
    node.transfers.finish(&[&entry.token], true)?;
    let from = match (u128::from(receipt.resumed_from) * 100).checked_div(u128::from(receipt.bytes))
    {
        Some(percent) if receipt.resumed_from > 0 => format!(", continued at {percent}%"),
        _ => String::new(),
    };
    Ok((entries, from))
}

/// Sends small files to one device. Each one goes with its content, so there is
/// nothing to continue: the other device has all of it or nothing. If its answer gets
/// lost, it knows the files by their tokens.
async fn send_together(node: &Node, entries: Vec<Sending>) -> Result<Vec<Sending>> {
    let id = entries.first().map(|entry| Id::parse(&entry.peer));
    let peer = node.net.peer(id.ok_or(Error::State)??)?;
    let reading = tokio::task::spawn_blocking(move || pack(entries));
    let (entries, call) = reading.await.map_err(|_| Error::State)??;
    let mut attempt = 0;
    let count = loop {
        attempt += 1;
        let asked = Instant::now();
        let answer = node.ask(&peer, &peer.status()?, &call).await;
        node.transfers
            .note_pace(&peer.id().text(), asked.elapsed())?;
        match answer {
            Ok(count) => break count as usize,
            Err(e) if e.passing() && attempt < 5 => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    };
    if count == 0 || count > entries.len() {
        return Err(Error::Packet.into());
    }
    let sent: Vec<_> = entries.into_iter().take(count).collect();
    let tokens: Vec<_> = sent.iter().map(|entry| entry.token.as_str()).collect();
    node.transfers.finish(&tokens, true)?;
    Ok(sent)
}

/// Reads small files for one message. Fails if the first one cannot be sent. The
/// others get their own turn, which tells what is wrong with them.
fn pack(entries: Vec<Sending>) -> Result<(Vec<Sending>, Call)> {
    let (mut packed, mut files, mut data) = (Vec::new(), Vec::new(), Vec::new());
    for entry in entries {
        match read_small(&entry) {
            Ok((offer, content)) => {
                files.push(offer);
                data.extend(content);
                packed.push(entry);
            }
            Err(e) if packed.is_empty() => return Err(e),
            Err(_) => {}
        }
    }
    Ok((packed, Call::Pack { files, data }))
}

fn read_small(entry: &Sending) -> Result<(Offer, Vec<u8>)> {
    use std::io::Read;
    let homes = Homes::new(crate::home::own_folders());
    check_allowed_file(&entry.path, entry.name(), entry.size, &homes)?;
    let file = std::fs::File::open(&entry.path).map_err(|_| changed(entry))?;
    let meta = file.metadata()?;
    let same = |meta: &std::fs::Metadata| {
        meta.is_file() && version_of(meta) == (entry.size, entry.modified)
    };
    if !same(&meta) {
        return Err(changed(entry));
    }
    let mut content = Vec::with_capacity(entry.size as usize + 1);
    (&file).take(entry.size + 1).read_to_end(&mut content)?;
    if content.len() as u64 != entry.size || !same(&file.metadata()?) {
        return Err(changed(entry));
    }
    if let Some(expected) = entry.sha256
        && Sha::of(&content) != expected
    {
        return Err(changed(entry));
    }
    Ok((Offer::new(entry, &meta), content))
}

fn changed(entry: &Sending) -> Failure {
    Failure::Message(format!(
        "{} has changed or is gone. Run leynet cancel {} and send it again.",
        plain(&entry.path),
        entry.short()
    ))
}

async fn send(
    node: &Node,
    entry: &Sending,
    offered: &mut bool,
    console: &mut Console,
) -> Result<TransferReceipt> {
    let (recovery, id) = (node.net.recovery(), Id::parse(&entry.peer)?);
    let channel = file_channel(&entry.token);
    let mut job = recovery
        .transfer(&key(&entry.token), id, &channel, &entry.path, None)
        .await?;
    if let Some(receipt) = job.receipt()? {
        // An earlier run finished but could not clean up.
        return Ok(receipt);
    }
    // The transfer reads the content itself, and ends if it is not the one from before.
    let (checked, read) = (entry.clone(), entry.sha256.is_none());
    tokio::task::spawn_blocking(move || verify_queued_file(&checked, read))
        .await
        .map_err(|_| Error::State)??;
    let peer = node.net.peer(id)?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match exchange(node, &peer, entry, &mut job, offered, console).await {
            Ok(receipt) => return Ok(receipt),
            Err(Failure::Network(Error::Denied)) if entry.sha256.is_some() => {
                let recheck = entry.clone();
                let still_matches =
                    tokio::task::spawn_blocking(move || verify_queued_file(&recheck, true))
                        .await
                        .map_err(|_| Error::State)?;
                return match still_matches {
                    Err(e) => Err(e),
                    Ok(()) => Err(Error::Denied.into()),
                };
            }
            Err(e) if e.passing() && attempt < 5 => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Drops the record of a transfer that never began. The network keeps only a
/// few of them, and files that cannot be sent must not use them up for others.
async fn forget_unused(node: &Node, entry: &Sending) {
    let (recovery, key) = (node.net.recovery(), key(&entry.token));
    let Ok(all) = recovery.inventory().await else {
        return;
    };
    // The digest comes first in every transfer.
    let unused = |item: &leynet_host::WorkItem| item.key == key && item.details.sha256.is_none();
    if all.items.iter().any(unused) {
        let _ = recovery.abandon(&key).await;
    }
}

/// Which other files cannot go to this device either. `None` if there is only a
/// problem with this one. What a device says about itself, and not about one file,
/// begins with "That device".
fn trouble(node: &Node, entry: &Sending, e: &Failure) -> Option<Trouble> {
    let status = Id::parse(&entry.peer).and_then(|id| node.net.peer(id)?.status());
    if status.is_ok_and(|status| !status.online) {
        return Some(Trouble::Away);
    }
    let Failure::Message(text) = e else {
        return None;
    };
    if [NO_ROOM, NO_ROOM_NOW, TOO_LARGE].contains(&&**text) {
        // A disk without room for a small file has none for anything.
        let least = if entry.size <= SMALL { 0 } else { entry.size };
        return Some(Trouble::From(least));
    }
    let refused = text.starts_with("That device") || text.ends_with("is not running leynet up.");
    refused.then_some(Trouble::From(0))
}

async fn exchange(
    node: &Node,
    peer: &Peer,
    entry: &Sending,
    job: &mut leynet_host::TransferJob,
    offered: &mut bool,
    console: &mut Console,
) -> Result<TransferReceipt> {
    let meta = named(&entry.path, std::fs::metadata(&entry.path))?;
    let offer = Call::Offer(Offer::new(entry, &meta));
    node.ask(peer, &peer.status()?, &offer).await?;
    *offered = true;
    if let Some(expected) = entry.sha256 {
        job.bind_content(entry.size, expected.bytes()).await?;
    }
    let control = TransferControl::default();
    let mut progress = control.progress();
    let work = job.run(&control, 1);
    tokio::pin!(work);
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            result = &mut work => return Ok(result?),
            _ = timer.tick() => {
                if progress.has_changed().unwrap_or(false) {
                    let now = *progress.borrow_and_update();
                    let name = entry.display_name();
                    console.emit(Event::Progress { name, bytes: now.bytes, total: now.total }).await?;
                }
            }
        }
    }
}

/// Sends what earlier commands left, for as long as `leynet up` runs. Each device
/// gets one file after the other, or a few that are not large at once, and takes
/// turns with the others.
pub async fn keep_sending(node: Arc<Node>) -> Result<()> {
    if let Some(damage) = node.transfers.damage() {
        eprintln!("{damage}");
        // Everything else goes on. This would end with its first part.
        return std::future::pending().await;
    }
    let mut sending = tokio::task::JoinSet::new();
    let (mut busy, mut turns, mut turn) = (BTreeSet::new(), HashMap::new(), 0u64);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            Some(done) = sending.join_next(), if !sending.is_empty() => {
                let peer: String = done.map_err(|_| Error::State)?;
                busy.remove(&peer);
            }
        }
        let online = node.devices()?.into_iter().filter(|d| d.online);
        let mut free: Vec<_> = online.map(|d| d.id).collect();
        free.retain(|id| !busy.contains(id));
        free.sort_by_key(|id| turns.get(id).copied());
        for peer in free {
            if sending.len() >= node.parallelism() {
                break;
            }
            let Some(entry) = node.transfers.next(&peer)? else {
                continue;
            };
            turn += 1;
            turns.insert(peer.clone(), turn);
            busy.insert(peer.clone());
            let node = node.clone();
            sending.spawn(async move {
                send_unasked(&node, &entry).await;
                peer
            });
        }
    }
}

/// Sends a file that no command waits for, and says what happened.
async fn send_unasked(node: &Node, entry: &Sending) {
    let mut sent = Vec::new();
    let done = deliver_some(node, entry, &mut sent, &mut Console::Quiet).await;
    for entry in sent {
        eprintln!("Sent {} to {}.", entry.display_name(), entry.device);
    }
    let Err(e) = done else {
        return;
    };
    let (name, device) = (entry.display_name(), &entry.device);
    match node.transfers.rest(entry, trouble(node, entry, &e)) {
        Ok(0) | Err(_) => {}
        Ok(1) => eprintln!("{name} is waiting: {e}"),
        Ok(n) => eprintln!("{n} files for {device} are waiting, such as {name}: {e}"),
    }
}

/// Tell the other device that a cancelled file is not coming, so that it frees
/// the space. False if it cannot be reached now.
pub async fn withdraw(node: &Node, entry: &Sending) -> bool {
    let state = node.transfers.state();
    if !state.is_ok_and(|mut state| state.begun.remove(&entry.token)) {
        // It has never heard of this file.
        return true;
    }
    let tell = async {
        let peer = node.net.peer(Id::parse(&entry.peer)?)?;
        let call = Call::Withdraw {
            token: entry.token.clone(),
        };
        node.ask(&peer, &peer.status()?, &call).await
    };
    tokio::time::timeout(Duration::from_secs(6), tell)
        .await
        .is_ok_and(|told| told.is_ok())
}

/// Forget an unfinished transfer.
pub async fn cancel(node: &Node, entry: &Sending) -> Result<()> {
    let _running = node
        .transfers
        .start(&entry.token)?
        .ok_or("That file is on its way now. Stop leynet up first.")?;
    let begun = match node.net.recovery().abandon(&key(&entry.token)).await {
        Ok(()) => true,
        // It never started, or it finished without cleaning up.
        Err(Error::State) => false,
        Err(e) => return Err(e.into()),
    };
    node.transfers.finish(&[&entry.token], false)?;
    if begun {
        node.transfers.state()?.begun.insert(entry.token.clone());
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// The client's own files as version 1 writes them. Keep this text when a
    /// later version adds another.
    #[test]
    fn files_of_version_1_open() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let write = |name, text| std::fs::write(folder.path().join(name), text);
        write(
            "settings.json",
            r#"{"format_version":1,"meeting":"meet.example.com","lan":false,"stun":null,"offline_hours":24}"#,
        )?;
        write(
            "transfers.json",
            r#"{"format_version":1,"sending":[{"token":"00112233445566778899aabbccddeeff","peer":"0011223344556677","device":"laptop","path":"/tmp/photo.jpg","size":7,"modified":1766400000000}],"receiving":[{"token":"ffeeddccbbaa99887766554433221100","peer":"0011223344556677","path":"/tmp/inbox/a.txt","size":5,"finished":null}]}"#,
        )?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let settings = home.settings()?;
        assert_eq!(settings.meeting.as_deref(), Some("meet.example.com"));
        assert_eq!(settings.offline_hours, 24);
        let transfers = Transfers::open(&home)?;
        let found = transfers.select(&["0011".into()])?;
        assert_eq!((found[0].name(), found[0].size), ("photo.jpg", 7));
        assert_eq!(transfers.incoming()?[0].path, Path::new("/tmp/inbox/a.txt"));
        let file = folder.path().join("transfers.json");
        let read_version = || -> Result<u32> {
            let text = std::fs::read(&file)?;
            let first = text.split(|b| *b == b'\n').next().unwrap_or_default();
            Ok(serde_json::from_slice::<Header>(first)?.format_version)
        };
        assert_eq!(read_version()?, 1);
        assert!(!transfers.discard(&transfers.incoming()?[0].id())?);
        assert_eq!(read_version()?, VERSION);
        let restored = Transfers::open(&home)?;
        assert!(restored.incoming()?.is_empty());
        assert_eq!(restored.sending()?.len(), 1);
        // One of version 2.
        write(
            "transfers.json",
            r#"{"format_version":2,"sending":[],"receiving":[{"token":"ffeeddccbbaa99887766554433221100","peer":"0011223344556677","path":"/tmp/inbox/a.txt","size":5,"digest":null,"discarded":false,"offered":1766400000,"finished":null}]}"#,
        )?;
        assert_eq!(Transfers::open(&home)?.incoming()?.len(), 1);
        for unknown in [
            r#"{"format_version":4}"#,
            r#"{"format_version":3,"sending":[],"receiving":[{"token":"a","peer":"b","path":"/c","size":1,"finished":null}]}"#,
        ] {
            write("transfers.json", unknown)?;
            assert!(Transfers::open(&home).is_err());
        }
        Ok(())
    }

    const PEER: &str = "0011223344556677";
    pub fn laptop() -> Status {
        serde_json::from_value(serde_json::json!({
            "id": PEER, "name": "laptop", "address": "", "ipv6": "", "mac": "",
            "online": true, "gateway": false, "path_revision": 0, "service_grant": false,
            "automatic": false, "relayed": false, "access": "services",
        }))
        .expect("status")
    }
    fn entry(name: &str, folder: Option<&str>) -> Sending {
        use sha2::{Digest, Sha256};
        Sending {
            token: hex::encode(&Sha256::digest(name)[..16]),
            peer: PEER.into(),
            device: "laptop".into(),
            path: Path::new("/photos").join(name),
            size: 7,
            modified: 8,
            sha256: Some(Sha::of(name.as_bytes())),
            folder: folder.map(str::to_owned),
            planned: true,
        }
    }
    fn names(all: &[Sending]) -> Vec<&str> {
        all.iter().map(Sending::name).collect()
    }

    /// Before, each of these files had the whole list written again.
    #[test]
    fn each_of_many_files_costs_a_line() -> Result<()> {
        const MANY: usize = 20_000;
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let list = folder.path().join("transfers.json");
        let size = || std::fs::metadata(&list).map(|meta| meta.len());
        let transfers = Transfers::open(&home)?;
        let all: Vec<_> = (0..MANY)
            .map(|n| entry(&format!("{n}.jpg"), Some("photos")))
            .collect();
        drop(transfers.queue(&all)?);
        let full = size()?;
        assert!(full < 300 * MANY as u64, "{full}");
        for entry in &all[..500] {
            let before = size()?;
            transfers.finish(&[&entry.token], true)?;
            assert!(size()? - before < 60, "one short line");
        }
        for entry in &all[500..MANY - 2] {
            assert!(
                transfers
                    .next(PEER)?
                    .is_some_and(|next| next.token == entry.token)
            );
            transfers.finish(&[&entry.token], true)?;
        }
        assert!(size()? < 200 * SLACK as u64, "what is over takes no room");
        for transfers in [&transfers, &Transfers::open(&home)?] {
            assert_eq!(names(&transfers.sending()?), ["19998.jpg", "19999.jpg"]);
        }
        let state = transfers.state()?;
        assert_eq!((state.list.paths.len(), state.list.tokens.len()), (2, 2));
        Ok(())
    }

    #[test]
    fn truncated_tail_recovers_while_damaged_history_fails_closed() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let list = folder.path().join("transfers.json");
        let transfers = Transfers::open(&home)?;
        let entries = ["a", "b", "c"].map(|name| entry(name, None));
        drop(transfers.queue(&entries)?);
        let whole = std::fs::read(&list)?;
        let last = whole[..whole.len() - 1].iter().rposition(|b| *b == b'\n');
        let third = 1 + last.ok_or("lines")?;
        // An uncommitted incomplete tail (missing newline, prior history intact)
        // drops only the partial tail across cold reopens and rewrites cleanly on mutation.
        for (end, left) in [
            (whole.len() - 1, 2),
            (whole.len() - 9, 2),
            (third + 1, 2),
            (third, 2),
        ] {
            std::fs::write(&list, &whole[..end])?;
            for _ in 0..2 {
                let reopened = Transfers::open(&home)?;
                assert!(reopened.damage().is_none());
                assert_eq!(reopened.sending()?.len(), left);
            }
            assert_eq!(std::fs::read(&list)?, &whole[..end]);
            let transfers = Transfers::open(&home)?;
            drop(transfers.queue(&[entry("d", None)])?);
            assert_eq!(names(&Transfers::open(&home)?.sending()?), ["a", "b", "d"]);
        }

        // Helper: verify a damaged journal fails closed across TWO cold reopens,
        // preserves `transfers.json` untouched on disk, dispatches nothing, and
        // never leaks private filenames, paths, tokens, or peer IDs.
        let assert_quarantined = |bytes: &[u8], expected_line: usize| -> Result<()> {
            std::fs::write(&list, bytes)?;
            for _ in 0..2 {
                let reopened = Transfers::open(&home)?;
                let msg = reopened.damage().ok_or("expected damage")?;
                assert!(msg.contains(&format!("line {expected_line}")), "{msg}");
                for secret in [
                    "/photos",
                    "secret-file",
                    PEER,
                    &entries[0].token,
                    &entries[1].token,
                ] {
                    assert!(!msg.contains(secret), "leaked {secret:?} in {msg}");
                }
                assert!(reopened.sending().is_err());
                assert!(reopened.incoming().is_err());
                assert!(reopened.select(&[]).is_err());
                assert!(reopened.next(PEER).is_err());
                assert!(reopened.queue(&[entry("d", None)]).is_err());
                assert!(reopened.tidy().is_err());
            }
            assert_eq!(
                std::fs::read(&list)?,
                bytes,
                "original journal must stay untouched"
            );
            Ok(())
        };

        // 1. Damaged interior line between additions.
        let mut interior_junk = whole[..third].to_vec();
        interior_junk.extend_from_slice(b"\0\0\0\n");
        interior_junk.extend_from_slice(&whole[third..]);
        assert_quarantined(&interior_junk, 4)?;

        // 2. Damaged interior cancellation record (must NEVER resurrect cancelled send!).
        std::fs::write(&list, &whole)?;
        let transfers = Transfers::open(&home)?;
        transfers.finish(&[&entries[0].token], false)?;
        transfers.finish(&[&entries[1].token], false)?;
        let with_cancels = std::fs::read(&list)?;
        let mut lines: Vec<&[u8]> = with_cancels.split_inclusive(|b| *b == b'\n').collect();
        // Line 5 (index 4) is the first cancellation; corrupt it while keeping newline.
        lines[4] = b"{\"sent\":\"corrupted\n";
        let damaged_cancel: Vec<u8> = lines.concat();
        assert_quarantined(&damaged_cancel, 5)?;

        // 3. Single hex-digit bit-flip inside cancellation token (valid JSON, unknown token).
        let mut flipped_lines: Vec<Vec<u8>> = with_cancels
            .split_inclusive(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        let bad_token = format!("{{\"sent\":\"{}\"}}\n", "f".repeat(32));
        flipped_lines[4] = bad_token.into_bytes();
        let flipped_cancel: Vec<u8> = flipped_lines.concat();
        assert_quarantined(&flipped_cancel, 5)?;

        // 4. Damaged header. Whoever cannot read it knows nothing about the rest.
        let mut damaged_header = whole.clone();
        damaged_header[..4].fill(0);
        assert_quarantined(&damaged_header, 1)?;

        // 5. Damaged last committed line (still newline-terminated).
        let mut bad_last: Vec<Vec<u8>> = with_cancels
            .split_inclusive(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        let last_idx = bad_last.len() - 1;
        bad_last[last_idx] = b"{\"sent\":not-json}\n".to_vec();
        let damaged_last: Vec<u8> = bad_last.concat();
        assert_quarantined(&damaged_last, last_idx + 1)?;
        Ok(())
    }

    #[test]
    fn queued_transfer_detects_content_change_even_when_size_and_mtime_match() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let fixed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Small file (<= SMALL)
        let files = tempfile::tempdir()?;
        let small = files.path().join("small.txt");
        std::fs::write(&small, b"1234567")?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&small)?
            .set_modified(fixed)?;
        let planned_small = transfers.plan(&laptop(), &small, None)?;
        assert_eq!(planned_small.sha256, Some(Sha::of(b"1234567")));
        drop(transfers.queue(std::slice::from_ref(&planned_small))?);
        assert!(read_small(&planned_small).is_ok());

        // Replace bytes with same length AND restore exact mtime.
        std::fs::write(&small, b"ABCDEFG")?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&small)?
            .set_modified(fixed)?;
        let err = read_small(&planned_small)
            .err()
            .ok_or("expected changed error for small file")?
            .to_string();
        assert!(err.contains("has changed or is gone"), "{err}");
        // Re-planning produces a new token bound to the new content.
        let replanned = transfers.plan(&laptop(), &small, None)?;
        assert_ne!(replanned.token, planned_small.token);
        assert_eq!(replanned.sha256, Some(Sha::of(b"ABCDEFG")));

        // Large file (> SMALL)
        let large = files.path().join("large.bin");
        let original = vec![0x11u8; (SMALL as usize) + 1024];
        let replacement = vec![0x22u8; (SMALL as usize) + 1024];
        std::fs::write(&large, &original)?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&large)?
            .set_modified(fixed)?;
        let planned_large = transfers.plan(&laptop(), &large, None)?;
        assert_eq!(planned_large.sha256, Some(Sha::of(&original)));
        verify_queued_file(&planned_large, true)?;
        std::fs::write(&large, &replacement)?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&large)?
            .set_modified(fixed)?;
        let err = verify_queued_file(&planned_large, true)
            .err()
            .ok_or("expected changed error for large file")?
            .to_string();
        assert!(err.contains("has changed or is gone"), "{err}");
        Ok(())
    }

    #[test]
    fn receive_offer_rejects_device_keys_and_accepts_ordinary_files() -> Result<()> {
        let offer = |name: &str, size: u64| Offer {
            name: name.into(),
            size,
            token: "00112233445566778899aabbccddeeff".into(),
            folder: None,
            modified: 1,
            executable: false,
        };
        for (name, size) in [
            ("identity.key", 32),
            ("Identity.KEY", 32),
            ("identity.enc", 96),
            ("identity.next", 32),
            ("identity.next", 96),
        ] {
            let err = offer(name, size)
                .check(1024)
                .err()
                .ok_or("expected key offer refusal")?
                .to_string();
            assert!(err.contains(KEY), "{name} ({size}): {err}");
        }
        offer("identity.key", 33).check(1024)?;
        offer("report.txt", 32).check(1024)?;
        Ok(())
    }

    #[test]
    fn a_command_gets_all_its_files_on_the_list_or_none() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        // Nothing in the home of any device can be sent.
        let files = tempfile::tempdir()?;
        let file = files.path().join("a.txt");
        std::fs::write(&file, "text")?;
        let plan = |folder: Option<&str>| transfers.plan(&laptop(), &file, folder);
        let first = plan(None)?;
        assert!(
            transfers.sending()?.is_empty(),
            "the next file may be missing"
        );
        drop(transfers.queue(&[first.clone(), first.clone()])?);
        assert_eq!(transfers.sending()?.len(), 1);
        // The same file again continues, unless it is another version of it.
        assert_eq!(plan(None)?.token, first.token);
        assert_ne!(plan(Some("notes"))?.token, first.token);
        std::fs::write(&file, "longer text")?;
        assert_ne!(plan(None)?.token, first.token);
        // Somebody sent it in the meantime. Then it does not come back.
        let known = plan(Some("notes"))?;
        drop(transfers.queue(std::slice::from_ref(&known))?);
        let again = plan(Some("notes"))?;
        transfers.finish(&[&known.token], true)?;
        drop(transfers.queue(&[again])?);
        assert_eq!(transfers.sending()?.len(), 1);

        let many: Vec<_> = (0..MAX_SENDING)
            .map(|n| entry(&n.to_string(), None))
            .collect();
        assert!(transfers.queue(&many).is_err());
        assert_eq!(transfers.sending()?.len(), 1);
        drop(transfers.queue(&many[1..])?);
        assert_eq!(transfers.sending()?.len(), MAX_SENDING);
        Ok(())
    }

    #[test]
    fn a_folder_stands_for_all_its_files() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let all = [
            entry("a", Some("photos")),
            entry("b", Some("photos/day1")),
            entry("c", Some("photos-old")),
            entry("d", None),
        ];
        drop(transfers.queue(&all)?);
        let select = |ids: &[&str]| {
            let ids: Vec<_> = ids.iter().map(|id| (*id).to_owned()).collect();
            transfers.select(&ids)
        };
        assert_eq!(names(&select(&["photos"])?), ["a", "b"]);
        assert_eq!(names(&select(&["photos/day1/"])?), ["b"]);
        assert_eq!(
            names(&select(&[all[3].short(), "photos", "photos"])?),
            ["d", "a", "b"]
        );
        assert_eq!(select(&[])?.len(), 4);
        for unknown in ["photo", "a", "", "/", &all[3].token[..3], "ffffffff"] {
            assert!(select(&[unknown]).is_err(), "{unknown:?}");
        }
        Ok(())
    }

    #[test]
    fn nobody_starts_a_file_that_somebody_else_has() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let all = ["a", "b", "c"].map(|name| entry(name, None));
        let next = || -> Result<Option<String>> {
            Ok(transfers.next(PEER)?.map(|entry| entry.name().to_owned()))
        };
        let queue = transfers.queue(&all[..2])?;
        drop(transfers.queue(&all)?);
        assert_eq!(next()?.as_deref(), Some("c"));
        let running = transfers.start(&all[2].token)?.ok_or("free")?;
        assert!(transfers.start(&all[2].token)?.is_none() && next()?.is_none());
        drop((queue, running));
        assert_eq!(next()?.as_deref(), Some("a"));
        assert!(transfers.next("another")?.is_none());

        // One that cannot be sent does not hold up the others, and is named once.
        let everything = Trouble::From(0);
        assert_eq!(transfers.rest(&all[0], None)?, 1);
        assert_eq!(next()?.as_deref(), Some("b"));
        assert_eq!(transfers.rest(&all[0], None)?, 0);
        // The device refuses all of them. A command need not try each one.
        assert_eq!(transfers.rest(&all[1], Some(everything))?, 3);
        let queue = transfers.queue(&all)?;
        assert_eq!(transfers.given_up(&all[0])?, None);
        transfers.refuse(PEER, everything)?;
        assert_eq!(transfers.given_up(&all[1])?, Some(2));
        assert_eq!(transfers.given_up(&all[2])?, Some(0));
        drop(queue);
        assert_eq!((next()?, transfers.given_up(&all[1])?), (None, None));
        // Asking again is a reason to try again.
        drop(transfers.queue(&all)?);
        assert_eq!(next()?.as_deref(), Some("b"));
        // A device that was away is tried as soon as it is back.
        transfers.refuse(PEER, Trouble::Away)?;
        assert_eq!(next()?.as_deref(), Some("b"));
        let over = Instant::now();
        let list = |change: fn(&mut List, Instant, &str)| -> Result<()> {
            change(&mut transfers.state()?.list, over, &all[0].token);
            Ok(())
        };
        list(|list, over, token| list.touch(token, |item| item.rests = Some(over)))?;
        assert_eq!(next()?.as_deref(), Some("a"));
        Ok(())
    }

    /// A disk that is almost full still takes what fits.
    #[test]
    fn only_files_that_are_too_large_wait_for_room() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let sized = |name: &str, size| Sending {
            size,
            ..entry(name, None)
        };
        let all = [("film", 900), ("clip", 500), ("photo", 100), ("song", 499)];
        let all = all.map(|(name, size)| sized(name, size));
        let queue = transfers.queue(&all)?;
        transfers.refuse(PEER, Trouble::From(900))?;
        transfers.refuse(PEER, Trouble::From(500))?;
        transfers.refuse(PEER, Trouble::From(900))?;
        assert_eq!(transfers.given_up(&all[2])?, None);
        assert_eq!(transfers.given_up(&all[1])?, Some(1), "with the film");
        assert_eq!(transfers.given_up(&all[0])?, Some(0));
        drop(queue);
        transfers.refuse(PEER, Trouble::From(500))?;
        for name in ["photo", "song"] {
            let next = transfers.next(PEER)?.ok_or("one that fits")?;
            assert_eq!(next.name(), name);
            transfers.finish(&[&next.token], true)?;
        }
        assert!(transfers.next(PEER)?.is_none());
        assert_eq!(transfers.rest(&all[0], Some(Trouble::From(500)))?, 2);
        // After a while the first one gets another chance.
        if let Some(problem) = transfers.state()?.problems.get_mut(PEER) {
            problem.since -= REST;
        }
        assert_eq!(names(transfers.next(PEER)?.as_slice()), ["film"]);
        Ok(())
    }

    #[test]
    fn small_files_travel_together_and_belong_to_one_sender() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let sized = |name: &str, size| Sending {
            size,
            ..entry(name, None)
        };
        let mut all = vec![
            sized("one", 10),
            sized("large", SMALL + 1),
            sized("two", SMALL),
            sized("busy", 10),
            sized("three", SMALL - 4000),
            sized("four", 10),
        ];
        let other = Sending {
            peer: "00000000000000aa".into(),
            ..sized("other", 10)
        };
        all.insert(1, other);
        drop(transfers.queue(&all)?);
        let busy = transfers.start(&all[4].token)?.ok_or("free")?;
        let beside = |first: &Sending, most: usize| -> Result<Vec<Vec<String>>> {
            let running = transfers.start(&first.token)?.ok_or("free")?;
            let found = transfers.parcels(first, most)?;
            for parcel in &found {
                for entry in &parcel.entries {
                    assert!(transfers.start(&entry.token)?.is_none(), "it is taken");
                }
                let size: usize = parcel.entries.iter().map(Sending::bulk).sum();
                assert!(size <= TOGETHER || parcel.entries.len() == 1);
            }
            let names = |parcel: Parcel| -> Vec<_> {
                let all = parcel.entries.iter();
                all.map(|entry| entry.name().to_owned()).collect()
            };
            drop(running);
            Ok(found.into_iter().map(names).collect())
        };
        let together = |first| Ok::<_, Failure>(beside(first, 1)?.concat());
        // The larger ones are overtaken, and what does not fit is next.
        assert_eq!(together(&all[0])?, ["one", "two"]);
        assert_eq!(together(&all[3])?, ["two"]);
        assert_eq!(together(&all[5])?, ["three", "four"]);
        assert_eq!(
            beside(&all[0], 9)?.concat(),
            ["one", "two", "three", "four"]
        );
        assert_eq!(beside(&all[0], 9)?.len(), 2);
        drop(busy);
        // What a command asked for is left to that, and to nobody else.
        let queue = transfers.queue(&all[..1])?;
        assert_eq!(together(&all[0])?, ["one"]);
        let more = transfers.queue(&all[3..5])?;
        assert_eq!(together(&all[0])?, ["one", "two", "busy"]);
        assert_eq!(together(&all[5])?, ["three", "four"]);

        // Each command hears once what became of its files, however many there are.
        transfers.finish(&[&all[0].token, &all[3].token, &all[6].token], true)?;
        let told = || -> Result<usize> { Ok(transfers.state()?.delivered.len()) };
        assert_eq!(told()?, 2);
        drop(queue);
        assert_eq!(told()?, 1);
        drop(more);
        assert_eq!(told()?, 0);
        Ok(())
    }

    #[test]
    fn a_large_file_is_sent_alone_and_others_beside_each_other() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let sizes = [
            MEDIUM,
            10,
            MEDIUM + 1,
            SMALL + 1,
            SMALL + 2,
            SMALL + 3,
            1 << 40,
        ];
        let all: Vec<_> = (0..)
            .zip(sizes)
            .map(|(n, size)| Sending {
                size,
                ..entry(&format!("{n}"), None)
            })
            .collect();
        drop(transfers.queue(&all)?);
        for (first, most, beside) in [
            (0, 1, &["0"][..]),
            (0, 4, &["0", "3", "4", "5"]),
            (0, 3, &["0", "3", "4"]),
            (1, 4, &["1"]),
            (2, 4, &["2"]),
            (5, 4, &["5"]),
            (6, 4, &["6"]),
        ] {
            let _running = transfers.start(&all[first].token)?.ok_or("free")?;
            let found = transfers.parcels(&all[first], most)?;
            assert!(found.iter().all(|parcel| parcel.entries.len() == 1));
            let found: Vec<_> = found.iter().map(|p| p.entries[0].name()).collect();
            assert_eq!(found, beside);
        }
        assert_eq!(transfers.state()?.list.idle.len(), all.len(), "free again");
        Ok(())
    }

    #[test]
    fn a_message_has_only_files_that_have_not_changed() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let transfers = Transfers::open(&home)?;
        let mut all = Vec::new();
        for name in ["a", "b", "c"] {
            let path = folder.path().join(name);
            std::fs::write(&path, format!("text {name}"))?;
            all.push(transfers.plan(&laptop(), &path, Some("notes/new"))?);
        }
        std::fs::write(folder.path().join("b"), "another text")?;
        let (packed, call) = pack(all.clone())?;
        assert_eq!(names(&packed), ["a", "c"]);
        let Call::Pack { files, data } = Call::read(&call.encoded()?)? else {
            panic!("small files");
        };
        assert_eq!(data, b"text atext c");
        assert_eq!((&*files[1].name, files[1].size), ("c", 6));
        assert_eq!(files[1].modified, all[2].modified);
        let e = pack(all[1..].to_vec()).err().ok_or("it has changed")?;
        assert!(e.to_string().contains("has changed or is gone"), "{e}");
        // The largest message still fits, whatever the names are.
        let long = Sending {
            path: folder.path().join("\u{e9}".repeat(100)),
            size: u64::MAX,
            modified: u64::MAX,
            folder: Some(vec!["n".repeat(99); 6].join("/")),
            ..all[0].clone()
        };
        let meta = std::fs::metadata(folder.path())?;
        let mut offer = Offer::new(&long, &meta);
        offer.executable = true;
        let text = serde_json::to_vec(&offer)?.len() + 2;
        let bulk = Sending { size: 0, ..long }.bulk();
        assert!(text < bulk && bulk - text < 90, "{text} of {bulk}");
        Ok(())
    }
}
