//! What two devices say to each other: "what changed since" and "send me this
//! file". Each side asks for itself.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use leynet_host::{Error, Request, Responses, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::disk::{DiskStamp, Part, Temp};
use super::entry::{Device, Sha, Summary, SyncEntry, validate_entry, validate_rel_path};
use super::room::Promise;
use super::{Folder, blocking};
use crate::Result;
use crate::node::Node;

const PROTOCOL_VERSION: u32 = 1;
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 4 * 1024;
/// About how much of a list goes into one answer.
const PAGE: usize = 1024 * 1024;
const MAX_PAGE_BYTES: usize = 2 * PAGE;
const CHUNK_SIZE: usize = 32 * 1024;
/// A file up to this size is read, received and written at once.
const SMALL: u64 = 64 * 1024;
/// How long a device waits for news before it says that there are none.
pub const HOLD: Duration = Duration::from_secs(25);
/// Longest silence in an answer that has not ended. A change of path can lose
/// an answer, and asking again is quick.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes per second that a connection must manage on average.
const SLOWEST: u64 = 8 * 1024;
/// Files that one folder sends at the same time.
const SENDING: usize = 64;

/// A place in the history of a list. The epoch changes with every start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub epoch: u64,
    pub revision: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op", deny_unknown_fields)]
enum SyncRequest {
    Changes {
        /// Where the last answer ended.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<Cursor>,
        /// The asking device's own list in short. The answer then leaves out
        /// the parts that are the same.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<Summary>,
        /// How long the answer may wait until there is something to say.
        #[serde(default)]
        wait_ms: u32,
    },
    Fetch {
        rel_path: String,
        expected_sha256: Sha,
        /// The bytes that the asking device already has.
        #[serde(default)]
        offset: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    device_id: Device,
    cursor: Cursor,
    more: bool,
}

#[derive(Serialize)]
struct PageOut<'a> {
    header: Header,
    entries: BTreeMap<&'a str, &'a SyncEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageIn {
    header: Header,
    entries: BTreeMap<String, SyncEntry>,
}

/// A part of what changed on another device.
#[derive(Debug)]
pub struct Page {
    pub cursor: Cursor,
    pub more: bool,
    pub entries: BTreeMap<String, SyncEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
enum FetchHeader {
    Ok { size: u64, sha256: Sha },
    NotFound,
    Changed,
    Refused { reason: String },
}

// ---------------------------------------------------------------------------
// The answering side
// ---------------------------------------------------------------------------

pub fn service_name(device: Device, folder: &str) -> String {
    format!("leynet.sync.v1.{device}.{folder}")
}

pub async fn serve(node: Arc<Node>, folder: Arc<Folder>, allowed: BTreeSet<Id>) -> Result<()> {
    let services = node.net.serve(&service_name(folder.own, &folder.name));
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };
    let sending = Arc::new(tokio::sync::Semaphore::new(SENDING));
    // They end together with this task.
    let mut answers = JoinSet::new();
    loop {
        while answers.try_join_next().is_some() {}
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let id = request.peer().id();
        if !allowed.is_empty() && !allowed.contains(&id) {
            continue;
        }
        let peer = Device::from(id);
        let (folder, node, sending) = (folder.clone(), node.clone(), sending.clone());
        answers.spawn(async move {
            let right = format!("sync:{}", folder.name);
            let permitted = || node.grants.permits(id, &right);
            if !permitted() {
                return;
            }
            // A large file can take longer than the right to have it.
            tokio::select! {
                () = answer(folder, peer, request, &sending, permitted) => {}
                () = node.grants.ended(id, &right) => {}
            }
        });
    }
}

async fn answer(
    folder: Arc<Folder>,
    peer: Device,
    request: Request,
    sending: &tokio::sync::Semaphore,
    permitted: impl Fn() -> bool,
) {
    if request.body.len() > MAX_REQUEST_BYTES {
        return;
    }
    match serde_json::from_slice(&request.body) {
        Ok(SyncRequest::Changes {
            after,
            summary,
            wait_ms,
        }) => {
            let wait = HOLD.min(Duration::from_millis(wait_ms.into()));
            tell_changes(folder, peer, request, (after, summary, wait), permitted).await;
        }
        Ok(SyncRequest::Fetch {
            rel_path,
            expected_sha256,
            offset,
        }) => {
            // A device that asks for too much at once waits. Nothing is lost.
            if let Ok(_permit) = sending.acquire().await {
                send_file(&folder, request, rel_path, expected_sha256, offset).await;
            }
        }
        Err(_) => {}
    }
}

/// What one answer says, ready to send.
struct Answer {
    page: Vec<u8>,
    after: u64,
    news: bool,
}

impl Folder {
    fn page(
        &self,
        peer: Device,
        after: Option<Cursor>,
        summary: Option<&Summary>,
    ) -> Result<Answer> {
        self.ensure_not_home()?;
        let mut state = self.state.blocking_lock();
        let known = after.is_some_and(|c| c.epoch == self.epoch);
        // After a restart the revisions count from the start again. The other
        // device sees the new epoch and asks again with a summary.
        let lost = after.is_some() && !known;
        let from = after.filter(|_| known).map_or(0, |c| c.revision);
        let own = summary.map(|_| state.summary().clone());
        let mut header = Header {
            version: PROTOCOL_VERSION,
            device_id: self.own,
            cursor: Cursor {
                epoch: self.epoch,
                revision: from,
            },
            more: lost,
        };
        let (mut entries, mut weight) = (BTreeMap::new(), 0);
        if !lost {
            for (path, record) in state.index.since(from) {
                if weight > PAGE {
                    header.more = true;
                    break;
                }
                header.cursor.revision = record.revision;
                let same = match (summary, &own) {
                    (Some(theirs), Some(own)) => !own.differs(theirs, Summary::part(path)),
                    // It sent this entry itself.
                    _ => known && record.from == Some(peer),
                };
                if !same {
                    weight += record.entry.weight(path);
                    entries.insert(path, &record.entry);
                }
            }
        }
        let (after, news) = (header.cursor.revision, header.more || !entries.is_empty());
        let page = serde_json::to_vec(&PageOut { header, entries })?;
        Ok(Answer { page, after, news })
    }
}

async fn tell_changes(
    folder: Arc<Folder>,
    peer: Device,
    mut request: Request,
    (mut after, summary, wait): (Option<Cursor>, Option<Summary>, Duration),
    permitted: impl Fn() -> bool,
) {
    let end = Instant::now() + wait;
    let mut news = folder.latest.subscribe();
    let summary = summary.map(Arc::new);
    // Without a place in the history the answer tells where it starts.
    let first = after.is_none() || summary.is_some();
    let answer = loop {
        news.borrow_and_update();
        let (looking, short, from) = (folder.clone(), summary.clone(), after);
        let page = blocking(move || looking.page(peer, from, short.as_deref())).await;
        let Ok(answer) = page else { return };
        if first || answer.news || Instant::now() >= end {
            break answer;
        }
        if let Some(cursor) = &mut after {
            cursor.revision = answer.after;
        }
        tokio::select! {
            _ = request.cancelled() => return,
            _ = tokio::time::sleep_until(end) => {}
            changed = news.changed() => if changed.is_err() { return },
        }
    };
    // The device can have lost its access while it waited.
    if !permitted() {
        return;
    }
    for slice in answer.page.chunks(CHUNK_SIZE) {
        if request.chunk(slice).await.is_err() {
            return;
        }
    }
    let _ = request.finish().await;
}

async fn send_file(
    folder: &Arc<Folder>,
    mut request: Request,
    path: String,
    expected: Sha,
    offset: u64,
) {
    let opening = folder.clone();
    let opened = blocking(move || Ok(opening.open_to_send(&path, &expected, offset))).await;
    let Ok(opened) = opened else { return };
    let (header, source) = match opened {
        Ok((size, source)) => {
            let sha256 = expected;
            (FetchHeader::Ok { size, sha256 }, Some((size, source)))
        }
        Err(header) => (header, None),
    };
    let Ok(header) = serde_json::to_vec(&header) else {
        return;
    };
    let Some((size, source)) = source else {
        let _ = request.respond(header).await;
        return;
    };
    if request.chunk(header).await.is_err() {
        return;
    }
    let file = match source {
        Source::File(file) => file,
        Source::Rest(data) => {
            for chunk in data.chunks(CHUNK_SIZE) {
                if request.chunk(chunk).await.is_err() {
                    return;
                }
            }
            let _ = request.finish().await;
            return;
        }
    };
    let mut file = tokio::fs::File::from_std(file);
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut sent = offset;
    loop {
        let n = match file.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return,
        };
        sent = sent.saturating_add(n as u64);
        let chunk = buffer.get(..n).unwrap_or_default();
        if sent > size || request.chunk(chunk).await.is_err() {
            return;
        }
    }
    if sent == size {
        let _ = request.finish().await;
    }
}

/// Where the content comes from that a device asked for.
enum Source {
    /// All that it still needs.
    Rest(Vec<u8>),
    File(File),
}

impl Folder {
    fn open_to_send(
        &self,
        path: &str,
        expected: &Sha,
        offset: u64,
    ) -> std::result::Result<(u64, Source), FetchHeader> {
        let refused = |reason: &str| FetchHeader::Refused {
            reason: reason.into(),
        };
        if self.ensure_not_home().is_err() {
            return Err(refused("synced folder holds LeyNet's own keys"));
        }
        if validate_rel_path(path).is_none() {
            return Err(refused("invalid path"));
        }
        let known = {
            let state = self.state.blocking_lock();
            let record = state.index.get(path).filter(|r| !r.entry.deleted);
            record.map(|r| (r.entry.sha256, r.entry.size, r.disk))
        };
        let Some((sha, size, stamp)) = known else {
            return Err(FetchHeader::NotFound);
        };
        if sha != *expected {
            return Err(FetchHeader::Changed);
        }
        let opened = self.finder().open(path);
        let Ok(opened) = opened else {
            return Err(refused("file unavailable"));
        };
        let Some((_, mut file, meta)) = opened else {
            return Err(FetchHeader::NotFound);
        };
        // The next scan tells what it is now.
        if size != meta.len()
            || stamp.is_some_and(|s| !s.same_file(&DiskStamp::of_file(&file, &meta)))
        {
            return Err(FetchHeader::Changed);
        }
        if offset > size || offset > 0 && file.seek(SeekFrom::Start(offset)).is_err() {
            return Err(refused("invalid offset"));
        }
        let rest = size - offset;
        if rest > SMALL {
            return Ok((size, Source::File(file)));
        }
        let mut data = Vec::with_capacity(rest as usize + 1);
        match file.take(rest + 1).read_to_end(&mut data) {
            Ok(n) if n as u64 == rest => Ok((size, Source::Rest(data))),
            Ok(_) => Err(FetchHeader::Changed),
            Err(_) => Err(refused("file unavailable")),
        }
    }
}

// ---------------------------------------------------------------------------
// The asking side
// ---------------------------------------------------------------------------

/// A deadline that a slow connection can still meet.
fn time_for(bytes: u64) -> Duration {
    Duration::from_secs(60 + bytes / SLOWEST)
}

/// The next part of an answer. Fails early when nothing arrives any more.
async fn part(responses: &mut Responses, patience: Duration) -> Result<Option<Vec<u8>>> {
    let part = tokio::time::timeout(patience, responses.next()).await;
    Ok(part.map_err(|_| Error::Unavailable)??)
}

async fn call(client: &ServiceClient, request: &SyncRequest, limit: Duration) -> Result<Responses> {
    let body = serde_json::to_vec(request)?;
    let call = tokio::time::timeout(IDLE_TIMEOUT, client.call(body, limit)).await;
    Ok(call.map_err(|_| Error::Unavailable)??)
}

/// Asks a device what changed. The answer comes as soon as something did, or
/// after `wait`.
pub async fn ask(
    client: &ServiceClient,
    peer: Device,
    after: Option<Cursor>,
    summary: Option<Summary>,
    wait: Duration,
) -> Result<Page> {
    let request = SyncRequest::Changes {
        after,
        summary,
        wait_ms: wait.as_millis().try_into().unwrap_or(u32::MAX),
    };
    let limit = wait + time_for(MAX_PAGE_BYTES as u64);
    let mut responses = call(client, &request, limit).await?;
    let (mut raw, mut patience) = (Vec::new(), wait + IDLE_TIMEOUT);
    while let Some(chunk) = part(&mut responses, patience).await? {
        if raw.len().saturating_add(chunk.len()) > MAX_PAGE_BYTES {
            return Err(Error::Packet.into());
        }
        raw.extend_from_slice(&chunk);
        patience = IDLE_TIMEOUT;
    }
    read_page(&raw, peer, after)
}

fn read_page(raw: &[u8], peer: Device, after: Option<Cursor>) -> Result<Page> {
    let page: PageIn = serde_json::from_slice(raw).map_err(|_| Error::Packet)?;
    let Header {
        version,
        device_id,
        cursor,
        more,
    } = page.header;
    let same = after.filter(|after| after.epoch == cursor.epoch);
    // An answer that promises more has to lead somewhere.
    let stuck = more && same.is_some_and(|after| cursor.revision <= after.revision);
    let backwards = same.is_some_and(|after| cursor.revision < after.revision);
    if version != PROTOCOL_VERSION
        || device_id != peer
        || stuck
        || backwards
        || !page
            .entries
            .iter()
            .all(|(path, entry)| validate_entry(path, entry))
    {
        return Err(Error::Packet.into());
    }
    Ok(Page {
        cursor,
        more,
        entries: page.entries,
    })
}

/// Gets what is missing of a file and checks all of it. `None` if the other
/// device has another version by now. What arrived stays for the next attempt.
pub async fn download(
    client: &ServiceClient,
    path: &str,
    entry: &SyncEntry,
    part_file: Part,
    (file, offset): (File, u64),
    mut promise: Promise,
) -> Result<Option<Temp>> {
    let (size, expected) = (entry.size, entry.sha256);
    let request = SyncRequest::Fetch {
        rel_path: path.to_owned(),
        expected_sha256: expected,
        offset,
    };
    let mut responses = call(client, &request, time_for(size)).await?;
    let Some(header) = part(&mut responses, IDLE_TIMEOUT).await? else {
        return Ok(None);
    };
    if header.len() > MAX_HEADER_BYTES {
        return Err(Error::Packet.into());
    }
    match serde_json::from_slice(&header).map_err(|_| Error::Packet)? {
        FetchHeader::Ok { size: s, sha256 } if s == size && sha256 == expected => {}
        FetchHeader::Ok { .. } => return Err(Error::Packet.into()),
        _ => return Ok(None),
    }

    if offset == 0 && size <= SMALL {
        let mut data = Vec::with_capacity(size as usize);
        while let Some(chunk) = part(&mut responses, IDLE_TIMEOUT).await? {
            if data.len() + chunk.len() > size as usize {
                return Err(Error::Packet.into());
            }
            data.extend_from_slice(&chunk);
        }
        if data.len() as u64 != size {
            return Ok(None);
        }
        let entry = entry.clone();
        return blocking(move || {
            let done = part_file.fill(file, &data, &entry);
            drop(promise);
            done
        })
        .await;
    }

    let mut out = tokio::fs::File::from_std(file);
    // What arrived earlier is read again at the end, and only once.
    let mut sum = (offset == 0).then(|| digest::Context::new(&digest::SHA256));
    let mut received = offset;
    let interrupted = loop {
        let chunk = match part(&mut responses, IDLE_TIMEOUT).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break None,
            Err(e) => break Some(e),
        };
        received = received.saturating_add(chunk.len() as u64);
        if received > size {
            drop(out);
            part_file.discard();
            return Err(Error::Packet.into());
        }
        if let Some(sum) = &mut sum {
            sum.update(&chunk);
        }
        if let Err(e) = out.write_all(&chunk).await {
            // Close the handle before removing so Windows can delete the file.
            drop(out);
            part_file.discard();
            return Err(e.into());
        }
        promise.spend(chunk.len());
    };
    if let Err(e) = out.flush().await {
        drop(out);
        part_file.discard();
        return Err(e.into());
    }
    if let Some(e) = interrupted {
        return Err(e);
    }
    if received != size {
        return Ok(None);
    }
    let (file, entry) = (out.into_std().await, entry.clone());
    let known = sum.map(|sum| sum.finish().into());
    blocking(move || part_file.finish(file, known, &entry)).await
}

#[cfg(test)]
mod tests {
    use super::super::entry::MAX_FILE_SIZE;
    use super::super::entry::tests::{A, B, device, gone, live};
    use super::super::tests::{folder, put, put_all, put_from};
    use super::*;

    #[test]
    fn a_large_file_may_take_longer_on_a_slow_connection() {
        let minutes = |bytes| time_for(bytes).as_secs() / 60;
        assert_eq!(minutes(0), 1);
        // 64 MiB at 1 Mbit/s takes nine minutes.
        assert!(minutes(64 << 20) > 60);
        // The deadline of the largest file is still a valid one.
        assert!(
            Instant::now()
                .checked_add(time_for(MAX_FILE_SIZE))
                .is_some()
        );
    }

    type Asked = (Option<Cursor>, Option<Summary>);
    async fn page(folder: &Arc<Folder>, peer: &str, (after, summary): Asked) -> Result<Page> {
        let (looking, peer) = (folder.clone(), device(peer));
        let answer = blocking(move || looking.page(peer, after, summary.as_ref())).await?;
        read_page(&answer.page, folder.own, after)
    }
    fn names(page: &Page) -> Vec<&str> {
        page.entries.keys().map(String::as_str).collect()
    }

    #[tokio::test]
    async fn a_device_hears_only_what_changed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        for name in ["a", "b", "c"] {
            put(&folder, name, live(name.as_bytes(), 1, A, &[(A, 1)])).await;
        }
        let first = page(&folder, B, (None, Some(Summary::new()))).await?;
        assert_eq!((names(&first), first.more), (vec!["a", "b", "c"], false));
        let quiet = page(&folder, B, (Some(first.cursor), None)).await?;
        assert_eq!((quiet.entries.len(), quiet.cursor), (0, first.cursor));

        put(&folder, "b", gone(b"b", 2, A, &[(A, 2)])).await;
        // What B sent itself is no news to B, but it is to others.
        put_from(&folder, "d", live(b"d", 2, B, &[(B, 1)]), Some(device(B))).await;
        let next = page(&folder, B, (Some(first.cursor), None)).await?;
        assert_eq!(names(&next), ["b"]);
        let other = page(&folder, "00000000000000aa", (Some(first.cursor), None)).await?;
        assert_eq!(names(&other), ["b", "d"]);
        let quiet = page(&folder, B, (Some(next.cursor), None)).await?;
        assert!(quiet.entries.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn after_a_restart_only_the_differences_are_sent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let one = folder(dir.path())?;
        let entry = |v: u64| live(b"x", v, A, &[(A, v)]);
        let all = (0..3000).map(|i| (format!("f{i}"), entry(1)));
        put_all(&one, all.collect(), None).await;
        let own = one.state.lock().await.index.summary();
        let same = page(&one, B, (None, Some(own.clone()))).await?;
        assert!(same.entries.is_empty() && !same.more);
        put(&one, "f77", entry(2)).await;
        let next = page(&one, B, (None, Some(own))).await?;
        assert!(next.entries.contains_key("f77") && next.entries.len() < 100);

        // The place in the old history means nothing to the next run.
        drop(one);
        let again = folder(dir.path())?;
        let lost = page(&again, B, (Some(same.cursor), None)).await?;
        assert!(lost.entries.is_empty() && lost.more);
        assert_ne!(lost.cursor.epoch, same.cursor.epoch);
        // Even a device that got this entry from B sends it when B lost it.
        put_from(&again, "back", entry(1), Some(device(B))).await;
        let all = page(&again, B, (None, Some(Summary::new()))).await?;
        assert!(all.entries.contains_key("back"));
        Ok(())
    }

    #[tokio::test]
    async fn a_long_list_comes_in_parts_that_fit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let long = |i: usize| format!("{}/{}{i}", "d".repeat(200), "\u{e9}".repeat(90));
        let count = 6000;
        let entry = live(b"x", 1, A, &[(A, 1), (B, 9)]);
        let all = (0..count).map(|i| (long(i), entry.clone()));
        put_all(&folder, all.collect(), None).await;
        let (mut after, mut seen, mut parts) = (None, BTreeMap::new(), 0);
        loop {
            let summary = Some(Summary::new());
            let next = page(&folder, B, (after, summary)).await?;
            seen.extend(next.entries);
            parts += 1;
            if !next.more {
                break;
            }
            after = Some(next.cursor);
        }
        assert_eq!(seen.len(), count);
        assert!(parts > 1);
        Ok(())
    }

    #[test]
    fn a_wrong_answer_is_refused() -> Result<()> {
        let cursor = |revision| Cursor { epoch: 7, revision };
        let make = |entries: &str, device: &str, revision: u64, more: bool| {
            format!(
                r#"{{"header":{{"version":1,"device_id":"{device}","cursor":{{"epoch":7,"revision":{revision}}},"more":{more}}},"entries":{entries}}}"#
            )
        };
        let read = |text: &str| read_page(text.as_bytes(), device(A), Some(cursor(5)));
        assert!(read(&make("{}", A, 6, true)).is_ok());
        assert!(read(&make("{}", A, 5, false)).is_ok());
        let entry = serde_json::to_string(&live(b"x", 1, A, &[(A, 1)]))?;
        assert!(read(&make(&format!("{{\"ok\":{entry}}}"), A, 6, false)).is_ok());
        for bad in [
            make("{}", B, 6, false),
            make("{}", A, 4, false),
            make("{}", A, 5, true),
            make(&format!("{{\"../up\":{entry}}}"), A, 6, false),
            make(
                &format!("{{\"ok\":{}}}", entry.replace(":false", ":true")),
                A,
                6,
                false,
            ),
            make("{}", A, 6, false).replace("\"version\":1", "\"version\":2"),
            make("{}", A, 6, false).replace("\"entries\"", "\"x\":1,\"entries\""),
            String::new(),
        ] {
            assert!(read(&bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
