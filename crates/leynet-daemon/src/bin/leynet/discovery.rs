//! Local service discovery (`leynet services`) and friendly HTTP host proxy
//! (`leynet up --http [ADDRESS:]PORT`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{StreamExt, stream};
use leynet_host::{Error, identity::Id, mesh::Status};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, oneshot};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::Result;
use crate::node::Node;
use crate::serve::Call;
use crate::tunnel;

const SHARE_CHANNEL: &str = "leynet.share";
const MAX_DISCOVERY_REQUEST: usize = 256;
const MAX_DISCOVERY_RESPONSE: usize = 16 * 1024;
const MAX_ADVERTISED_ITEMS: usize = 128;
const MAX_DISCOVERY_HANDLERS: usize = 64;
const DISCOVER_CLI_TIMEOUT: Duration = Duration::from_secs(3);
const DISCOVER_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVER_RETRY_DELAY: Duration = Duration::from_millis(150);

const MAX_PROXY_CONNECTIONS: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 65_536;
const MAX_CONTROL_BODY_BYTES: usize = 4_096;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_READ_CHUNK: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpBind(SocketAddr);

impl HttpBind {
    pub fn addr(&self) -> SocketAddr {
        self.0
    }
}

impl FromStr for HttpBind {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        text.parse::<u16>()
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .or_else(|_| text.parse())
            .map(Self)
            .map_err(|_| "use [ADDRESS:]PORT such as 8080 or 127.0.0.1:8080".into())
    }
}

/// Capabilities currently advertised by a running `leynet up` instance.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvertisedServices {
    pub shares: Vec<String>,
    pub inbox: bool,
    pub proxy: bool,
    pub syncs: Vec<String>,
}

/// One discovered remote service row rendered by `leynet services` and `/services.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredService {
    pub device: String,
    pub peer_id: String,
    pub service: String,
    pub kind: String,
    pub hint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiscoveredEntry {
    row: DiscoveredService,
    host_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HttpRoute {
    Landing,
    Service { service: String, device: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpHead {
    method: String,
    target: String,
    route: HttpRoute,
    host: String,
    accept: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    content_type: Option<String>,
    content_length: Option<usize>,
    csrf_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderReadError {
    Empty,
    TooLarge,
    Malformed,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpParseError {
    Malformed,
    UnrecognizedHost,
}

fn discover_service_name(peer_id: &str) -> String {
    format!("leynet.discover.v1.{peer_id}")
}

fn valid_service_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_device_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.split('.').all(valid_dns_label)
}

fn sanitize_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn filter_advertised(
    advertised: &AdvertisedServices,
    permits: impl Fn(&str) -> bool,
) -> AdvertisedServices {
    let mut shares = Vec::new();
    for share in &advertised.shares {
        if valid_service_name(share) && permits(share) {
            shares.push(share.clone());
        }
    }
    let inbox = advertised.inbox && permits("files");
    let proxy = advertised.proxy && permits("proxy");
    let mut syncs = Vec::new();
    for sync in &advertised.syncs {
        let cap = format!("sync:{sync}");
        if valid_service_name(sync) && permits(&cap) {
            syncs.push(sync.clone());
        }
    }
    AdvertisedServices {
        shares,
        inbox,
        proxy,
        syncs,
    }
}

fn host_label_for_peer(
    status: &Status,
    is_owner: bool,
    has_owner: bool,
    duplicate_name: bool,
) -> String {
    let lower = status.name.to_ascii_lowercase();
    if valid_dns_label(&lower) && !duplicate_name && (is_owner || !has_owner || lower != "owner") {
        return lower;
    }
    if is_owner {
        return "owner".to_owned();
    }
    status.id.to_ascii_lowercase()
}

fn entries_for_peer(
    status: &Status,
    advertised: &AdvertisedServices,
    host_label: &str,
) -> Vec<DiscoveredEntry> {
    let device = sanitize_text(&status.name, 64);
    let peer_id = sanitize_text(&status.id, 64);
    let mut entries = Vec::new();

    let mut seen_shares = BTreeSet::new();
    for share in advertised.shares.iter().take(MAX_ADVERTISED_ITEMS) {
        if !valid_service_name(share) || !seen_shares.insert(share.as_str()) {
            continue;
        }
        entries.push(DiscoveredEntry {
            row: DiscoveredService {
                device: device.clone(),
                peer_id: peer_id.clone(),
                service: share.clone(),
                kind: "tcp".into(),
                hint: format!("leynet up --forward PORT={host_label}/{share}"),
            },
            host_label: host_label.to_owned(),
        });
    }

    if advertised.inbox {
        entries.push(DiscoveredEntry {
            row: DiscoveredService {
                device: device.clone(),
                peer_id: peer_id.clone(),
                service: "inbox".into(),
                kind: "files".into(),
                hint: format!("leynet send {host_label} <file>"),
            },
            host_label: host_label.to_owned(),
        });
    }

    if advertised.proxy {
        entries.push(DiscoveredEntry {
            row: DiscoveredService {
                device: device.clone(),
                peer_id: peer_id.clone(),
                service: "proxy".into(),
                kind: "socks5".into(),
                hint: format!("leynet up --socks 1080={host_label}"),
            },
            host_label: host_label.to_owned(),
        });
    }

    let mut seen_syncs = BTreeSet::new();
    for sync in advertised.syncs.iter().take(MAX_ADVERTISED_ITEMS) {
        if !valid_service_name(sync) || !seen_syncs.insert(sync.as_str()) {
            continue;
        }
        entries.push(DiscoveredEntry {
            row: DiscoveredService {
                device: device.clone(),
                peer_id: peer_id.clone(),
                service: sync.clone(),
                kind: "sync".into(),
                hint: format!("leynet up --sync {sync}=<dir>"),
            },
            host_label: host_label.to_owned(),
        });
    }

    entries
}

fn sort_entries(entries: &mut [DiscoveredEntry]) {
    entries.sort_by(|a, b| {
        (
            a.row.device.to_ascii_lowercase(),
            &a.row.peer_id,
            &a.row.kind,
            &a.row.service,
        )
            .cmp(&(
                b.row.device.to_ascii_lowercase(),
                &b.row.peer_id,
                &b.row.kind,
                &b.row.service,
            ))
    });
}

fn format_services_table(rows: &[DiscoveredService]) -> String {
    if rows.is_empty() {
        return "No shared services discovered.".into();
    }
    let device_w = rows
        .iter()
        .map(|r| r.device.len())
        .max()
        .unwrap_or(0)
        .max("DEVICE".len())
        + 2;
    let id_w = rows
        .iter()
        .map(|r| r.peer_id.len())
        .max()
        .unwrap_or(0)
        .max("ID".len())
        + 2;
    let kind_w = rows
        .iter()
        .map(|r| r.kind.len())
        .max()
        .unwrap_or(0)
        .max("KIND".len())
        + 2;
    let service_w = rows
        .iter()
        .map(|r| r.service.len())
        .max()
        .unwrap_or(0)
        .max("SERVICE".len())
        + 2;

    let mut out = format!(
        "{:<device_w$}{:<id_w$}{:<kind_w$}{:<service_w$}HINT",
        "DEVICE", "ID", "KIND", "SERVICE"
    );
    for row in rows {
        let _ = write!(
            out,
            "\n{:<device_w$}{:<id_w$}{:<kind_w$}{:<service_w$}{}",
            row.device, row.peer_id, row.kind, row.service, row.hint
        );
    }
    out
}

async fn query_peer(node: &Node, status: &Status, limit: Duration) -> Option<AdvertisedServices> {
    let id = Id::parse(&status.id).ok()?;
    let peer = node.net.peer(id).ok()?;
    let service = discover_service_name(&status.id);
    let deadline = Instant::now() + limit;

    tokio::time::timeout_at(deadline, async {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match peer.service_client(&service).await {
                Ok(client) => {
                    let call_result = async {
                        let mut responses = client.call(&[], remaining).await?;
                        let data = responses.next().await?.ok_or(Error::Packet)?;
                        if responses.next().await?.is_some() {
                            return Err(Error::Packet);
                        }
                        Ok::<Vec<u8>, Error>(data)
                    }
                    .await;
                    match call_result {
                        Ok(data) => {
                            if data.len() > MAX_DISCOVERY_RESPONSE {
                                return None;
                            }
                            return serde_json::from_slice::<AdvertisedServices>(&data).ok();
                        }
                        Err(Error::Denied | Error::Packet) => return None,
                        Err(_) => {}
                    }
                }
                Err(Error::Denied) => return None,
                Err(_) => {}
            }
            tokio::time::sleep(DISCOVER_RETRY_DELAY).await;
        }
    })
    .await
    .ok()
    .flatten()
}

async fn discover_entries(node: &Node, per_peer_timeout: Duration) -> Result<Vec<DiscoveredEntry>> {
    let all_devices = node.devices()?;
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for d in &all_devices {
        *name_counts.entry(d.name.to_ascii_lowercase()).or_insert(0) += 1;
    }
    let owner_id = node.net.owner().ok().flatten().map(|peer| peer.id());
    let has_owner = owner_id.is_some();

    let online: Vec<Status> = all_devices.into_iter().filter(|d| d.online).collect();
    if online.is_empty() {
        return Ok(Vec::new());
    }

    let concurrency = node.parallelism().max(1);
    let results: Vec<(Status, Option<AdvertisedServices>)> = stream::iter(online)
        .map(|status| async move {
            let advertised = query_peer(node, &status, per_peer_timeout).await;
            (status, advertised)
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    let mut entries = Vec::new();
    for (status, advertised) in results {
        let Some(advertised) = advertised else {
            continue;
        };
        let is_owner = owner_id.is_some_and(|oid| Id::parse(&status.id).ok() == Some(oid));
        let duplicate_name = name_counts
            .get(&status.name.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            > 1;
        let host_label = host_label_for_peer(&status, is_owner, has_owner, duplicate_name);
        entries.extend(entries_for_peer(&status, &advertised, &host_label));
    }
    sort_entries(&mut entries);
    Ok(entries)
}

/// Serve read-only service discovery (`leynet.discover.v1.<own_id>`) for this device.
pub async fn serve(
    node: Arc<Node>,
    advertised: AdvertisedServices,
    allowed: BTreeSet<Id>,
) -> Result<()> {
    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break snapshot.id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let services = node.net.serve(&discover_service_name(&own));
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };

    let advertised = Arc::new(advertised);
    let allowed = Arc::new(allowed);
    let permits = Arc::new(Semaphore::new(MAX_DISCOVERY_HANDLERS));

    loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let node = node.clone();
        let advertised = advertised.clone();
        let allowed = allowed.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer_id = request.peer().id();
            if (!allowed.is_empty() && !allowed.contains(&peer_id))
                || request.body.len() > MAX_DISCOVERY_REQUEST
            {
                return;
            }
            let visible = filter_advertised(&advertised, |cap| node.grants.permits(peer_id, cap));
            if let Ok(data) = serde_json::to_vec(&visible)
                && data.len() <= MAX_DISCOVERY_RESPONSE
            {
                let _ = request.respond(data).await;
            }
        });
    }
}

/// Discover services advertised by online peers and render JSON or a table.
pub async fn list_services(node: &Node, json: bool, wait: u64) -> Result<String> {
    node.settle(Duration::from_secs(wait)).await?;
    let entries = discover_entries(node, DISCOVER_CLI_TIMEOUT).await?;
    let rows: Vec<DiscoveredService> = entries.into_iter().map(|e| e.row).collect();
    if json {
        Ok(serde_json::to_string_pretty(&rows)?)
    } else {
        Ok(format_services_table(&rows))
    }
}

fn find_header_end(buf: &[u8], start: usize) -> Option<usize> {
    let from = start.saturating_sub(3);
    let slice = buf.get(from..)?;
    slice
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| from + pos + 4)
}

async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::result::Result<(Vec<u8>, usize), HeaderReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; HTTP_READ_CHUNK];
    let mut scanned = 0usize;

    loop {
        if let Some(end) = find_header_end(&buf, scanned) {
            if end > MAX_HTTP_HEADER_BYTES {
                return Err(HeaderReadError::TooLarge);
            }
            return Ok((buf, end));
        }
        scanned = buf.len();
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HeaderReadError::TooLarge);
        }

        let remaining = MAX_HTTP_HEADER_BYTES - buf.len();
        let limit = remaining.min(chunk.len());
        let Some(dest) = chunk.get_mut(..limit) else {
            return Err(HeaderReadError::TooLarge);
        };
        let n = reader.read(dest).await.map_err(|_| HeaderReadError::Io)?;
        if n == 0 {
            return Err(if buf.is_empty() {
                HeaderReadError::Empty
            } else {
                HeaderReadError::Malformed
            });
        }
        if let Some(read_bytes) = chunk.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_valid_port(port_text: &str) -> bool {
    !port_text.is_empty()
        && port_text.bytes().all(|b| b.is_ascii_digit())
        && port_text.parse::<u16>().is_ok_and(|p| p > 0)
}

fn parse_http_host(raw_host: &str) -> std::result::Result<HttpRoute, HttpParseError> {
    let trimmed = raw_host.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || trimmed.len() > 260 {
        return Err(HttpParseError::Malformed);
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(HttpParseError::Malformed);
        };
        if !after.is_empty() {
            let Some(port_text) = after.strip_prefix(':') else {
                return Err(HttpParseError::Malformed);
            };
            if !parse_valid_port(port_text) {
                return Err(HttpParseError::Malformed);
            }
        }
        if inside.parse::<Ipv6Addr>().is_err() {
            return Err(HttpParseError::Malformed);
        }
        return Ok(HttpRoute::Landing);
    }

    let host_part = match trimmed.split_once(':') {
        Some((host, port_text)) => {
            if port_text.contains(':') || !parse_valid_port(port_text) {
                return Err(HttpParseError::Malformed);
            }
            host
        }
        None => trimmed,
    };

    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.starts_with('.')
        || host_part.ends_with('.')
        || host_part.contains("..")
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(HttpParseError::Malformed);
    }

    let lower = host_part.to_ascii_lowercase();
    if lower == "localhost" || lower.parse::<IpAddr>().is_ok() {
        return Ok(HttpRoute::Landing);
    }

    if let Some(prefix) = lower.strip_suffix(".localhost")
        && let Some((service, device)) = prefix.split_once('.')
        && valid_service_name(service)
        && valid_device_host(device)
    {
        return Ok(HttpRoute::Service {
            service: service.to_owned(),
            device: device.to_owned(),
        });
    }

    Err(HttpParseError::UnrecognizedHost)
}

fn parse_http_head(raw_head: &[u8]) -> std::result::Result<ParsedHttpHead, HttpParseError> {
    let head = raw_head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(HttpParseError::Malformed)?;

    let mut lines = Vec::new();
    let mut rest = head;
    loop {
        match rest.windows(2).position(|w| w == b"\r\n") {
            Some(pos) => {
                let Some(line) = rest.get(..pos) else {
                    return Err(HttpParseError::Malformed);
                };
                lines.push(line);
                let Some(next) = rest.get(pos + 2..) else {
                    return Err(HttpParseError::Malformed);
                };
                rest = next;
            }
            None => {
                lines.push(rest);
                break;
            }
        }
    }

    if lines
        .iter()
        .any(|line| line.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0))
    {
        return Err(HttpParseError::Malformed);
    }

    let request_line =
        std::str::from_utf8(lines.first().copied().ok_or(HttpParseError::Malformed)?)
            .map_err(|_| HttpParseError::Malformed)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpParseError::Malformed)?;
    let target = parts.next().ok_or(HttpParseError::Malformed)?;
    let version = parts.next().ok_or(HttpParseError::Malformed)?;
    if parts.next().is_some() {
        return Err(HttpParseError::Malformed);
    }

    if method.is_empty() || !method.bytes().all(is_http_token_byte) {
        return Err(HttpParseError::Malformed);
    }
    if target.is_empty() || !target.bytes().all(|b| b > 0x20 && b != 0x7f) {
        return Err(HttpParseError::Malformed);
    }
    let version_bytes = version.as_bytes();
    if version_bytes.len() != 8
        || !version.starts_with("HTTP/1.")
        || !version_bytes.get(7).is_some_and(|b| b.is_ascii_digit())
    {
        return Err(HttpParseError::Malformed);
    }

    let mut host_header: Option<String> = None;
    let mut accept_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site_header: Option<String> = None;
    let mut content_type_header: Option<String> = None;
    let mut content_length_header: Option<usize> = None;
    let mut csrf_token_header: Option<String> = None;

    for line in lines.iter().skip(1) {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(HttpParseError::Malformed);
        };
        let Some(name_bytes) = line.get(..colon) else {
            return Err(HttpParseError::Malformed);
        };
        let Some(value_bytes) = line.get(colon + 1..) else {
            return Err(HttpParseError::Malformed);
        };
        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_http_token_byte) {
            return Err(HttpParseError::Malformed);
        }
        let name = std::str::from_utf8(name_bytes).map_err(|_| HttpParseError::Malformed)?;
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            host_header = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("accept")
            && let Ok(value) = std::str::from_utf8(value_bytes)
        {
            match &mut accept_header {
                Some(existing) => {
                    existing.push(',');
                    existing.push_str(value.trim());
                }
                None => accept_header = Some(value.trim().to_owned()),
            }
        } else if name.eq_ignore_ascii_case("origin") {
            if origin_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            origin_header = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if sec_fetch_site_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            sec_fetch_site_header = Some(value.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            content_type_header = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            let parsed_len = value
                .trim()
                .parse::<usize>()
                .map_err(|_| HttpParseError::Malformed)?;
            content_length_header = Some(parsed_len);
        } else if name.eq_ignore_ascii_case("x-leynet-token") {
            if csrf_token_header.is_some() {
                return Err(HttpParseError::Malformed);
            }
            let value = std::str::from_utf8(value_bytes).map_err(|_| HttpParseError::Malformed)?;
            csrf_token_header = Some(value.trim().to_owned());
        }
    }

    let raw_host = host_header.ok_or(HttpParseError::Malformed)?;
    let route = parse_http_host(&raw_host)?;

    Ok(ParsedHttpHead {
        method: method.to_owned(),
        target: target.to_owned(),
        route,
        host: raw_host.trim().to_owned(),
        accept: accept_header,
        origin: origin_header,
        sec_fetch_site: sec_fetch_site_header,
        content_type: content_type_header,
        content_length: content_length_header,
        csrf_token: csrf_token_header,
    })
}

fn parse_qvalue(param: &str) -> Option<u16> {
    let val = param.trim().strip_prefix("q=")?.trim();
    if val == "1" || val == "1.0" || val == "1.00" || val == "1.000" {
        return Some(1000);
    }
    if val == "0" {
        return Some(0);
    }
    let frac = val.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u16 = frac.parse().ok()?;
    let scaled = match frac.len() {
        1 => parsed * 100,
        2 => parsed * 10,
        3 => parsed,
        _ => return None,
    };
    Some(scaled)
}

fn accepts_json(accept: Option<&str>) -> bool {
    let Some(header) = accept else {
        return false;
    };
    let mut json_q = 0u16;
    let mut html_q = 0u16;

    for item in header.split(',') {
        let mut parts = item.split(';');
        let Some(media) = parts.next() else {
            continue;
        };
        let media = media.trim().to_ascii_lowercase();
        let mut q = 1000u16;
        for param in parts {
            if let Some(parsed) = parse_qvalue(param) {
                q = parsed;
            }
        }
        if media == "application/json" {
            json_q = json_q.max(q);
        } else if media == "text/html" {
            html_q = html_q.max(q);
        }
    }

    json_q > 0 && json_q > html_q
}

const DASHBOARD_SECURITY_HEADERS: &str = "\
Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\n\
Referrer-Policy: no-referrer\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n";

const ASSET_SECURITY_HEADERS: &str = "\
Referrer-Policy: no-referrer\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n";

const DASHBOARD_CSS: &str = r#":root{
  --bg:#f6f7f9;--surface:#ffffff;--surface-alt:#f0f2f5;--border:#dfe3ea;
  --text:#111827;--muted:#5b6472;--accent:#0b57d0;--accent-soft:rgba(11,87,208,.1);
  --ok:#157347;--ok-bg:rgba(21,115,71,.12);
  --warn:#9a6700;--warn-bg:rgba(154,103,0,.14);
  --off:#6b7280;--off-bg:rgba(107,114,128,.14);
  --shadow:0 1px 2px rgba(16,24,40,.05);
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#0d1117;--surface:#161b22;--surface-alt:#1f2630;--border:#30363d;
    --text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--accent-soft:rgba(88,166,255,.14);
    --ok:#3fb950;--ok-bg:rgba(63,185,80,.16);
    --warn:#d29922;--warn-bg:rgba(210,153,34,.18);
    --off:#8b949e;--off-bg:rgba(139,148,158,.18);
    --shadow:0 1px 2px rgba(0,0,0,.35);
  }
}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
.wrap{max-width:1120px;margin:0 auto;padding:1.5rem 1.25rem 3rem}
header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between;margin-bottom:1.25rem}
.brand h1{margin:0;font-size:1.5rem;letter-spacing:-.02em}
.brand p{margin:.25rem 0 0;color:var(--muted);font-size:.9rem}
.controls{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.btn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:.45rem .8rem;font-size:.85rem;font-weight:500;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:.35rem}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.btn.active{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.btn-copy{padding:.2rem .5rem;font-size:.76rem;border-radius:6px;margin-left:.45rem}
.pill{display:inline-flex;align-items:center;gap:.35rem;padding:.18rem .58rem;border-radius:999px;font-size:.78rem;font-weight:600;white-space:nowrap}
.pill-ok{background:var(--ok-bg);color:var(--ok)}
.pill-warn{background:var(--warn-bg);color:var(--warn)}
.pill-off{background:var(--off-bg);color:var(--off)}
.pill-kind{background:var(--accent-soft);color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.85rem;margin-bottom:1.25rem}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1rem 1.1rem;box-shadow:var(--shadow)}
.card-label{font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-bottom:.25rem}
.card-value{font-size:1.55rem;font-weight:700;letter-spacing:-.02em}
.card-sub{font-size:.82rem;color:var(--muted);margin-top:.2rem}
.notices{display:flex;flex-direction:column;gap:.5rem;margin-bottom:1.25rem}
.notice{background:var(--warn-bg);border:1px solid var(--border);border-radius:10px;padding:.75rem 1rem;font-size:.9rem}
.notice strong{margin-right:.4rem}
.toast{display:none;margin-bottom:1rem;padding:.75rem 1rem;border-radius:10px;border:1px solid var(--border);background:var(--surface);font-size:.9rem}
.toast.show{display:flex;align-items:center;justify-content:space-between;gap:.75rem}
.toast.err{border-color:#d1242f;background:rgba(209,36,47,.12)}
.toast.ok{border-color:var(--ok);background:var(--ok-bg)}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn-primary:hover{opacity:.92;color:#fff}
.btn-danger{color:#d1242f;border-color:rgba(209,36,47,.38)}
.btn-danger:hover{border-color:#d1242f;background:rgba(209,36,47,.1);color:#d1242f}
.btn-sm{padding:.22rem .55rem;font-size:.78rem;border-radius:6px}
.actions{display:flex;flex-wrap:wrap;gap:.35rem;align-items:center}
.form-actions{margin-top:.75rem}
.panel-body{padding:1rem 1.1rem;display:flex;flex-direction:column;gap:.85rem}
.form-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:.75rem}
.field{display:flex;flex-direction:column;gap:.3rem}
.field label{font-size:.78rem;font-weight:600;color:var(--muted)}
.field input{padding:.48rem .65rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:.9rem}
.invite-box{border:1px solid var(--border);border-radius:10px;padding:.9rem 1rem;background:var(--surface-alt);display:flex;flex-direction:column;gap:.65rem}
.qr-pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.62rem;line-height:1.05;background:#fff;color:#000;padding:.75rem;border-radius:8px;display:inline-block;margin:0;overflow-x:auto;border:1px solid var(--border)}
.hidden{display:none}
section{background:var(--surface);border:1px solid var(--border);border-radius:12px;box-shadow:var(--shadow);margin-bottom:1.25rem;overflow:hidden}
.section-head{display:flex;align-items:center;justify-content:space-between;padding:.85rem 1.1rem;border-bottom:1px solid var(--border);background:var(--surface-alt)}
.section-head h2{margin:0;font-size:1rem;font-weight:600}
.section-meta{font-size:.82rem;color:var(--muted)}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.65rem 1rem;border-bottom:1px solid var(--border);font-size:.9rem;vertical-align:middle}
tr:last-child td{border-bottom:none}
th{font-size:.76rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.84rem;background:var(--surface-alt);padding:.12rem .35rem;border-radius:5px}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.empty{padding:1.25rem 1.1rem;color:var(--muted);font-size:.9rem;margin:0}
.status-bar{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center;justify-content:space-between;margin-top:.5rem;font-size:.8rem;color:var(--muted)}
"#;

const DASHBOARD_JS: &str = r#"(function () {
  "use strict";

  var POLL_MS = 4000;
  var autoRefresh = true;
  var timer = null;
  var inFlight = false;
  var currentRole = "member";
  var lastInviteSecret = null;

  var csrfMeta = document.querySelector('meta[name="leynet-csrf"]');
  var csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg, isError) {
    var box = document.getElementById("action-toast");
    if (!box) return;
    clear(box);
    box.className = "toast show " + (isError ? "err" : "ok");
    box.appendChild(el("span", null, msg));
    var dismiss = el("button", "btn btn-sm", "Dismiss");
    dismiss.type = "button";
    dismiss.addEventListener("click", function () {
      box.className = "toast";
      clear(box);
    });
    box.appendChild(dismiss);
  }

  function postControl(path, payload) {
    if (!csrfToken) {
      return Promise.reject(new Error("Control actions require a loopback session."));
    }
    return fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-LeyNet-Token": csrfToken,
        Accept: "application/json",
      },
      body: JSON.stringify(payload || {}),
    }).then(function (res) {
      return res.text().then(function (txt) {
        var parsed = null;
        try {
          parsed = txt ? JSON.parse(txt) : null;
        } catch (_e) {}
        if (!res.ok) {
          var errMsg = (parsed && parsed.error) ? parsed.error : (txt.trim() || ("HTTP " + res.status));
          throw new Error(errMsg);
        }
        return parsed;
      });
    });
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return Math.floor(bytes / 1024) + " KiB";
    if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + " MiB";
    return (bytes / 1073741824).toFixed(1) + " GiB";
  }

  function formatExpiry(expiresAt, nowUnix) {
    if (expiresAt === null || expiresAt === undefined) return "No expiry";
    var rem = expiresAt - nowUnix;
    if (rem <= 0) return "Expired";
    if (rem < 60) return "in " + rem + "s";
    if (rem < 3600) return "in " + Math.floor(rem / 60) + "m";
    if (rem < 86400) {
      var h = Math.floor(rem / 3600);
      var m = Math.floor((rem % 3600) / 60);
      return m > 0 ? "in " + h + "h " + m + "m" : "in " + h + "h";
    }
    var d = Math.floor(rem / 86400);
    var rh = Math.floor((rem % 86400) / 3600);
    return rh > 0 ? "in " + d + "d " + rh + "h" : "in " + d + "d";
  }

  function makeTable(headers, rows, emptyMsg) {
    if (!rows.length) return el("p", "empty", emptyMsg);
    var wrap = el("div", "table-wrap");
    var table = el("table");
    var thead = el("thead");
    var headRow = el("tr");
    headers.forEach(function (h) {
      headRow.appendChild(el("th", null, h));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (r) {
      tbody.appendChild(r);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function copyButton(text) {
    var btn = el("button", "btn btn-copy", "Copy");
    btn.type = "button";
    btn.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = "Copy";
          }, 1500);
        }).catch(function () {});
      }
    });
    return btn;
  }

  function renderInvitePanel(inviteStatus) {
    var section = document.getElementById("invite-section");
    var statusEl = document.getElementById("invite-live-status");
    if (!section || !statusEl) return;

    var isOwner = currentRole === "owner" && Boolean(csrfToken);
    if (!isOwner) {
      section.classList.add("hidden");
      return;
    }

    var toggleInviteBtn = document.getElementById("toggle-invite");
    if (toggleInviteBtn) toggleInviteBtn.classList.remove("hidden");

    if (!inviteStatus && !lastInviteSecret) {
      clear(statusEl);
      return;
    }

    section.classList.remove("hidden");
    clear(statusEl);
    var box = el("div", "invite-box");

    if (inviteStatus) {
      var stageRow = el("div", "actions");
      var pillClass = inviteStatus.stage === "approved"
        ? "pill-ok"
        : (inviteStatus.stage === "failed" ? "pill-off" : "pill-warn");
      stageRow.appendChild(el("span", "pill " + pillClass, inviteStatus.stage.replace(/_/g, " ")));
      if (inviteStatus.message) {
        stageRow.appendChild(el("span", null, inviteStatus.message));
      }
      box.appendChild(stageRow);

      if (inviteStatus.stage === "awaiting_approval" && inviteStatus.candidate_peer_id) {
        var approveRow = el("div", "actions");
        approveRow.appendChild(document.createTextNode("Device "));
        approveRow.appendChild(el("code", null, inviteStatus.candidate_peer_id));
        approveRow.appendChild(document.createTextNode(" entered the code."));

        var approveBtn = el("button", "btn btn-primary btn-sm", "Approve");
        approveBtn.type = "button";
        approveBtn.addEventListener("click", function () {
          approveBtn.disabled = true;
          postControl("/_leynet/api/invite/approve", {})
            .then(function () {
              lastInviteSecret = null;
              showToast("Approved device " + inviteStatus.candidate_peer_id + ".", false);
              refresh();
            })
            .catch(function (err) {
              approveBtn.disabled = false;
              showToast(err.message, true);
            });
        });

        var declineBtn = el("button", "btn btn-danger btn-sm", "Decline");
        declineBtn.type = "button";
        declineBtn.addEventListener("click", function () {
          postControl("/_leynet/api/invite/cancel", {})
            .then(function () {
              lastInviteSecret = null;
              showToast("Declined device enrollment.", false);
              refresh();
            })
            .catch(function (err) {
              showToast(err.message, true);
            });
        });

        approveRow.appendChild(approveBtn);
        approveRow.appendChild(declineBtn);
        box.appendChild(approveRow);
      }

      if (inviteStatus.stage === "approved" || inviteStatus.stage === "failed") {
        lastInviteSecret = null;
      }
    }

    if (lastInviteSecret && (!inviteStatus || inviteStatus.stage === "waiting_for_joiner")) {
      var codeRow = el("div", "actions");
      codeRow.appendChild(el("strong", null, "One-time code:"));
      codeRow.appendChild(el("code", null, lastInviteSecret.code));
      codeRow.appendChild(copyButton(lastInviteSecret.code));
      codeRow.appendChild(copyButton(lastInviteSecret.link));
      var cancelBtn = el("button", "btn btn-danger btn-sm", "Cancel Invite");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", function () {
        postControl("/_leynet/api/invite/cancel", {})
          .then(function () {
            lastInviteSecret = null;
            showToast("Cancelled active invitation.", false);
            refresh();
          })
          .catch(function (err) {
            showToast(err.message, true);
          });
      });
      codeRow.appendChild(cancelBtn);
      box.appendChild(codeRow);

      if (lastInviteSecret.qr_unicode) {
        box.appendChild(el("pre", "qr-pre", lastInviteSecret.qr_unicode));
      }
    }

    statusEl.appendChild(box);
  }

  function renderOverview(data) {
    currentRole = data.role || "member";
    var selfBadge = document.getElementById("self-meta");
    if (selfBadge) {
      clear(selfBadge);
      selfBadge.appendChild(document.createTextNode("Device "));
      selfBadge.appendChild(el("code", null, data.self_id || "unknown"));
      selfBadge.appendChild(document.createTextNode(" (" + currentRole + ") · Local proxy port " + data.listen_port));
    }

    var healthPill = document.getElementById("health-pill");
    if (healthPill) {
      var hasNotices = data.health && data.health.notices && data.health.notices.length > 0;
      healthPill.className = "pill " + (hasNotices ? "pill-warn" : "pill-ok");
      healthPill.textContent = (data.health && data.health.summary) ? data.health.summary : "Connected";
    }

    var peers = data.peers || [];
    var onlineCount = peers.filter(function (p) { return p.online; }).length;
    var directCount = peers.filter(function (p) { return p.online && !p.relayed; }).length;
    var relayCount = peers.filter(function (p) { return p.online && p.relayed; }).length;
    var services = data.services || [];
    var transfers = data.transfers || [];
    var grants = data.grants || [];

    var mPeers = document.getElementById("metric-peers");
    if (mPeers) mPeers.textContent = onlineCount + " / " + peers.length;
    var mPeersSub = document.getElementById("metric-peers-sub");
    if (mPeersSub) mPeersSub.textContent = directCount + " direct · " + relayCount + " relay";

    var mServices = document.getElementById("metric-services");
    if (mServices) mServices.textContent = String(services.length);

    var mTransfers = document.getElementById("metric-transfers");
    if (mTransfers) mTransfers.textContent = String(transfers.length);

    var mGrants = document.getElementById("metric-grants");
    if (mGrants) mGrants.textContent = String(grants.length);

    var noticesBox = document.getElementById("notices-box");
    if (noticesBox) {
      clear(noticesBox);
      var notices = (data.health && data.health.notices) ? data.health.notices : [];
      notices.forEach(function (n) {
        var box = el("div", "notice");
        box.appendChild(el("strong", null, n.title || "Notice"));
        box.appendChild(document.createTextNode(n.detail || ""));
        noticesBox.appendChild(box);
      });
    }

    var servicesBody = document.getElementById("services-body");
    if (servicesBody) {
      clear(servicesBody);
      var serviceRows = services.map(function (s) {
        var tr = el("tr");
        tr.appendChild(el("td", null, s.device));
        var tdId = el("td");
        tdId.appendChild(el("code", null, s.peer_id));
        tr.appendChild(tdId);
        var tdKind = el("td");
        tdKind.appendChild(el("span", "pill pill-kind", s.kind));
        tr.appendChild(tdKind);
        var tdSvc = el("td");
        tdSvc.appendChild(el("code", null, s.service));
        tr.appendChild(tdSvc);
        var tdAccess = el("td");
        if (s.url && s.url.indexOf("http://") === 0) {
          var link = el("a", null, s.url);
          link.href = s.url;
          tdAccess.appendChild(link);
        } else {
          tdAccess.appendChild(el("code", null, s.hint));
          tdAccess.appendChild(copyButton(s.hint));
        }
        tr.appendChild(tdAccess);
        return tr;
      });
      servicesBody.appendChild(
        makeTable(
          ["Device", "ID", "Kind", "Service", "Access"],
          serviceRows,
          "No shared services discovered on currently online devices."
        )
      );
    }

    var peersBody = document.getElementById("peers-body");
    if (peersBody) {
      clear(peersBody);
      var canManagePeers = currentRole === "owner" && Boolean(csrfToken);
      var peerRows = peers.map(function (p) {
        var tr = el("tr");
        tr.appendChild(el("td", null, p.name));
        var tdId = el("td");
        tdId.appendChild(el("code", null, p.id));
        tr.appendChild(tdId);
        var tdState = el("td");
        var pillClass = !p.online ? "pill-off" : (p.relayed ? "pill-warn" : "pill-ok");
        var label = !p.online ? "Offline" : (p.relayed ? "Relay" : "Direct");
        tdState.appendChild(el("span", "pill " + pillClass, label));
        tr.appendChild(tdState);
        var tdLat = el("td", null, (p.online && p.latency_ms !== null && p.latency_ms !== undefined) ? (p.latency_ms + " ms") : "-");
        tr.appendChild(tdLat);
        var tdAddr = el("td");
        tdAddr.appendChild(el("code", null, p.address || "-"));
        tr.appendChild(tdAddr);
        if (canManagePeers) {
          var tdAct = el("td");
          var acts = el("div", "actions");
          var renameBtn = el("button", "btn btn-sm", "Rename");
          renameBtn.type = "button";
          renameBtn.addEventListener("click", function () {
            var nextName = window.prompt("New display name for " + p.name + " (" + p.id + "):", p.name);
            if (!nextName || nextName.trim() === "" || nextName.trim() === p.name) return;
            postControl("/_leynet/api/rename", { peer_id: p.id, name: nextName.trim() })
              .then(function () {
                showToast("Renamed device to " + nextName.trim() + ".", false);
                refresh();
              })
              .catch(function (err) { showToast(err.message, true); });
          });
          var revokeBtn = el("button", "btn btn-danger btn-sm", "Revoke");
          revokeBtn.type = "button";
          revokeBtn.addEventListener("click", function () {
            if (!window.confirm("Revoke " + p.name + " (" + p.id + ") and refuse future connections?")) return;
            postControl("/_leynet/api/revoke", { peer_id: p.id })
              .then(function () {
                showToast("Revoked " + p.name + ".", false);
                refresh();
              })
              .catch(function (err) { showToast(err.message, true); });
          });
          acts.appendChild(renameBtn);
          acts.appendChild(revokeBtn);
          tdAct.appendChild(acts);
          tr.appendChild(tdAct);
        }
        return tr;
      });
      peersBody.appendChild(
        makeTable(
          canManagePeers
            ? ["Device", "ID", "Path", "Latency", "Mesh Address", "Actions"]
            : ["Device", "ID", "Path", "Latency", "Mesh Address"],
          peerRows,
          "No other devices are enrolled in this network yet."
        )
      );
    }

    var transfersBody = document.getElementById("transfers-body");
    if (transfersBody) {
      clear(transfersBody);
      var canCancelTransfers = Boolean(csrfToken);
      var transferRows = transfers.map(function (t) {
        var tr = el("tr");
        var tdId = el("td");
        tdId.appendChild(el("code", null, t.id));
        tr.appendChild(tdId);
        var tdDir = el("td");
        tdDir.appendChild(el("span", "pill pill-kind", t.direction));
        tr.appendChild(tdDir);
        tr.appendChild(el("td", null, t.device));
        tr.appendChild(el("td", null, t.name));
        tr.appendChild(el("td", null, formatBytes(t.size)));
        if (canCancelTransfers) {
          var tdAct = el("td");
          var cancelBtn = el("button", "btn btn-danger btn-sm", "Cancel");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", function () {
            postControl("/_leynet/api/transfers/cancel", { id: t.id })
              .then(function () {
                showToast("Cancelled transfer " + t.id + ".", false);
                refresh();
              })
              .catch(function (err) { showToast(err.message, true); });
          });
          tdAct.appendChild(cancelBtn);
          tr.appendChild(tdAct);
        }
        return tr;
      });
      transfersBody.appendChild(
        makeTable(
          canCancelTransfers
            ? ["ID", "Direction", "Peer", "File", "Size", "Actions"]
            : ["ID", "Direction", "Peer", "File", "Size"],
          transferRows,
          "No active or unfinished transfers."
        )
      );
    }

    var grantsBody = document.getElementById("grants-body");
    if (grantsBody) {
      clear(grantsBody);
      var grantRows = grants.map(function (g) {
        var tr = el("tr");
        var label = g.name ? (g.name + " (" + g.peer_id + ")") : g.peer_id;
        tr.appendChild(el("td", null, label));
        var tdScopes = el("td");
        var scopes = (g.scopes && g.scopes.length) ? g.scopes.join(", ") : "all services";
        tdScopes.appendChild(el("code", null, scopes));
        tr.appendChild(tdScopes);
        var tdExp = el("td");
        var expLabel = formatExpiry(g.expires_at, data.now_unix || Math.floor(Date.now() / 1000));
        tdExp.appendChild(el("span", "pill " + (g.expired ? "pill-off" : "pill-warn"), expLabel));
        tr.appendChild(tdExp);
        return tr;
      });
      grantsBody.appendChild(
        makeTable(
          ["Guest", "Allowed Scopes", "Expires"],
          grantRows,
          "No active guest grants."
        )
      );
    }

    renderInvitePanel(data.invite || null);

    var updated = document.getElementById("last-updated");
    if (updated) {
      updated.textContent = "Updated " + new Date().toLocaleTimeString();
    }
  }

  function refresh() {
    if (inFlight) return;
    inFlight = true;
    fetch("/_leynet/api/overview", { headers: { Accept: "application/json" } })
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        renderOverview(data);
      })
      .catch(function () {
        var updated = document.getElementById("last-updated");
        if (updated) updated.textContent = "Disconnected — retrying...";
      })
      .finally(function () {
        inFlight = false;
      });
  }

  function schedule() {
    if (timer) window.clearInterval(timer);
    if (autoRefresh) {
      timer = window.setInterval(refresh, POLL_MS);
    }
  }

  var toggleBtn = document.getElementById("toggle-auto");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      autoRefresh = !autoRefresh;
      toggleBtn.classList.toggle("active", autoRefresh);
      toggleBtn.textContent = autoRefresh ? "Auto-refresh: On" : "Auto-refresh: Off";
      schedule();
    });
  }

  var refreshBtn = document.getElementById("refresh-now");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", refresh);
  }

  var toggleInviteBtn = document.getElementById("toggle-invite");
  if (toggleInviteBtn) {
    toggleInviteBtn.addEventListener("click", function () {
      var section = document.getElementById("invite-section");
      if (section) section.classList.toggle("hidden");
    });
  }

  var inviteForm = document.getElementById("invite-form");
  if (inviteForm) {
    inviteForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var nameInput = document.getElementById("invite-name");
      var ttlInput = document.getElementById("invite-ttl");
      var scopesInput = document.getElementById("invite-scopes");
      var nameVal = nameInput ? nameInput.value.trim() : "";
      var ttlVal = ttlInput ? ttlInput.value.trim() : "";
      var scopesRaw = scopesInput ? scopesInput.value.trim() : "";
      var scopes = scopesRaw
        ? scopesRaw.split(",").map(function (s) { return s.trim(); }).filter(Boolean)
        : [];
      var payload = {};
      if (nameVal) payload.name = nameVal;
      if (ttlVal) payload.ttl = ttlVal;
      if (scopes.length) payload.only = scopes;
      postControl("/_leynet/api/invite", payload)
        .then(function (res) {
          lastInviteSecret = res;
          showToast("Invitation created. Share the one-time code or QR with the joining device.", false);
          refresh();
        })
        .catch(function (err) {
          showToast(err.message, true);
        });
    });
  }

  refresh();
  schedule();
})();
"#;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardNotice {
    title: String,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardHealth {
    summary: String,
    notices: Vec<DashboardNotice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardPeer {
    id: String,
    name: String,
    online: bool,
    relayed: bool,
    path: &'static str,
    latency_ms: Option<u64>,
    address: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardService {
    device: String,
    peer_id: String,
    host_label: String,
    service: String,
    kind: String,
    url: Option<String>,
    hint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardTransfer {
    id: String,
    direction: &'static str,
    device: String,
    name: String,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardGrant {
    peer_id: String,
    name: Option<String>,
    scopes: Option<Vec<String>>,
    expires_at: Option<u64>,
    expired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardInviteStatus {
    stage: &'static str,
    candidate_peer_id: Option<String>,
    name: Option<String>,
    ttl: Option<String>,
    only: Vec<String>,
    message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DashboardOverview {
    self_id: String,
    role: &'static str,
    listen_port: u16,
    now_unix: u64,
    health: DashboardHealth,
    peers: Vec<DashboardPeer>,
    services: Vec<DashboardService>,
    transfers: Vec<DashboardTransfer>,
    grants: Vec<DashboardGrant>,
    invite: Option<DashboardInviteStatus>,
}

struct ActiveDashboardInvite {
    id: u64,
    status: DashboardInviteStatus,
    decision_tx: Option<oneshot::Sender<Option<String>>>,
    task: Option<tokio::task::AbortHandle>,
}

impl Drop for ActiveDashboardInvite {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct DashboardControl {
    csrf_token: Zeroizing<String>,
    invite_op: AsyncMutex<()>,
    invite_seq: AtomicU64,
    invite: AsyncMutex<Option<ActiveDashboardInvite>>,
}

impl DashboardControl {
    fn new() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|_| Error::Entropy)?;
        Ok(Self {
            csrf_token: Zeroizing::new(hex::encode(*raw)),
            invite_op: AsyncMutex::new(()),
            invite_seq: AtomicU64::new(0),
            invite: AsyncMutex::new(None),
        })
    }

    fn next_invite_id(&self) -> u64 {
        self.invite_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    async fn install_invite(&self, id: u64, status: DashboardInviteStatus) {
        let mut guard = self.invite.lock().await;
        if let Some(mut prev) = guard.take()
            && let Some(task) = prev.task.take()
        {
            task.abort();
        }
        *guard = Some(ActiveDashboardInvite {
            id,
            status,
            decision_tx: None,
            task: None,
        });
    }

    async fn attach_invite_task(&self, id: u64, task: tokio::task::AbortHandle) {
        let mut guard = self.invite.lock().await;
        if let Some(active) = guard.as_mut()
            && active.id == id
        {
            active.task = Some(task);
        } else {
            task.abort();
        }
    }

    async fn update_invite_if_current(
        &self,
        id: u64,
        update: impl FnOnce(&mut ActiveDashboardInvite),
    ) -> bool {
        let mut guard = self.invite.lock().await;
        if let Some(active) = guard.as_mut()
            && active.id == id
        {
            update(active);
            return true;
        }
        false
    }

    async fn take_and_abort_invite(&self) -> Option<u64> {
        let mut guard = self.invite.lock().await;
        guard.take().map(|mut prev| {
            if let Some(task) = prev.task.take() {
                task.abort();
            }
            prev.id
        })
    }

    async fn invite_status(&self) -> Option<DashboardInviteStatus> {
        let guard = self.invite.lock().await;
        guard.as_ref().map(|active| active.status.clone())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inner, _)) = rest.split_once(']') else {
            return false;
        };
        return inner.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    let host_only = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    host_only.eq_ignore_ascii_case("localhost")
        || host_only.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_allowed_loopback_origin(origin: &str, listen_port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let expected = [
        format!("http://localhost:{listen_port}"),
        format!("http://127.0.0.1:{listen_port}"),
        format!("http://[::1]:{listen_port}"),
    ];
    if expected.contains(&lower) {
        return true;
    }
    listen_port == 80
        && matches!(
            lower.as_str(),
            "http://localhost" | "http://127.0.0.1" | "http://[::1]"
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CsrfFailure {
    Forbidden(&'static str),
    UnsupportedMediaType,
}

fn verify_csrf_and_origin(
    parsed: &ParsedHttpHead,
    listen_port: u16,
    expected_token: &str,
    peer_is_loopback: bool,
) -> std::result::Result<(), CsrfFailure> {
    if !peer_is_loopback || !is_loopback_host_header(&parsed.host) {
        return Err(CsrfFailure::Forbidden(
            "Control actions are only permitted via localhost.",
        ));
    }
    if let Some(origin) = parsed.origin.as_deref()
        && !is_allowed_loopback_origin(origin, listen_port)
    {
        return Err(CsrfFailure::Forbidden(
            "Cross-origin control request refused.",
        ));
    }
    if let Some(site) = parsed.sec_fetch_site.as_deref()
        && site != "same-origin"
        && site != "none"
    {
        return Err(CsrfFailure::Forbidden(
            "Cross-site control request refused.",
        ));
    }
    let ct_ok = parsed.content_type.as_deref().is_some_and(|ct| {
        ct.split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    });
    if !ct_ok {
        return Err(CsrfFailure::UnsupportedMediaType);
    }
    let Some(token) = parsed.csrf_token.as_deref() else {
        return Err(CsrfFailure::Forbidden("Missing X-LeyNet-Token header."));
    };
    if !constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
        return Err(CsrfFailure::Forbidden("Invalid X-LeyNet-Token header."));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteApiRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ttl: Option<String>,
    #[serde(default)]
    only: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveApiRequest {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeApiRequest {
    peer_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameApiRequest {
    peer_id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelTransferApiRequest {
    id: String,
}

pub fn validate_device_display_name(raw: &str) -> std::result::Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Device name must be 1 to 64 characters.");
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Device name must not contain control characters.");
    }
    Ok(trimmed.to_owned())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_bytes(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{} KiB", bytes / 1024),
        1_048_576..1_073_741_824 => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GiB", bytes as f64 / 1_073_741_824.0),
    }
}

fn format_expiry_text(expires_at: Option<u64>, now_unix: u64) -> String {
    let Some(exp) = expires_at else {
        return "No expiry".into();
    };
    if exp <= now_unix {
        return "Expired".into();
    }
    let rem = exp - now_unix;
    if rem < 60 {
        format!("in {rem}s")
    } else if rem < 3600 {
        format!("in {}m", rem / 60)
    } else if rem < 86_400 {
        let h = rem / 3600;
        let m = (rem % 3600) / 60;
        if m > 0 {
            format!("in {h}h {m}m")
        } else {
            format!("in {h}h")
        }
    } else {
        let d = rem / 86_400;
        let h = (rem % 86_400) / 3600;
        if h > 0 {
            format!("in {d}d {h}h")
        } else {
            format!("in {d}d")
        }
    }
}

fn dashboard_services_from_entries(
    entries: &[DiscoveredEntry],
    listen_port: u16,
) -> Vec<DashboardService> {
    entries
        .iter()
        .map(|entry| {
            let url = (entry.row.kind == "tcp").then(|| {
                format!(
                    "http://{}.{}.localhost:{listen_port}/",
                    entry.row.service, entry.host_label
                )
            });
            DashboardService {
                device: entry.row.device.clone(),
                peer_id: entry.row.peer_id.clone(),
                host_label: entry.host_label.clone(),
                service: entry.row.service.clone(),
                kind: entry.row.kind.clone(),
                url,
                hint: entry.row.hint.clone(),
            }
        })
        .collect()
}

async fn build_dashboard_overview(
    node: &Node,
    control: &DashboardControl,
    entries: &[DiscoveredEntry],
    listen_port: u16,
) -> Result<DashboardOverview> {
    let snapshot = node.snapshot()?;
    let now_unix = unix_now_secs();
    let owns = node.owns(&snapshot);
    let role = match owns {
        Some(true) => "owner",
        Some(false) => "member",
        None => "joining",
    };

    let health = match node.net.health().await {
        Ok(h) => DashboardHealth {
            summary: sanitize_text(&h.summary, 160),
            notices: h
                .notices
                .into_iter()
                .map(|n| DashboardNotice {
                    title: sanitize_text(&n.title, 80),
                    detail: sanitize_text(&n.detail, 240),
                })
                .collect(),
        },
        Err(_) => DashboardHealth {
            summary: "Connected".into(),
            notices: Vec::new(),
        },
    };

    let mut peers: Vec<DashboardPeer> = snapshot
        .peers
        .into_iter()
        .filter(|p| p.access.service())
        .map(|p| {
            let path = if !p.online {
                "offline"
            } else if p.relayed {
                "relay"
            } else {
                "direct"
            };
            DashboardPeer {
                id: sanitize_text(&p.id, 64),
                name: sanitize_text(&p.name, 64),
                online: p.online,
                relayed: p.relayed,
                path,
                latency_ms: p.latency_ms.filter(|_| p.online),
                address: sanitize_text(&p.address, 64),
            }
        })
        .collect();
    peers.sort_by(|a, b| {
        (!a.online, a.name.to_ascii_lowercase(), &a.id).cmp(&(
            !b.online,
            b.name.to_ascii_lowercase(),
            &b.id,
        ))
    });

    let mut transfers = Vec::new();
    if let Ok(sending) = node.transfers.sending() {
        for item in sending {
            transfers.push(DashboardTransfer {
                id: sanitize_text(item.short(), 32),
                direction: "sending",
                device: sanitize_text(&item.device, 64),
                name: sanitize_text(&item.display_name(), 120),
                size: item.size,
            });
        }
    }
    if let Ok(incoming) = node.transfers.incoming() {
        for item in incoming {
            let file_name = item
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file");
            transfers.push(DashboardTransfer {
                id: sanitize_text(&item.id(), 32),
                direction: "receiving",
                device: sanitize_text(item.peer(), 64),
                name: sanitize_text(file_name, 120),
                size: item.size,
            });
        }
    }

    let mut grants = Vec::new();
    if owns == Some(true) {
        if let Ok(list) = node.grants.list() {
            for grant in list {
                let expired = grant.expires_at.is_some_and(|exp| exp <= now_unix);
                grants.push(DashboardGrant {
                    peer_id: sanitize_text(&grant.peer_id, 64),
                    name: Some(sanitize_text(&grant.name, 64)),
                    scopes: grant.allowed_services,
                    expires_at: grant.expires_at,
                    expired,
                });
            }
        }
    } else if let Ok(synced) = node.grants.synced_list() {
        for entry in synced {
            let expired = entry.expires_at.is_some_and(|exp| exp <= now_unix);
            grants.push(DashboardGrant {
                peer_id: sanitize_text(&entry.peer_id, 64),
                name: None,
                scopes: entry.allowed_services,
                expires_at: entry.expires_at,
                expired,
            });
        }
    }

    let invite = control.invite_status().await;

    Ok(DashboardOverview {
        self_id: sanitize_text(&snapshot.id, 64),
        role,
        listen_port,
        now_unix,
        health,
        peers,
        services: dashboard_services_from_entries(entries, listen_port),
        transfers,
        grants,
        invite,
    })
}

fn render_dashboard_html(overview: &DashboardOverview, csrf_token: Option<&str>) -> String {
    let online_peers = overview.peers.iter().filter(|p| p.online).count();
    let direct_peers = overview
        .peers
        .iter()
        .filter(|p| p.online && !p.relayed)
        .count();
    let relay_peers = overview
        .peers
        .iter()
        .filter(|p| p.online && p.relayed)
        .count();
    let health_class = if overview.health.notices.is_empty() {
        "pill pill-ok"
    } else {
        "pill pill-warn"
    };

    let mut html = String::with_capacity(4096);
    let csrf_meta = match csrf_token {
        Some(tok) => format!(
            "<meta name=\"leynet-csrf\" content=\"{}\">\n",
            escape_html(tok)
        ),
        None => String::new(),
    };
    let invite_btn_class = if overview.role == "owner" && csrf_token.is_some() {
        "btn btn-primary"
    } else {
        "btn btn-primary hidden"
    };
    let _ = writeln!(
        html,
        "<!doctype html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         {csrf_meta}\
         <title>LeyNet Mesh Dashboard</title>\n\
         <link rel=\"stylesheet\" href=\"/_leynet/app.css\">\n\
         </head>\n\
         <body>\n\
         <div class=\"wrap\">\n\
         <header>\n\
         <div class=\"brand\">\n\
         <h1>LeyNet Mesh Dashboard</h1>\n\
         <p id=\"self-meta\">Device <code>{}</code> ({}) &middot; Local proxy port {}</p>\n\
         </div>\n\
         <div class=\"controls\">\n\
         <span id=\"health-pill\" class=\"{health_class}\">{}</span>\n\
         <button id=\"toggle-invite\" type=\"button\" class=\"{invite_btn_class}\">Invite Device</button>\n\
         <button id=\"toggle-auto\" type=\"button\" class=\"btn active\">Auto-refresh: On</button>\n\
         <button id=\"refresh-now\" type=\"button\" class=\"btn\">Refresh</button>\n\
         <a class=\"btn\" href=\"/services.json\">services.json</a>\n\
         <a class=\"btn\" href=\"/_leynet/api/overview\">overview.json</a>\n\
         </div>\n\
         </header>\n\
         <div id=\"action-toast\" class=\"toast\" role=\"status\" aria-live=\"polite\"></div>\n\
         <section id=\"invite-section\" class=\"hidden\">\n\
         <div class=\"section-head\"><h2>Invite Device or Guest</h2><span class=\"section-meta\">One-time SPAKE2 code &middot; optional TTL &amp; scopes</span></div>\n\
         <div class=\"panel-body\">\n\
         <form id=\"invite-form\">\n\
         <div class=\"form-row\">\n\
         <div class=\"field\"><label for=\"invite-name\">Device Name (optional)</label><input id=\"invite-name\" type=\"text\" maxlength=\"64\" placeholder=\"e.g. contractor-laptop\"></div>\n\
         <div class=\"field\"><label for=\"invite-ttl\">Guest TTL (optional, 5s..30d)</label><input id=\"invite-ttl\" type=\"text\" maxlength=\"24\" placeholder=\"e.g. 4h or 7d\"></div>\n\
         <div class=\"field\"><label for=\"invite-scopes\">Allowed Scopes (optional, comma-separated)</label><input id=\"invite-scopes\" type=\"text\" maxlength=\"200\" placeholder=\"e.g. app, files, sync:notes\"></div>\n\
         </div>\n\
         <div class=\"actions form-actions\"><button type=\"submit\" class=\"btn btn-primary\">Create Invitation</button></div>\n\
         </form>\n\
         <div id=\"invite-live-status\"></div>\n\
         </div>\n\
         </section>",
        escape_html(&overview.self_id),
        escape_html(overview.role),
        overview.listen_port,
        escape_html(&overview.health.summary),
    );

    html.push_str("<div id=\"notices-box\" class=\"notices\">\n");
    for notice in &overview.health.notices {
        let _ = writeln!(
            html,
            "<div class=\"notice\"><strong>{}</strong>{}</div>",
            escape_html(&notice.title),
            escape_html(&notice.detail),
        );
    }
    html.push_str("</div>\n");

    let _ = writeln!(
        html,
        "<div class=\"grid\">\n\
         <div class=\"card\"><div class=\"card-label\">Devices Online</div><div id=\"metric-peers\" class=\"card-value\">{online_peers} / {}</div><div id=\"metric-peers-sub\" class=\"card-sub\">{direct_peers} direct &middot; {relay_peers} relay</div></div>\n\
         <div class=\"card\"><div class=\"card-label\">Discovered Services</div><div id=\"metric-services\" class=\"card-value\">{}</div><div class=\"card-sub\">Click any HTTP host link below</div></div>\n\
         <div class=\"card\"><div class=\"card-label\">Active Transfers</div><div id=\"metric-transfers\" class=\"card-value\">{}</div><div class=\"card-sub\">Resumable verified file jobs</div></div>\n\
         <div class=\"card\"><div class=\"card-label\">Guest Grants</div><div id=\"metric-grants\" class=\"card-value\">{}</div><div class=\"card-sub\">Scoped &amp; expiring access rules</div></div>\n\
         </div>",
        overview.peers.len(),
        overview.services.len(),
        overview.transfers.len(),
        overview.grants.len(),
    );

    // Discovered services section
    html.push_str(
        "<section>\n\
         <div class=\"section-head\"><h2>Discovered Services</h2><span class=\"section-meta\">http://&lt;service&gt;.&lt;device&gt;.localhost</span></div>\n\
         <div id=\"services-body\">\n",
    );
    if overview.services.is_empty() {
        html.push_str(
            "<p class=\"empty\">No shared services discovered on currently online devices.</p>\n",
        );
    } else {
        html.push_str(
            "<div class=\"table-wrap\"><table>\n\
             <thead><tr><th>Device</th><th>ID</th><th>Kind</th><th>Service</th><th>Access</th></tr></thead>\n\
             <tbody>\n",
        );
        for svc in &overview.services {
            let access = match &svc.url {
                Some(url) => {
                    let escaped = escape_html(url);
                    format!("<a href=\"{escaped}\">{escaped}</a>")
                }
                None => format!("<code>{}</code>", escape_html(&svc.hint)),
            };
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td><code>{}</code></td><td><span class=\"pill pill-kind\">{}</span></td><td><code>{}</code></td><td>{access}</td></tr>",
                escape_html(&svc.device),
                escape_html(&svc.peer_id),
                escape_html(&svc.kind),
                escape_html(&svc.service),
            );
        }
        html.push_str("</tbody>\n</table></div>\n");
    }
    html.push_str("</div>\n</section>\n");

    // Devices roster section
    html.push_str(
        "<section>\n\
         <div class=\"section-head\"><h2>Devices</h2><span class=\"section-meta\">Noise KK authenticated peers</span></div>\n\
         <div id=\"peers-body\">\n",
    );
    if overview.peers.is_empty() {
        html.push_str(
            "<p class=\"empty\">No other devices are enrolled in this network yet.</p>\n",
        );
    } else {
        html.push_str(
            "<div class=\"table-wrap\"><table>\n\
             <thead><tr><th>Device</th><th>ID</th><th>Path</th><th>Latency</th><th>Mesh Address</th></tr></thead>\n\
             <tbody>\n",
        );
        for peer in &overview.peers {
            let (pill_class, label) = if !peer.online {
                ("pill pill-off", "Offline")
            } else if peer.relayed {
                ("pill pill-warn", "Relay")
            } else {
                ("pill pill-ok", "Direct")
            };
            let latency = peer
                .latency_ms
                .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td><code>{}</code></td><td><span class=\"{pill_class}\">{label}</span></td><td>{latency}</td><td><code>{}</code></td></tr>",
                escape_html(&peer.name),
                escape_html(&peer.id),
                escape_html(&peer.address),
            );
        }
        html.push_str("</tbody>\n</table></div>\n");
    }
    html.push_str("</div>\n</section>\n");

    // Transfers section
    html.push_str(
        "<section>\n\
         <div class=\"section-head\"><h2>Transfers</h2><span class=\"section-meta\">Verified chunked streams</span></div>\n\
         <div id=\"transfers-body\">\n",
    );
    if overview.transfers.is_empty() {
        html.push_str("<p class=\"empty\">No active or unfinished transfers.</p>\n");
    } else {
        html.push_str(
            "<div class=\"table-wrap\"><table>\n\
             <thead><tr><th>ID</th><th>Direction</th><th>Peer</th><th>File</th><th>Size</th></tr></thead>\n\
             <tbody>\n",
        );
        for tr in &overview.transfers {
            let _ = writeln!(
                html,
                "<tr><td><code>{}</code></td><td><span class=\"pill pill-kind\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&tr.id),
                escape_html(tr.direction),
                escape_html(&tr.device),
                escape_html(&tr.name),
                escape_html(&format_bytes(tr.size)),
            );
        }
        html.push_str("</tbody>\n</table></div>\n");
    }
    html.push_str("</div>\n</section>\n");

    // Guest grants section
    html.push_str(
        "<section>\n\
         <div class=\"section-head\"><h2>Guest Grants</h2><span class=\"section-meta\">Owner-authoritative policy</span></div>\n\
         <div id=\"grants-body\">\n",
    );
    if overview.grants.is_empty() {
        html.push_str("<p class=\"empty\">No active guest grants.</p>\n");
    } else {
        html.push_str(
            "<div class=\"table-wrap\"><table>\n\
             <thead><tr><th>Guest</th><th>Allowed Scopes</th><th>Expires</th></tr></thead>\n\
             <tbody>\n",
        );
        for grant in &overview.grants {
            let guest_label = match &grant.name {
                Some(name) => format!("{name} ({})", grant.peer_id),
                None => grant.peer_id.clone(),
            };
            let scopes = grant
                .scopes
                .as_deref()
                .filter(|s| !s.is_empty())
                .map_or_else(|| "all services".to_owned(), |s| s.join(", "));
            let exp_text = format_expiry_text(grant.expires_at, overview.now_unix);
            let pill_class = if grant.expired {
                "pill pill-off"
            } else {
                "pill pill-warn"
            };
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td><code>{}</code></td><td><span class=\"{pill_class}\">{}</span></td></tr>",
                escape_html(&guest_label),
                escape_html(&scopes),
                escape_html(&exp_text),
            );
        }
        html.push_str("</tbody>\n</table></div>\n");
    }
    html.push_str("</div>\n</section>\n");

    html.push_str(
        "<div class=\"status-bar\">\n\
         <span>Zero secrets exposed &middot; Localhost-only control plane</span>\n\
         <span id=\"last-updated\">Server-rendered snapshot</span>\n\
         </div>\n\
         </div>\n\
         <script src=\"/_leynet/app.js\" defer></script>\n\
         </body>\n\
         </html>\n",
    );
    html
}

#[cfg(test)]
fn render_landing_html(entries: &[DiscoveredEntry], listen_port: u16) -> String {
    let overview = DashboardOverview {
        self_id: "self".into(),
        role: "member",
        listen_port,
        now_unix: 0,
        health: DashboardHealth {
            summary: "Connected".into(),
            notices: Vec::new(),
        },
        peers: Vec::new(),
        services: dashboard_services_from_entries(entries, listen_port),
        transfers: Vec::new(),
        grants: Vec::new(),
        invite: None,
    };
    render_dashboard_html(&overview, None)
}

async fn write_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
    send_body: bool,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         {extra_headers}\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    if send_body && !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let remaining = self.prefix.len().saturating_sub(self.offset);
        if remaining > 0 {
            let to_copy = remaining.min(buf.remaining());
            let end = self.offset.saturating_add(to_copy);
            if let Some(slice) = self.prefix.get(self.offset..end) {
                buf.put_slice(slice);
                self.offset = end;
            } else {
                self.prefix = Vec::new();
                self.offset = 0;
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.offset >= self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

async fn find_peer_for_proxy(node: &Node, device: &str) -> Result<(leynet_host::Peer, Status)> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match node.find(device) {
            Ok(found) => return Ok(found),
            Err(e) => {
                let waiting_for_directory = node.snapshot().ok().and_then(|s| s.owner).is_none();
                if !waiting_for_directory || Instant::now() >= end {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn read_bounded_body(
    socket: &mut TcpStream,
    initial: &[u8],
    expected_len: usize,
) -> std::result::Result<Vec<u8>, u16> {
    if expected_len > MAX_CONTROL_BODY_BYTES {
        return Err(413);
    }
    if initial.len() >= expected_len {
        return Ok(initial[..expected_len].to_vec());
    }
    let mut body = Vec::with_capacity(expected_len);
    body.extend_from_slice(initial);
    let mut chunk = [0u8; 1024];
    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        let read_res =
            tokio::time::timeout(HEADER_READ_TIMEOUT, socket.read(&mut chunk[..to_read])).await;
        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) => return Err(400),
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(408),
        }
    }
    Ok(body)
}

async fn write_json_error(socket: &mut TcpStream, status: u16, reason: &str, message: &str) {
    let body = serde_json::to_vec(&serde_json::json!({ "error": message }))
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    let _ = write_http_response(
        socket,
        status,
        reason,
        "application/json",
        &body,
        ASSET_SECURITY_HEADERS,
        true,
    )
    .await;
}

async fn write_json_ok(socket: &mut TcpStream, payload: &serde_json::Value) {
    match serde_json::to_vec(payload) {
        Ok(body) => {
            let _ = write_http_response(
                socket,
                200,
                "OK",
                "application/json",
                &body,
                ASSET_SECURITY_HEADERS,
                true,
            )
            .await;
        }
        Err(_) => {
            write_json_error(
                socket,
                500,
                "Internal Server Error",
                "Failed to serialize response.",
            )
            .await;
        }
    }
}

fn require_owner_node(node: &Node) -> std::result::Result<(), &'static str> {
    match node.snapshot() {
        Ok(snap) if node.owns(&snap) == Some(true) => Ok(()),
        Ok(_) => Err("Only the device that owns this network can perform this action."),
        Err(_) => Err("Could not query local network role."),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_post(
    node: &Arc<Node>,
    control: &Arc<DashboardControl>,
    socket: &mut TcpStream,
    parsed: &ParsedHttpHead,
    initial_body: &[u8],
    listen_port: u16,
    path: &str,
    peer_is_loopback: bool,
) {
    if let Err(err) =
        verify_csrf_and_origin(parsed, listen_port, &control.csrf_token, peer_is_loopback)
    {
        match err {
            CsrfFailure::Forbidden(msg) => write_json_error(socket, 403, "Forbidden", msg).await,
            CsrfFailure::UnsupportedMediaType => {
                write_json_error(
                    socket,
                    415,
                    "Unsupported Media Type",
                    "Control requests must use Content-Type: application/json.",
                )
                .await;
            }
        }
        return;
    }

    let Some(content_length) = parsed.content_length else {
        write_json_error(
            socket,
            411,
            "Length Required",
            "Control requests must specify Content-Length.",
        )
        .await;
        return;
    };

    let body = match read_bounded_body(socket, initial_body, content_length).await {
        Ok(body) => body,
        Err(413) => {
            write_json_error(
                socket,
                413,
                "Payload Too Large",
                "Control request body exceeds 4 KiB limit.",
            )
            .await;
            return;
        }
        Err(408) => {
            write_json_error(socket, 408, "Request Timeout", "Timed out reading body.").await;
            return;
        }
        Err(_) => {
            write_json_error(socket, 400, "Bad Request", "Malformed request body.").await;
            return;
        }
    };

    match path {
        "/_leynet/api/invite" => {
            if let Err(msg) = require_owner_node(node) {
                write_json_error(socket, 403, "Forbidden", msg).await;
                return;
            }
            let req: InviteApiRequest = match serde_json::from_slice(&body) {
                Ok(req) => req,
                Err(_) => {
                    write_json_error(socket, 400, "Bad Request", "Invalid JSON payload.").await;
                    return;
                }
            };
            let validated_name = match req.name.as_deref() {
                Some(raw) if !raw.trim().is_empty() => match validate_device_display_name(raw) {
                    Ok(n) => Some(n),
                    Err(msg) => {
                        write_json_error(socket, 400, "Bad Request", msg).await;
                        return;
                    }
                },
                _ => None,
            };
            // A blank entry is refused, not skipped. Skipping the last one would
            // remove the restriction.
            let ttl = req.ttl.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let only: Vec<_> = req.only.iter().map(|s| s.trim().to_owned()).collect();
            let limits = match crate::grants::Limits::new(&only, ttl) {
                Ok(limits) => limits,
                Err(e) => {
                    write_json_error(socket, 400, "Bad Request", &e.to_string()).await;
                    return;
                }
            };

            // Serialize invite lifecycle transitions so concurrent requests and
            // stale background tasks cannot cancel or clobber a newer invitation.
            let (code_text, link_text, qr_text) = {
                let _invite_op = control.invite_op.lock().await;
                control.take_and_abort_invite().await;
                let _ = node.net.cancel_invite().await;
                let _ = node.grants.sweep_expired(&node.net).await;

                let pair_code = match node.net.invite_with_access(crate::node::ACCESS).await {
                    Ok(code) => code,
                    Err(e) => {
                        write_json_error(socket, 503, "Service Unavailable", &e.to_string()).await;
                        return;
                    }
                };
                let code_text = Zeroizing::new(pair_code.expose().to_owned());
                let link_text = Zeroizing::new(pair_code.deep_link().to_string());
                let qr_text = pair_code
                    .qr_unicode()
                    .map(|q| q.to_string())
                    .unwrap_or_default();

                let initial_status = DashboardInviteStatus {
                    stage: "waiting_for_joiner",
                    candidate_peer_id: None,
                    name: validated_name.clone(),
                    ttl: ttl.map(str::to_owned),
                    only: limits.only().to_vec(),
                    message: "Waiting for the other device to enter the code.".into(),
                };

                // Install the active invite state BEFORE spawning the reviewer task
                // so a fast review() completion always observes this invite's slot.
                let invite_id = control.next_invite_id();
                control.install_invite(invite_id, initial_status).await;

                let node_bg = node.clone();
                let control_bg = control.clone();
                let name_bg = validated_name.clone();
                let limits_bg = limits.clone();
                let handle = tokio::spawn(async move {
                    let pending = match node_bg.net.review().await {
                        Ok(p) => p,
                        Err(e) => {
                            let msg = sanitize_text(&e.to_string(), 160);
                            control_bg
                                .update_invite_if_current(invite_id, |active| {
                                    active.status.stage = "failed";
                                    active.status.message = msg;
                                })
                                .await;
                            return;
                        }
                    };
                    let peer_id = pending.enrollment().peer;
                    let peer_text = peer_id.text();
                    let (tx, rx) = oneshot::channel::<Option<String>>();
                    let installed = control_bg
                        .update_invite_if_current(invite_id, |active| {
                            active.status.stage = "awaiting_approval";
                            active.status.candidate_peer_id = Some(peer_text.clone());
                            active.status.message =
                                format!("Device {peer_text} entered the code. Approve within 12s.");
                            active.decision_tx = Some(tx);
                        })
                        .await;
                    if !installed {
                        // This invite was already cancelled or superseded by a newer one.
                        drop(pending);
                        return;
                    }
                    match tokio::time::timeout(Duration::from_secs(12), rx).await {
                        Ok(Ok(override_name)) => {
                            // Too late to abort this task. A cancellation or a new
                            // invitation withdraws the approval itself instead.
                            control_bg
                                .update_invite_if_current(invite_id, |active| active.task = None)
                                .await;
                            let name = override_name.or(name_bg);
                            match crate::grants::admit(&node_bg, pending, name, limits_bg).await {
                                Ok((_, final_name)) => {
                                    control_bg
                                        .update_invite_if_current(invite_id, |active| {
                                            active.status.stage = "approved";
                                            active.status.message = format!("Added {final_name}.");
                                            active.decision_tx = None;
                                        })
                                        .await;
                                }
                                Err(e) => {
                                    let msg = sanitize_text(&e.to_string(), 160);
                                    control_bg
                                        .update_invite_if_current(invite_id, |active| {
                                            active.status.stage = "failed";
                                            active.status.message = msg;
                                            active.decision_tx = None;
                                        })
                                        .await;
                                }
                            }
                        }
                        _ => {
                            drop(pending);
                            let _op = control_bg.invite_op.lock().await;
                            let still_current = control_bg
                                .update_invite_if_current(invite_id, |active| {
                                    active.status.stage = "failed";
                                    active.status.message =
                                        "Approval timed out or was declined.".into();
                                    active.decision_tx = None;
                                })
                                .await;
                            if still_current {
                                let _ = node_bg.net.cancel_invite().await;
                            }
                        }
                    }
                });

                control
                    .attach_invite_task(invite_id, handle.abort_handle())
                    .await;
                (code_text, link_text, qr_text)
            };

            write_json_ok(
                socket,
                &serde_json::json!({
                    "code": code_text.as_str(),
                    "link": link_text.as_str(),
                    "qr_unicode": qr_text,
                    "name": validated_name,
                    "ttl": ttl,
                    "only": limits.only(),
                }),
            )
            .await;
        }
        "/_leynet/api/invite/approve" => {
            if let Err(msg) = require_owner_node(node) {
                write_json_error(socket, 403, "Forbidden", msg).await;
                return;
            }
            let req: ApproveApiRequest = if body.is_empty() {
                ApproveApiRequest { name: None }
            } else {
                match serde_json::from_slice(&body) {
                    Ok(req) => req,
                    Err(_) => {
                        write_json_error(socket, 400, "Bad Request", "Invalid JSON payload.").await;
                        return;
                    }
                }
            };
            let override_name = match req.name.as_deref() {
                Some(raw) if !raw.trim().is_empty() => match validate_device_display_name(raw) {
                    Ok(n) => Some(n),
                    Err(msg) => {
                        write_json_error(socket, 400, "Bad Request", msg).await;
                        return;
                    }
                },
                _ => None,
            };
            let tx = {
                let mut guard = control.invite.lock().await;
                guard.as_mut().and_then(|active| active.decision_tx.take())
            };
            let Some(tx) = tx else {
                write_json_error(
                    socket,
                    409,
                    "Conflict",
                    "No device is currently awaiting approval.",
                )
                .await;
                return;
            };
            if tx.send(override_name).is_err() {
                write_json_error(
                    socket,
                    409,
                    "Conflict",
                    "The pending approval expired before it could be confirmed.",
                )
                .await;
                return;
            }
            write_json_ok(socket, &serde_json::json!({ "ok": true })).await;
        }
        "/_leynet/api/invite/cancel" => {
            if let Err(msg) = require_owner_node(node) {
                write_json_error(socket, 403, "Forbidden", msg).await;
                return;
            }
            {
                let _invite_op = control.invite_op.lock().await;
                control.take_and_abort_invite().await;
                let _ = node.net.cancel_invite().await;
            }
            write_json_ok(socket, &serde_json::json!({ "ok": true })).await;
        }
        "/_leynet/api/revoke" => {
            if let Err(msg) = require_owner_node(node) {
                write_json_error(socket, 403, "Forbidden", msg).await;
                return;
            }
            let req: RevokeApiRequest = match serde_json::from_slice(&body) {
                Ok(req) => req,
                Err(_) => {
                    write_json_error(socket, 400, "Bad Request", "Invalid JSON payload.").await;
                    return;
                }
            };
            let Ok(id) = Id::parse(req.peer_id.trim()) else {
                write_json_error(socket, 400, "Bad Request", "Invalid peer_id.").await;
                return;
            };
            if let Err(e) = node.net.revoke(id).await {
                write_json_error(socket, 409, "Conflict", &e.to_string()).await;
                return;
            }
            let _ = node.grants.remove(id);
            write_json_ok(socket, &serde_json::json!({ "ok": true })).await;
        }
        "/_leynet/api/rename" => {
            if let Err(msg) = require_owner_node(node) {
                write_json_error(socket, 403, "Forbidden", msg).await;
                return;
            }
            let req: RenameApiRequest = match serde_json::from_slice(&body) {
                Ok(req) => req,
                Err(_) => {
                    write_json_error(socket, 400, "Bad Request", "Invalid JSON payload.").await;
                    return;
                }
            };
            let name = match validate_device_display_name(&req.name) {
                Ok(n) => n,
                Err(msg) => {
                    write_json_error(socket, 400, "Bad Request", msg).await;
                    return;
                }
            };
            let (peer, status) = match node.find(req.peer_id.trim()) {
                Ok(found) => found,
                Err(e) => {
                    write_json_error(socket, 404, "Not Found", &e.to_string()).await;
                    return;
                }
            };
            if let Err(e) = node
                .net
                .set_member(peer.id(), name.as_str(), status.access)
                .await
            {
                write_json_error(socket, 409, "Conflict", &e.to_string()).await;
                return;
            }
            let _ = node.grants.rename(peer.id(), &name);
            write_json_ok(socket, &serde_json::json!({ "ok": true, "name": name })).await;
        }
        "/_leynet/api/transfers/cancel" => {
            let req: CancelTransferApiRequest = match serde_json::from_slice(&body) {
                Ok(req) => req,
                Err(_) => {
                    write_json_error(socket, 400, "Bad Request", "Invalid JSON payload.").await;
                    return;
                }
            };
            let id = req.id.trim().to_owned();
            if id.is_empty() || id.len() > 64 {
                write_json_error(socket, 400, "Bad Request", "Invalid transfer id.").await;
                return;
            }
            if id.starts_with("in-") {
                let discard_res: Result<()> = (|| {
                    let mut running = node.arrivals.lock().map_err(|_| Error::State)?;
                    running.retain(|_, t| !t.is_finished());
                    if node
                        .transfers
                        .incoming()?
                        .iter()
                        .any(|e| e.id() == id && running.contains_key(&e.path))
                    {
                        return Err(
                            "Transfer is actively receiving; wait or stop leynet up first.".into(),
                        );
                    }
                    let _ = node.transfers.discard(&id)?;
                    Ok(())
                })();
                match discard_res {
                    Ok(()) => write_json_ok(socket, &serde_json::json!({ "ok": true })).await,
                    Err(e) => write_json_error(socket, 409, "Conflict", &e.to_string()).await,
                }
            } else {
                let entries = match node.transfers.select(&[id]) {
                    Ok(entries) => entries,
                    Err(e) => {
                        write_json_error(socket, 404, "Not Found", &e.to_string()).await;
                        return;
                    }
                };
                for entry in entries {
                    if let Err(e) = crate::transfers::cancel(node, &entry).await {
                        write_json_error(socket, 409, "Conflict", &e.to_string()).await;
                        return;
                    }
                    let _ = crate::transfers::withdraw(node, &entry).await;
                }
                write_json_ok(socket, &serde_json::json!({ "ok": true })).await;
            }
        }
        _ => {
            write_json_error(socket, 404, "Not Found", "Not Found").await;
        }
    }
}

async fn handle_landing(
    node: &Arc<Node>,
    control: &Arc<DashboardControl>,
    socket: &mut TcpStream,
    parsed: &ParsedHttpHead,
    initial_body: &[u8],
    listen_port: u16,
    peer_is_loopback: bool,
) {
    let path = parsed.target.split('?').next().unwrap_or(&parsed.target);
    let is_control_post = matches!(
        path,
        "/_leynet/api/invite"
            | "/_leynet/api/invite/approve"
            | "/_leynet/api/invite/cancel"
            | "/_leynet/api/revoke"
            | "/_leynet/api/rename"
            | "/_leynet/api/transfers/cancel"
    );

    if is_control_post {
        if parsed.method != "POST" {
            let _ = write_http_response(
                socket,
                405,
                "Method Not Allowed",
                "text/plain; charset=utf-8",
                b"Method Not Allowed\n",
                "Allow: POST\r\n",
                true,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
        handle_control_post(
            node,
            control,
            socket,
            parsed,
            initial_body,
            listen_port,
            path,
            peer_is_loopback,
        )
        .await;
        let _ = socket.shutdown().await;
        return;
    }

    let send_body = match parsed.method.as_str() {
        "GET" => true,
        "HEAD" => false,
        _ => {
            let _ = write_http_response(
                socket,
                405,
                "Method Not Allowed",
                "text/plain; charset=utf-8",
                b"Method Not Allowed\n",
                "Allow: GET, HEAD\r\n",
                true,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
    };

    match path {
        "/_leynet/app.css" => {
            let _ = write_http_response(
                socket,
                200,
                "OK",
                "text/css; charset=utf-8",
                DASHBOARD_CSS.as_bytes(),
                ASSET_SECURITY_HEADERS,
                send_body,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
        "/_leynet/app.js" => {
            let _ = write_http_response(
                socket,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                DASHBOARD_JS.as_bytes(),
                ASSET_SECURITY_HEADERS,
                send_body,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
        "/_leynet/api/overview" => {
            let entries = match discover_entries(node, DISCOVER_HTTP_TIMEOUT).await {
                Ok(entries) => entries,
                Err(_) => {
                    let _ = write_http_response(
                        socket,
                        503,
                        "Service Unavailable",
                        "text/plain; charset=utf-8",
                        b"Could not query LeyNet overview.\n",
                        ASSET_SECURITY_HEADERS,
                        send_body,
                    )
                    .await;
                    let _ = socket.shutdown().await;
                    return;
                }
            };
            let overview =
                match build_dashboard_overview(node, control, &entries, listen_port).await {
                    Ok(overview) => overview,
                    Err(_) => {
                        let _ = write_http_response(
                            socket,
                            503,
                            "Service Unavailable",
                            "text/plain; charset=utf-8",
                            b"Could not build LeyNet overview.\n",
                            ASSET_SECURITY_HEADERS,
                            send_body,
                        )
                        .await;
                        let _ = socket.shutdown().await;
                        return;
                    }
                };
            match serde_json::to_vec_pretty(&overview) {
                Ok(body) => {
                    let _ = write_http_response(
                        socket,
                        200,
                        "OK",
                        "application/json",
                        &body,
                        ASSET_SECURITY_HEADERS,
                        send_body,
                    )
                    .await;
                }
                Err(_) => {
                    let _ = write_http_response(
                        socket,
                        500,
                        "Internal Server Error",
                        "text/plain; charset=utf-8",
                        b"Failed to serialize dashboard overview.\n",
                        ASSET_SECURITY_HEADERS,
                        send_body,
                    )
                    .await;
                }
            }
            let _ = socket.shutdown().await;
            return;
        }
        "/services.json" | "/" | "/index.html" => {}
        _ => {
            let _ = write_http_response(
                socket,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"Not Found\n",
                ASSET_SECURITY_HEADERS,
                send_body,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
    }

    let want_json = path == "/services.json" || accepts_json(parsed.accept.as_deref());

    let entries = match discover_entries(node, DISCOVER_HTTP_TIMEOUT).await {
        Ok(entries) => entries,
        Err(_) => {
            let _ = write_http_response(
                socket,
                503,
                "Service Unavailable",
                "text/plain; charset=utf-8",
                b"Could not query LeyNet services.\n",
                ASSET_SECURITY_HEADERS,
                send_body,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
    };

    if want_json {
        let rows: Vec<DiscoveredService> = entries.into_iter().map(|e| e.row).collect();
        match serde_json::to_vec_pretty(&rows) {
            Ok(body) => {
                let _ = write_http_response(
                    socket,
                    200,
                    "OK",
                    "application/json",
                    &body,
                    ASSET_SECURITY_HEADERS,
                    send_body,
                )
                .await;
            }
            Err(_) => {
                let _ = write_http_response(
                    socket,
                    500,
                    "Internal Server Error",
                    "text/plain; charset=utf-8",
                    b"Failed to serialize discovered services.\n",
                    ASSET_SECURITY_HEADERS,
                    send_body,
                )
                .await;
            }
        }
    } else {
        let overview = match build_dashboard_overview(node, control, &entries, listen_port).await {
            Ok(overview) => overview,
            Err(_) => {
                let _ = write_http_response(
                    socket,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    b"Could not render LeyNet dashboard.\n",
                    ASSET_SECURITY_HEADERS,
                    send_body,
                )
                .await;
                let _ = socket.shutdown().await;
                return;
            }
        };
        let csrf = (peer_is_loopback && is_loopback_host_header(&parsed.host))
            .then_some(control.csrf_token.as_str());
        let html = render_dashboard_html(&overview, csrf);
        let _ = write_http_response(
            socket,
            200,
            "OK",
            "text/html; charset=utf-8",
            html.as_bytes(),
            DASHBOARD_SECURITY_HEADERS,
            send_body,
        )
        .await;
    }
    let _ = socket.shutdown().await;
}

async fn handle_http_connection(
    node: Arc<Node>,
    control: Arc<DashboardControl>,
    mut socket: TcpStream,
    listen_port: u16,
) {
    let _ = socket.set_nodelay(true);
    let peer_is_loopback = socket
        .peer_addr()
        .is_ok_and(|addr| addr.ip().to_canonical().is_loopback());

    let (buf, header_end) =
        match tokio::time::timeout(HEADER_READ_TIMEOUT, read_http_head(&mut socket)).await {
            Ok(Ok(head)) => head,
            Ok(Err(HeaderReadError::Empty | HeaderReadError::Io)) => {
                let _ = socket.shutdown().await;
                return;
            }
            Ok(Err(HeaderReadError::TooLarge)) => {
                let _ = write_http_response(
                    &mut socket,
                    431,
                    "Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    b"Request header block exceeds 64 KiB limit.\n",
                    "",
                    true,
                )
                .await;
                let _ = socket.shutdown().await;
                return;
            }
            Ok(Err(HeaderReadError::Malformed)) => {
                let _ = write_http_response(
                    &mut socket,
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    b"Malformed HTTP request headers.\n",
                    "",
                    true,
                )
                .await;
                let _ = socket.shutdown().await;
                return;
            }
            Err(_) => {
                let _ = write_http_response(
                    &mut socket,
                    408,
                    "Request Timeout",
                    "text/plain; charset=utf-8",
                    b"Timed out reading HTTP request headers.\n",
                    "",
                    true,
                )
                .await;
                let _ = socket.shutdown().await;
                return;
            }
        };

    let Some(raw_head) = buf.get(..header_end) else {
        let _ = socket.shutdown().await;
        return;
    };

    let parsed = match parse_http_head(raw_head) {
        Ok(parsed) => parsed,
        Err(HttpParseError::Malformed) => {
            let _ = write_http_response(
                &mut socket,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"Malformed HTTP request.\n",
                "",
                true,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
        Err(HttpParseError::UnrecognizedHost) => {
            let body = format!(
                "Unrecognized Host header. Use http://<service>.<device>.localhost:{listen_port}/\n"
            );
            let _ = write_http_response(
                &mut socket,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                body.as_bytes(),
                "",
                true,
            )
            .await;
            let _ = socket.shutdown().await;
            return;
        }
    };

    match &parsed.route {
        HttpRoute::Landing => {
            let initial_body = buf.get(header_end..).unwrap_or(&[]);
            handle_landing(
                &node,
                &control,
                &mut socket,
                &parsed,
                initial_body,
                listen_port,
                peer_is_loopback,
            )
            .await;
        }
        HttpRoute::Service { service, device } => {
            let (peer, status) = match find_peer_for_proxy(&node, device).await {
                Ok(found) => found,
                Err(_) => {
                    let body = format!("Device '{}' was not found.\n", sanitize_text(device, 64));
                    let _ = write_http_response(
                        &mut socket,
                        404,
                        "Not Found",
                        "text/plain; charset=utf-8",
                        body.as_bytes(),
                        "",
                        true,
                    )
                    .await;
                    let _ = socket.shutdown().await;
                    return;
                }
            };

            let stream = match node
                .ask(
                    &peer,
                    &status,
                    &Call::Open {
                        name: service.clone(),
                    },
                )
                .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    let detail = sanitize_text(&err.to_string(), 200);
                    let body = if detail.is_empty() {
                        "Bad Gateway: remote service could not be opened.\n".to_owned()
                    } else {
                        format!("Bad Gateway: {detail}\n")
                    };
                    let _ = write_http_response(
                        &mut socket,
                        502,
                        "Bad Gateway",
                        "text/plain; charset=utf-8",
                        body.as_bytes(),
                        "",
                        true,
                    )
                    .await;
                    let _ = socket.shutdown().await;
                    return;
                }
            };

            let (read_half, write_half) = socket.into_split();
            let prefixed_reader = PrefixedReader::new(buf, read_half);
            let _ = tunnel::run_io(peer, SHARE_CHANNEL, stream, prefixed_reader, write_half).await;
        }
    }
}

/// Run the local HTTP host proxy routing `<service>.<device>.localhost:<port>`.
pub async fn http_proxy(node: Arc<Node>, listener: TcpListener) -> Result<()> {
    let listen_port = listener.local_addr()?.port();
    let permits = Arc::new(Semaphore::new(MAX_PROXY_CONNECTIONS));
    let control = Arc::new(DashboardControl::new()?);

    loop {
        let socket = match listener.accept().await {
            Ok((socket, _)) => socket,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let node = node.clone();
        let control = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_http_connection(node, control, socket, listen_port).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_bind_parses_ports_and_addresses() {
        let port_only: HttpBind = "8080".parse().unwrap();
        assert_eq!(port_only.addr(), SocketAddr::from(([127, 0, 0, 1], 8080)));

        let v4: HttpBind = "127.0.0.1:9000".parse().unwrap();
        assert_eq!(v4.addr(), SocketAddr::from(([127, 0, 0, 1], 9000)));

        let v6: HttpBind = "[::1]:8443".parse().unwrap();
        assert_eq!(
            v6.addr(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443)
        );

        for bad in ["", "70000", "localhost:8080", "not-a-port", "127.0.0.1"] {
            assert!(bad.parse::<HttpBind>().is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_http_host_routes_landing_services_and_rejects_invalid() {
        assert_eq!(parse_http_host("localhost"), Ok(HttpRoute::Landing));
        assert_eq!(parse_http_host("LOCALHOST:8080"), Ok(HttpRoute::Landing));
        assert_eq!(parse_http_host("127.0.0.1:8080"), Ok(HttpRoute::Landing));
        assert_eq!(parse_http_host("[::1]:8080"), Ok(HttpRoute::Landing));
        assert_eq!(parse_http_host("[::1]"), Ok(HttpRoute::Landing));
        assert_eq!(parse_http_host("192.168.1.5:8080"), Ok(HttpRoute::Landing));

        assert_eq!(
            parse_http_host("app.owner.localhost:8080"),
            Ok(HttpRoute::Service {
                service: "app".into(),
                device: "owner".into(),
            })
        );
        assert_eq!(
            parse_http_host("WEB-UI.MY-LAPTOP.LOCALHOST:3000"),
            Ok(HttpRoute::Service {
                service: "web-ui".into(),
                device: "my-laptop".into(),
            })
        );
        assert_eq!(
            parse_http_host("api.sub.device.localhost"),
            Ok(HttpRoute::Service {
                service: "api".into(),
                device: "sub.device".into(),
            })
        );

        assert_eq!(
            parse_http_host("invalid.example.com:8080"),
            Err(HttpParseError::UnrecognizedHost)
        );
        assert_eq!(
            parse_http_host("onlyone.localhost:8080"),
            Err(HttpParseError::UnrecognizedHost)
        );
        assert_eq!(
            parse_http_host(&format!("{}.owner.localhost:8080", "a".repeat(33))),
            Err(HttpParseError::UnrecognizedHost)
        );

        for malformed in [
            "",
            "app.owner.localhost:0",
            "app.owner.localhost:99999",
            "app.owner.localhost:abc",
            "app.owner.localhost:8080:9090",
            "app_bad.owner.localhost:8080",
            "app.owner.localhost/evil",
            "app..owner.localhost",
            ".owner.localhost",
            "[not-ipv6]:8080",
            "[::1]:0",
            "[::1]extra",
        ] {
            assert_eq!(
                parse_http_host(malformed),
                Err(HttpParseError::Malformed),
                "{malformed}"
            );
        }
    }

    #[test]
    fn parse_http_head_handles_valid_duplicate_and_malformed_headers() {
        let req = b"GET /hello?x=1 HTTP/1.1\r\nhOsT: app.owner.localhost:8080\r\nAccept: application/json\r\n\r\n";
        let parsed = parse_http_head(req).unwrap();
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.target, "/hello?x=1");
        assert_eq!(
            parsed.route,
            HttpRoute::Service {
                service: "app".into(),
                device: "owner".into(),
            }
        );
        assert!(accepts_json(parsed.accept.as_deref()));

        // Browser Accept prefers text/html over application/json.
        assert!(!accepts_json(Some(
            "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
        )));
        assert!(accepts_json(Some(
            "application/json, text/html;q=0.5, */*;q=0.1"
        )));
        assert!(!accepts_json(Some("*/*")));

        // Duplicate / conflicting Host headers must fail closed.
        let dup_host =
            b"GET / HTTP/1.1\r\nHost: localhost:8080\r\nHost: app.owner.localhost:8080\r\n\r\n";
        assert_eq!(parse_http_head(dup_host), Err(HttpParseError::Malformed));

        let same_dup = b"GET / HTTP/1.1\r\nHost: localhost:8080\r\nHost: localhost:8080\r\n\r\n";
        assert_eq!(parse_http_head(same_dup), Err(HttpParseError::Malformed));

        // Missing Host, invalid HTTP version, bare LF, and NUL injection fail closed.
        for bad in [
            &b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"[..],
            &b"GET / HTTP/2.0\r\nHost: localhost\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: localhost\nX-Smuggled: 1\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: local\0host\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nBad Header: x\r\nHost: localhost\r\n\r\n"[..],
        ] {
            assert_eq!(parse_http_head(bad), Err(HttpParseError::Malformed));
        }
    }

    #[tokio::test]
    async fn read_http_head_enforces_64kib_cap_and_preserves_pipelined_body() {
        // Normal request with pipelined POST body bytes delivered together.
        let (mut client, mut server) = tokio::io::duplex(4096);
        let raw = b"POST /echo HTTP/1.1\r\nHost: app.owner.localhost:8080\r\nContent-Length: 11\r\n\r\nhello world";
        client.write_all(raw).await.unwrap();
        let (buf, head_end) = read_http_head(&mut server).await.unwrap();
        assert_eq!(&buf[..head_end], &raw[..raw.len() - 11]);
        assert_eq!(&buf[head_end..], b"hello world");

        // Exact 64 KiB header block is accepted; 64 KiB + 1 byte is rejected.
        let (mut client, mut server) = tokio::io::duplex(128 * 1024);
        let mut exact = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: ".to_vec();
        exact.resize(MAX_HTTP_HEADER_BYTES - 4, b'a');
        exact.extend_from_slice(b"\r\n\r\n");
        assert_eq!(exact.len(), MAX_HTTP_HEADER_BYTES);
        let exact_writer = tokio::spawn(async move {
            let _ = client.write_all(&exact).await;
        });
        let (exact_buf, exact_end) = read_http_head(&mut server).await.unwrap();
        assert_eq!(exact_end, MAX_HTTP_HEADER_BYTES);
        assert_eq!(exact_buf.len(), MAX_HTTP_HEADER_BYTES);
        let _ = exact_writer.await;

        // Header block exceeding 64 KiB must fail with TooLarge.
        let (mut client, mut server) = tokio::io::duplex(128 * 1024);
        let mut oversized = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: ".to_vec();
        oversized.resize(MAX_HTTP_HEADER_BYTES + 16, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&oversized).await;
        });
        assert_eq!(
            read_http_head(&mut server).await,
            Err(HeaderReadError::TooLarge)
        );
        drop(server);
        let _ = writer.await;

        // Truncated header without terminator fails with Malformed.
        let (mut client, mut server) = tokio::io::duplex(256);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost")
            .await
            .unwrap();
        drop(client);
        assert_eq!(
            read_http_head(&mut server).await,
            Err(HeaderReadError::Malformed)
        );

        // Clean immediate EOF returns Empty.
        let (client, mut server) = tokio::io::duplex(64);
        drop(client);
        assert_eq!(
            read_http_head(&mut server).await,
            Err(HeaderReadError::Empty)
        );
    }

    #[tokio::test]
    async fn prefixed_reader_replays_exact_prefix_before_inner_stream() {
        let (mut client, server) = tokio::io::duplex(128);
        let prefix = b"POST /echo HTTP/1.1\r\nHost: app.owner.localhost\r\n\r\npart1-".to_vec();
        client.write_all(b"part2-tail").await.unwrap();
        drop(client);

        let mut reader = PrefixedReader::new(prefix.clone(), server);
        let mut out = Vec::new();
        let mut small = [0u8; 7];
        loop {
            let n = reader.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&small[..n]);
        }
        let mut expected = prefix;
        expected.extend_from_slice(b"part2-tail");
        assert_eq!(out, expected);
    }

    #[test]
    fn html_escaping_blocks_xss_in_landing_page() {
        assert_eq!(
            escape_html("<script>alert(\"x\" & 'y')</script>"),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );

        let entries = vec![DiscoveredEntry {
            row: DiscoveredService {
                device: "<img src=x onerror=alert(1)>".into(),
                peer_id: "deadbeef<1>".into(),
                service: "app".into(),
                kind: "tcp".into(),
                hint: "leynet up --forward PORT=owner/app".into(),
            },
            host_label: "owner".into(),
        }];
        let html = render_landing_html(&entries, 8080);
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("deadbeef&lt;1&gt;"));
        assert!(html.contains("http://app.owner.localhost:8080/"));
    }

    #[test]
    fn filter_advertised_respects_per_capability_grants() {
        let advertised = AdvertisedServices {
            shares: vec!["app".into(), "ssh".into()],
            inbox: true,
            proxy: true,
            syncs: vec!["notes".into(), "photos".into()],
        };
        let filtered = filter_advertised(&advertised, |cap| {
            matches!(cap, "app" | "files" | "sync:notes")
        });
        assert_eq!(
            filtered,
            AdvertisedServices {
                shares: vec!["app".into()],
                inbox: true,
                proxy: false,
                syncs: vec!["notes".into()],
            }
        );
    }

    #[test]
    fn table_formatting_handles_empty_and_aligned_rows() {
        assert_eq!(format_services_table(&[]), "No shared services discovered.");
        let rows = vec![DiscoveredService {
            device: "owner".into(),
            peer_id: "0123456789abcdef".into(),
            service: "app".into(),
            kind: "tcp".into(),
            hint: "leynet up --forward PORT=owner/app".into(),
        }];
        let rendered = format_services_table(&rows);
        assert!(rendered.starts_with("DEVICE"));
        assert!(rendered.contains("SERVICE"));
        assert!(rendered.contains("0123456789abcdef"));
        assert!(rendered.contains("leynet up --forward PORT=owner/app"));
    }

    #[test]
    fn host_label_handles_owner_spaces_and_collisions() {
        let make_status = |id: &str, name: &str| Status {
            id: id.into(),
            name: name.into(),
            address: "100.64.0.1".into(),
            ipv6: "fd00::1".into(),
            mac: "02:00:00:00:00:01".into(),
            endpoint: None,
            via: None,
            meet: None,
            online: true,
            state: Default::default(),
            gateway: false,
            path_revision: 0,
            service_grant: true,
            automatic: false,
            relayed: false,
            direct_check: None,
            access: crate::node::ACCESS,
            latency_ms: None,
            negotiated: None,
        };

        let owner_default = make_status("bf572d8312b8d121", "Owner d121");
        assert_eq!(
            host_label_for_peer(&owner_default, true, true, false),
            "owner"
        );

        let laptop = make_status("1111222233334444", "Laptop");
        assert_eq!(host_label_for_peer(&laptop, false, true, false), "laptop");

        let spaced = make_status("aaaabbbbccccdddd", "Bryan's Mac");
        assert_eq!(
            host_label_for_peer(&spaced, false, true, false),
            "aaaabbbbccccdddd"
        );

        // Duplicate name falls back to peer ID.
        assert_eq!(
            host_label_for_peer(&laptop, false, true, true),
            "1111222233334444"
        );

        // Non-owner named "owner" falls back to peer ID when an owner exists.
        let fake_owner = make_status("9999888877776666", "owner");
        assert_eq!(
            host_label_for_peer(&fake_owner, false, true, false),
            "9999888877776666"
        );
    }

    #[test]
    fn csrf_and_origin_verification_fails_closed() {
        let token = "0123456789abcdef0123456789abcdef";
        let make = |host: &str,
                    origin: Option<&str>,
                    site: Option<&str>,
                    ct: Option<&str>,
                    tok: Option<&str>| {
            ParsedHttpHead {
                method: "POST".into(),
                target: "/_leynet/api/invite".into(),
                route: HttpRoute::Landing,
                host: host.into(),
                accept: None,
                origin: origin.map(str::to_owned),
                sec_fetch_site: site.map(str::to_owned),
                content_type: ct.map(str::to_owned),
                content_length: Some(2),
                csrf_token: tok.map(str::to_owned),
            }
        };

        assert!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("same-origin"),
                    Some("application/json; charset=utf-8"),
                    Some(token)
                ),
                8080,
                token,
                true
            )
            .is_ok()
        );
        assert!(
            verify_csrf_and_origin(
                &make(
                    "127.0.0.1:8080",
                    Some("http://127.0.0.1:8080"),
                    None,
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                true
            )
            .is_ok()
        );
        assert!(
            verify_csrf_and_origin(
                &make(
                    "[::1]:8080",
                    Some("http://[::1]:8080"),
                    Some("same-origin"),
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                true
            )
            .is_ok()
        );

        // Non-loopback remote peer spoofing Host: localhost must fail closed.
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("same-origin"),
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                false
            ),
            Err(CsrfFailure::Forbidden(_))
        ));

        // Non-loopback host, cross-origin, cross-site, wrong Content-Type, missing/bad token must fail.
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "192.168.1.5:8080",
                    Some("http://localhost:8080"),
                    None,
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::Forbidden(_))
        ));
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("https://evil.example"),
                    Some("same-origin"),
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::Forbidden(_))
        ));
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("cross-site"),
                    Some("application/json"),
                    Some(token)
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::Forbidden(_))
        ));
        assert_eq!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("same-origin"),
                    Some("text/plain"),
                    Some(token)
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::UnsupportedMediaType)
        );
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("same-origin"),
                    Some("application/json"),
                    None
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::Forbidden(_))
        ));
        assert!(matches!(
            verify_csrf_and_origin(
                &make(
                    "localhost:8080",
                    Some("http://localhost:8080"),
                    Some("same-origin"),
                    Some("application/json"),
                    Some("wrong")
                ),
                8080,
                token,
                true
            ),
            Err(CsrfFailure::Forbidden(_))
        ));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[tokio::test]
    async fn dashboard_invite_slot_installed_before_spawn_and_ignores_stale_tasks() {
        let control = Arc::new(DashboardControl::new().unwrap());
        let make_status = |msg: &str| DashboardInviteStatus {
            stage: "waiting_for_joiner",
            candidate_peer_id: None,
            name: None,
            ttl: None,
            only: Vec::new(),
            message: msg.into(),
        };

        // Install invite 1 BEFORE spawning its background task: even an immediate
        // update before attach_invite_task() sees the slot and succeeds.
        let id1 = control.next_invite_id();
        control.install_invite(id1, make_status("first")).await;
        let control_bg = control.clone();
        let h1 = tokio::spawn(async move {
            let updated = control_bg
                .update_invite_if_current(id1, |active| {
                    active.status.stage = "awaiting_approval";
                    active.status.message = "first-ready".into();
                })
                .await;
            assert!(updated, "immediate update must observe installed slot");
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        control.attach_invite_task(id1, h1.abort_handle()).await;
        assert_eq!(
            control.invite_status().await.unwrap().stage,
            "awaiting_approval"
        );

        // Supersede with invite 2: task 1 is aborted and stale writes for id1 are ignored.
        let id2 = control.next_invite_id();
        control.install_invite(id2, make_status("second")).await;
        assert!(h1.await.unwrap_err().is_cancelled());

        let stale_ok = control
            .update_invite_if_current(id1, |active| {
                active.status.stage = "failed";
                active.status.message = "stale overwrite".into();
            })
            .await;
        assert!(!stale_ok, "stale task must not mutate newer invite");
        let status = control.invite_status().await.unwrap();
        assert_eq!(status.stage, "waiting_for_joiner");
        assert_eq!(status.message, "second");

        // Attaching a task for an already-superseded id immediately aborts it.
        let stale_handle = tokio::spawn(std::future::pending::<()>());
        control
            .attach_invite_task(id1, stale_handle.abort_handle())
            .await;
        assert!(stale_handle.await.unwrap_err().is_cancelled());

        assert_eq!(control.take_and_abort_invite().await, Some(id2));
        assert!(control.invite_status().await.is_none());
    }
}
