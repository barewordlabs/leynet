//! A private local management socket carries commands. The independent
//! loopback HTTP listener exposes only fixed probes and aggregate counters.

use std::fs::{self, File};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU64,
    Ordering::{Acquire, Relaxed},
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use leynet_host::Fence;
use leynet_host::meeting::Traffic;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::timeout;

use crate::config::{Config, ReloadableCertResolver};
use crate::{Command, Failure, Result};
#[cfg(not(unix))]
use zeroize::Zeroizing;

pub type Job = (Command, oneshot::Sender<Result<Value>>);

#[derive(Clone)]
pub struct Active {
    pub fence: Fence,
    pub initialized: Option<Arc<AtomicBool>>,
    pub admin: Option<mpsc::Sender<Job>>,
    pub traffic: Option<Arc<Traffic>>,
    #[cfg(unix)]
    pub tls: Option<Arc<ReloadableCertResolver>>,
}

#[derive(Default)]
pub struct Monitor {
    #[cfg(feature = "raft")]
    pub store: Mutex<std::sync::Weak<crate::store::Store>>,
    active: Mutex<Option<Active>>,
    pub epoch: AtomicI64,
    pub revision: AtomicI64,
    pub acquisitions: AtomicU64,
    pub errors: AtomicU64,
    pub members: AtomicU64,
    pub online: AtomicU64,
    pub admissions: AtomicU64,
    pub revocations: AtomicU64,
}

impl Monitor {
    pub fn publish(&self, active: Option<Active>) -> Result<()> {
        *self.active.lock().map_err(|_| Failure::Fenced)? = active;
        Ok(())
    }

    fn current(&self) -> Option<Active> {
        self.active.lock().ok()?.clone().filter(|a| {
            a.fence.valid()
                && a.initialized
                    .as_ref()
                    .is_none_or(|ready| ready.load(Acquire))
        })
    }

    #[cfg(unix)]
    pub fn reload_tls(&self) {
        if let Some(tls) = self.current().and_then(|a| a.tls) {
            self.refresh(&tls);
        }
    }

    /// Use the certificate that is on disk now. If it cannot be read, the one
    /// from before stays.
    pub fn refresh(&self, tls: &ReloadableCertResolver) {
        match tls.reload() {
            Ok(()) => tracing::info!(event = "tls_reloaded"),
            Err(error) => {
                self.errors.fetch_add(1, Relaxed);
                tracing::error!(event = "tls_reload_failed", reason = %error);
            }
        }
    }

    fn metrics(&self) -> String {
        let active = self.current();
        let mut out = format!(
            concat!(
                "# HELP leynet_ready Whether this instance currently holds an active fenced lease.\n",
                "# TYPE leynet_ready gauge\n",
                "leynet_ready {}\n",
                "# HELP leynet_epoch Monotonic cluster lease epoch observed by this instance.\n",
                "# TYPE leynet_epoch gauge\n",
                "leynet_epoch {}\n",
                "# HELP leynet_revision Committed owner state revision.\n",
                "# TYPE leynet_revision gauge\n",
                "leynet_revision {}\n",
            ),
            u8::from(active.is_some()),
            self.epoch.load(Relaxed),
            self.revision.load(Relaxed)
        );
        macro_rules! metric_line {
            ($name:literal, $kind:literal, $help:literal, $val:expr) => {
                out.push_str(&format!(
                    concat!(
                        "# HELP ",
                        $name,
                        " ",
                        $help,
                        "\n# TYPE ",
                        $name,
                        " ",
                        $kind,
                        "\n",
                        $name,
                        " {}\n"
                    ),
                    $val
                ));
            };
        }
        metric_line!(
            "leynet_acquisitions",
            "counter",
            "Total lease acquisitions completed by this process.",
            self.acquisitions.load(Relaxed)
        );
        metric_line!(
            "leynet_errors",
            "counter",
            "Recoverable lease, database, or reload errors observed by this process.",
            self.errors.load(Relaxed)
        );
        metric_line!(
            "leynet_members",
            "gauge",
            "Enrolled member count on the active owner.",
            self.members.load(Relaxed)
        );
        metric_line!(
            "leynet_online",
            "gauge",
            "Currently online member count on the active owner.",
            self.online.load(Relaxed)
        );
        metric_line!(
            "leynet_admissions",
            "counter",
            "Total member admissions committed by this owner process.",
            self.admissions.load(Relaxed)
        );
        metric_line!(
            "leynet_revocations",
            "counter",
            "Total member revocations committed by this owner process.",
            self.revocations.load(Relaxed)
        );
        #[cfg(feature = "raft")]
        if let Ok(store) = self.store.lock()
            && let Some(db) = store.upgrade()
            && let crate::store::Store::Raft(client) = &*db
            && let Ok(s) = client.status()
        {
            metric_line!("leynet_raft_term", "gauge", "Current Raft term.", s.term);
            metric_line!(
                "leynet_raft_commit_index",
                "gauge",
                "Locally committed Raft index.",
                s.commit
            );
            metric_line!(
                "leynet_raft_applied_index",
                "gauge",
                "Durably applied Raft index.",
                s.applied
            );
            metric_line!(
                "leynet_raft_has_leader",
                "gauge",
                "Whether this member knows a leader.",
                u8::from(s.leader != 0)
            );
            if s.id == s.leader {
                for m in s.members {
                    if let Some(index) = m.matched {
                        out.push_str(&format!("leynet_raft_replication_lag{{member=\"{}\"}} {}\nleynet_raft_recent_active{{member=\"{}\"}} {}\n",m.id,s.last_index.saturating_sub(index),m.id,u8::from(m.active)));
                    }
                }
            }
        }
        if let Some(t) = active.and_then(|a| a.traffic) {
            metric_line!(
                "leynet_relay_connected",
                "gauge",
                "Active connected WebSocket legs on the relay.",
                t.connected.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_pending",
                "gauge",
                "Connections awaiting WebSocket upgrade or registration.",
                t.pending.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_waiting",
                "gauge",
                "Registered legs waiting for a peer match.",
                t.waiting.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_pairs",
                "gauge",
                "Currently active matched relay pairs.",
                t.pairs.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_accepted_total",
                "counter",
                "Total WebSocket connections accepted by the relay.",
                t.accepted_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_refused_total",
                "counter",
                "Total connections refused by admission limits.",
                t.refused_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_invalid_total",
                "counter",
                "Total connections closed for invalid protocol framing.",
                t.invalid_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_timeout_total",
                "counter",
                "Total connections closed for idle or wait timeouts.",
                t.timeout_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_limited_total",
                "counter",
                "Total connections closed for rate or bandwidth limits.",
                t.limited_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_unpassed_total",
                "counter",
                "Total connections refused without a valid pass.",
                t.unpassed_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_dropped_total",
                "counter",
                "Total frames dropped because a relay allowance was used up.",
                t.dropped_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_pairs_total",
                "counter",
                "Total matched pairs formed by the relay.",
                t.pairs_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_frames_total",
                "counter",
                "Total opaque frames forwarded by the relay.",
                t.frames_total.load(Relaxed)
            );
            metric_line!(
                "leynet_relay_bytes_total",
                "counter",
                "Total opaque payload bytes forwarded by the relay.",
                t.bytes_total.load(Relaxed)
            );
        }
        out
    }

    async fn command(&self, cmd: Command) -> Result<Value> {
        let active = self.current();
        #[cfg(feature = "raft")]
        if let Command::Raft { command } = cmd {
            let db = self
                .store
                .lock()
                .map_err(|_| Failure::Fenced)?
                .upgrade()
                .ok_or(Failure::Inactive)?;
            let crate::store::Store::Raft(client) = &*db else {
                return Err(Failure::Refused);
            };
            return client.admin(command).await;
        }
        if matches!(cmd, Command::Status) && active.as_ref().is_none_or(|a| a.admin.is_none()) {
            return Ok(json!({
                "ready": active.is_some(),
                "epoch": self.epoch.load(Relaxed),
                "revision": self.revision.load(Relaxed),
            }));
        }
        let admin = active.and_then(|a| a.admin).ok_or(Failure::Inactive)?;
        let (tx, rx) = oneshot::channel();
        admin.try_send((cmd, tx)).map_err(|_| Failure::Busy)?;
        rx.await.map_err(|_| Failure::Fenced)?
    }
}

async fn probe(mut stream: TcpStream, status: &Monitor) -> Result<()> {
    let mut request = Vec::new();
    BufReader::new((&mut stream).take(512))
        .read_until(b'\n', &mut request)
        .await?;
    let (code, body) = match request.split(|c| *c == b' ').collect::<Vec<_>>().as_slice() {
        [b"GET", b"/livez", _] => ("200 OK", "live\n".into()),
        [b"GET", b"/readyz", _] if status.current().is_some() => ("200 OK", "ready\n".into()),
        [b"GET", b"/readyz", _] => ("503 Service Unavailable", "inactive\n".into()),
        [b"GET", b"/metrics", _] => ("200 OK", status.metrics()),
        _ => ("404 Not Found", String::new()),
    };
    let header = format!(
        "HTTP/1.1 {code}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await?;
    // Drain bounded unread request bytes (e.g. >512-byte request line) before
    // closing so BSD/macOS does not send TCP RST and wipe the response in flight.
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        tokio::io::copy(&mut (&mut stream).take(8192), &mut tokio::io::sink()),
    )
    .await;
    Ok(())
}

#[cfg(unix)]
async fn handle(mut stream: UnixStream, status: &Monitor) -> Result<()> {
    let mut bytes = Vec::new();
    (&mut stream).take(4097).read_to_end(&mut bytes).await?;
    if bytes.len() > 4096 {
        return Err(Failure::Config);
    }
    let cmd: Command = serde_json::from_slice(&bytes).map_err(|_| Failure::Config)?;
    let response = match status.command(cmd).await {
        Ok(v) => v,
        Err(e) => json!({"error": e.to_string()}),
    };
    stream
        .write_all(&serde_json::to_vec(&response).map_err(|_| Failure::Config)?)
        .await?;
    Ok(())
}

#[cfg(not(unix))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlEndpoint<'a> {
    addr: std::net::SocketAddr,
    token: &'a str,
}

#[cfg(not(unix))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedCommand<'a> {
    token: &'a str,
    command: Command,
}

// Serialize into a fixed allocation. Growing a Vec containing a credential
// could leave the old allocation behind without wiping it.
#[cfg(not(unix))]
fn protected_json(value: &impl serde::Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(vec![0; 4352]);
    let mut writer = io::Cursor::new(data.as_mut_slice());
    serde_json::to_writer(&mut writer, value).map_err(|_| Failure::Config)?;
    let len = writer.position() as usize;
    data.truncate(len);
    Ok(data)
}

#[cfg(not(unix))]
async fn handle_tcp(mut stream: TcpStream, expected_token: &str, status: &Monitor) -> Result<()> {
    let mut bytes = Zeroizing::new(vec![0; 4353]);
    let mut used = 0;
    loop {
        let n = stream.read(&mut bytes[used..]).await?;
        if n == 0 {
            break;
        }
        used += n;
        if used == bytes.len() {
            return Err(Failure::Config);
        }
    }
    let envelope: AuthenticatedCommand =
        serde_json::from_slice(&bytes[..used]).map_err(|_| Failure::Config)?;
    if envelope.token.len() != expected_token.len()
        || envelope
            .token
            .as_bytes()
            .iter()
            .zip(expected_token.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err(Failure::Permissions);
    }
    let response = match status.command(envelope.command).await {
        Ok(v) => v,
        Err(e) => json!({"error": e.to_string()}),
    };
    stream
        .write_all(&serde_json::to_vec(&response).map_err(|_| Failure::Config)?)
        .await?;
    Ok(())
}

/// Keep both listeners and the exclusive runtime directory lock for the
/// entire leadership loop, including standby, retries and graceful shutdown.
pub struct Listeners {
    health: TcpListener,
    #[cfg(unix)]
    control: UnixListener,
    #[cfg(not(unix))]
    control: TcpListener,
    #[cfg(not(unix))]
    token: Arc<Zeroizing<String>>,
    #[cfg(windows)]
    _endpoint: File,
    _lock: File,
    #[cfg(windows)]
    _directory: File,
}

impl Listeners {
    #[cfg(unix)]
    pub async fn bind(cfg: &Config) -> Result<Self> {
        let socket = cfg.socket()?;
        let lock = File::open(&cfg.run_dir)?;
        lock.try_lock().map_err(|_| Failure::Busy)?;
        let health = TcpListener::bind(cfg.health).await?;
        match socket.symlink_metadata() {
            Ok(m) if m.file_type().is_socket() => fs::remove_file(&socket)?,
            Ok(_) => return Err(Failure::Permissions),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let control = UnixListener::bind(&socket)?;
        fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            health,
            control,
            _lock: lock,
        })
    }

    #[cfg(not(unix))]
    pub async fn bind(cfg: &Config) -> Result<Self> {
        #[cfg(windows)]
        let directory = crate::windows::directory(&cfg.run_dir)?;
        let control_path = cfg.socket()?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.run_dir.join(".lock"))?;
        lock.try_lock().map_err(|_| Failure::Busy)?;
        let health = TcpListener::bind(cfg.health).await?;
        let control = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let token = {
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut_slice()).map_err(|_| Failure::Config)?;
            Arc::new(Zeroizing::new(hex::encode(raw.as_slice())))
        };
        let endpoint = ControlEndpoint {
            addr: control.local_addr()?,
            token: token.as_str(),
        };
        #[cfg(windows)]
        let file = crate::windows::publish(&control_path, protected_json(&endpoint)?.as_slice())?;
        #[cfg(not(windows))]
        fs::write(&control_path, protected_json(&endpoint)?.as_slice())?;
        Ok(Self {
            health,
            control,
            token,
            #[cfg(windows)]
            _endpoint: file,
            _lock: lock,
            #[cfg(windows)]
            _directory: directory,
        })
    }

    pub async fn run(&self, monitor: Arc<Monitor>) -> Result<()> {
        let http_slots = Arc::new(Semaphore::new(32));
        let ctl_slots = Arc::new(Semaphore::new(8));
        loop {
            let status = monitor.clone();
            tokio::select! {
                incoming = self.health.accept() => {
                    let (stream, _) = match incoming {
                        Ok(v) => v,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::Interrupted
                                    | io::ErrorKind::WouldBlock
                                    | io::ErrorKind::InvalidInput
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    if let Ok(permit) = http_slots.clone().try_acquire_owned() {
                        tokio::spawn(async move {
                            let _hold = permit;
                            let _ = timeout(Duration::from_secs(2), probe(stream, &status)).await;
                        });
                    }
                }
                incoming = self.control.accept() => {
                    let (stream, _) = match incoming {
                        Ok(v) => v,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::Interrupted
                                    | io::ErrorKind::WouldBlock
                                    | io::ErrorKind::InvalidInput
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    if let Ok(permit) = ctl_slots.clone().try_acquire_owned() {
                        #[cfg(not(unix))]
                        let token = self.token.clone();
                        tokio::spawn(async move {
                            let _hold = permit;
                            #[cfg(unix)]
                            let request = handle(stream, &status);
                            #[cfg(not(unix))]
                            let request = handle_tcp(stream, &token, &status);
                            let _ = timeout(Duration::from_secs(30), request).await;
                        });
                    }
                }
            }
        }
    }
}

// Room for the status of a full roster.
const REPLY: u64 = 64 * 1024 * 1024;

async fn reply(stream: impl tokio::io::AsyncRead + Unpin) -> Result<Value> {
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(65536));
    timeout(
        Duration::from_secs(31),
        stream.take(REPLY + 1).read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| Failure::Busy)??;
    if bytes.len() as u64 > REPLY {
        return Err(Failure::Full);
    }
    serde_json::from_slice(&bytes).map_err(|_| Failure::Inactive)
}

fn print(response: Value) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &response).map_err(|_| Failure::Config)?;
    writeln!(stdout)?;
    if response.get("error").is_some() {
        return Err(Failure::Refused);
    }
    Ok(())
}

#[cfg(unix)]
pub async fn client(cfg: &Config, cmd: Command) -> Result<()> {
    let mut stream = UnixStream::connect(cfg.socket()?).await?;
    stream
        .write_all(&serde_json::to_vec(&cmd).map_err(|_| Failure::Config)?)
        .await?;
    stream.shutdown().await?;
    print(reply(stream).await?)
}

#[cfg(not(unix))]
pub async fn client(cfg: &Config, cmd: Command) -> Result<()> {
    #[cfg(windows)]
    let _directory = crate::windows::directory(&cfg.run_dir)?;
    #[cfg(windows)]
    let raw = crate::windows::read(&cfg.socket()?)?;
    #[cfg(not(windows))]
    let raw = crate::config::private_file(&cfg.socket()?, 4096)?;
    let endpoint: ControlEndpoint = serde_json::from_slice(&raw).map_err(|_| Failure::Config)?;
    if !endpoint.addr.ip().is_loopback()
        || endpoint.token.len() != 64
        || !endpoint.token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Failure::Permissions);
    }
    let mut stream = TcpStream::connect(endpoint.addr).await?;
    let envelope = AuthenticatedCommand {
        token: endpoint.token,
        command: cmd,
    };
    stream
        .write_all(protected_json(&envelope)?.as_slice())
        .await?;
    stream.shutdown().await?;
    print(reply(stream).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use leynet_core::mesh::{Access, DirectCheck, LIMIT, Status};

    #[tokio::test]
    async fn the_status_of_a_full_roster_fits_one_reply() -> Result<()> {
        let member = Status {
            id: "00112233445566ff".into(),
            name: "x".repeat(64),
            address: Some("10.244.255.254".into()),
            ipv6: "fd4c:4559:0001:0000:0011:2233:4455:66ff".into(),
            mac: Some("02:11:22:33:44:55".into()),
            endpoint: Some(([255, 255, 255, 255], 65535).into()),
            via: Some("00112233445566ff".into()),
            meet: None,
            online: true,
            state: Default::default(),
            gateway: false,
            path_revision: u64::MAX,
            service_grant: false,
            automatic: false,
            relayed: true,
            direct_check: Some(DirectCheck::Local),
            access: Access::Services,
            latency_ms: Some(60_000),
            negotiated: None,
        };
        let status = json!({"ready": true, "members": vec![member; LIMIT]});
        let bytes = serde_json::to_vec(&status).map_err(|_| Failure::Config)?;
        let received = reply(bytes.as_slice()).await?;
        assert_eq!(received["members"].as_array().map(Vec::len), Some(LIMIT));
        let endless = tokio::io::repeat(b' ');
        assert!(matches!(reply(endless).await, Err(Failure::Full)));
        Ok(())
    }
}
