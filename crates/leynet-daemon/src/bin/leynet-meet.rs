//! Standalone LeyNet `/v1/meet` WebSocket switch (`LNR1` / `LNJ1` / `LNM1`).
//!
//! Supports direct TLS termination (with zero-downtime `SIGHUP` certificate
//! reload on Unix), configurable admission limits, and graceful drain on
//! `SIGINT`/`SIGTERM` without requiring PostgreSQL.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use leynet_host::Fence;
use leynet_host::meeting::{Limits, PassIssuer, Passes, Reflector, Switch, holder_of};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::time::sleep;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "leynet-meet",
    version,
    about = "Standalone LeyNet /v1/meet WebSocket switch (LNR1)"
)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
struct Args {
    #[command(subcommand)]
    command: Option<Issue>,
    #[command(flatten)]
    serve: Option<Serve>,
}

/// Passes for a meeting point that only serves those with one.
#[derive(Subcommand)]
enum Issue {
    /// Create a key that signs passes, and show what to give to `--pass-key`.
    NewPassKey {
        /// Where to save it. Whoever has this file can issue passes, and the meeting
        /// point does not need it.
        file: PathBuf,
    },
    /// Sign a pass and print it.
    NewPass {
        /// The file from `new-pass-key`.
        #[arg(long)]
        key: PathBuf,
        /// Whom it is for, such as a license number. The meeting point cannot read it.
        #[arg(long = "for", value_name = "NAME")]
        name: String,
        /// How long it is valid.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=36500))]
        days: u64,
    },
}

#[derive(clap::Args)]
struct Serve {
    /// Listen address (e.g. 127.0.0.1:48774 or 0.0.0.0:8443).
    #[arg(long)]
    listen: SocketAddr,
    /// Tell peers their public UDP address here (e.g. 0.0.0.0:3478), so that
    /// they can connect directly. They ask port 3478 of this host name.
    #[arg(long)]
    stun_listen: Option<SocketAddr>,
    /// PEM certificate chain for native TLS termination.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for native TLS termination.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Permit plaintext HTTP WebSocket listening on non-loopback addresses
    /// (for deployments behind a trusted TLS-terminating reverse proxy).
    #[arg(long, default_value_t = false)]
    insecure_plaintext: bool,
    /// Maximum concurrent WebSocket connections, 1024 by default.
    #[arg(long)]
    max_connections: Option<usize>,
    /// Maximum concurrent in-flight WebSocket handshakes, 128 by default.
    #[arg(long)]
    max_handshakes: Option<usize>,
    /// Maximum concurrent connections per source IPv4 or IPv6 /64, 128 by
    /// default.
    #[arg(long)]
    max_per_source: Option<usize>,
    /// Maximum simultaneous pending offers per source, 100 by default.
    #[arg(long)]
    max_offers_per_source: Option<usize>,
    /// Maximum connection attempts per minute per source, 480 by default.
    #[arg(long)]
    attempts_per_minute: Option<u32>,
    /// Per-leg forwarded bytes per second ceiling, 4194304 by default.
    #[arg(long)]
    bytes_per_second: Option<u32>,
    /// Only connect devices if one of them has a pass that this key has signed. Repeat it
    /// for more keys. See `leynet-meet new-pass-key`.
    #[arg(long, value_name = "HEX")]
    pass_key: Vec<String>,
    /// Refuse passes for this holder, which `new-pass` shows. Repeat it for more.
    #[arg(long, value_name = "HEX", requires = "pass_key")]
    block_holder: Vec<String>,
    /// Maximum concurrent connections with the same pass, 64 by default.
    #[arg(long, requires = "pass_key")]
    max_per_pass: Option<usize>,
    /// Forward at most so many bytes at once for each customer, or for each address
    /// without passes. Devices that need more slow down. Unlimited by default.
    #[arg(long, value_name = "BYTES", requires = "relay_allowance_per_second")]
    relay_allowance: Option<u32>,
    /// How much of that comes back each second.
    #[arg(long, value_name = "BYTES", requires = "relay_allowance")]
    relay_allowance_per_second: Option<u32>,
}

/// Runs `new-pass-key` or `new-pass`.
fn issue(command: Issue) -> Result<(), String> {
    match command {
        Issue::NewPassKey { file } => {
            let secret = PassIssuer::secret().map_err(|e| e.to_string())?;
            let issuer = PassIssuer::from_secret(&secret).map_err(|e| e.to_string())?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let text = Zeroizing::new(hex::encode(&secret[..]) + "\n");
            options
                .open(&file)
                .and_then(|mut f| {
                    f.write_all(text.as_bytes())?;
                    f.sync_all()
                })
                .map_err(|e| format!("could not create {}: {e}", file.display()))?;
            eprintln!("Saved the key in {}. Keep it secret.", file.display());
            eprintln!("Give this to the meeting point as --pass-key:");
            println!("{}", hex::encode(issuer.public_key()));
        }
        Issue::NewPass { key, name, days } => {
            let mut text = Zeroizing::new(String::new());
            File::open(&key)
                .and_then(|f| f.take(1024).read_to_string(&mut text))
                .map_err(|e| format!("could not read {}: {e}", key.display()))?;
            let mut secret = Zeroizing::new([0; 32]);
            hex::decode_to_slice(text.trim(), &mut secret[..])
                .map_err(|_| format!("{} is not a key from new-pass-key", key.display()))?;
            let issuer = PassIssuer::from_secret(&secret).map_err(|e| e.to_string())?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "this computer's clock is wrong")?;
            let holder = holder_of(&name);
            let pass = issuer
                .issue(holder, now.as_secs() + days * 86_400)
                .map_err(|e| e.to_string())?;
            eprintln!("Holder, for --block-holder: {}", hex::encode(holder));
            println!("{}", *pass.expose());
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ReloadableCert {
    #[cfg(unix)]
    cert_path: PathBuf,
    #[cfg(unix)]
    key_path: PathBuf,
    active: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCert {
    fn load(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, String> {
        let chain = CertificateDer::pem_file_iter(cert_path)
            .map_err(|_| "failed to read TLS certificate PEM".to_owned())?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "invalid TLS certificate PEM".to_owned())?;
        if chain.is_empty() {
            return Err("TLS certificate PEM contains no certificates".to_owned());
        }
        let mut key_bytes = Zeroizing::new(Vec::new());
        File::open(key_path)
            .map_err(|_| "failed to open TLS private key".to_owned())?
            .take(65537)
            .read_to_end(&mut key_bytes)
            .map_err(|_| "failed to read TLS private key".to_owned())?;
        if key_bytes.is_empty() || key_bytes.len() > 65536 {
            return Err("invalid TLS private key size".to_owned());
        }
        let key = PrivateKeyDer::from_pem_slice(&key_bytes)
            .map_err(|_| "invalid TLS private key PEM".to_owned())?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|_| "unsupported TLS private key".to_owned())?;
        let certified = CertifiedKey::new(chain, signing_key);
        certified
            .keys_match()
            .map_err(|_| "TLS certificate and private key do not match".to_owned())?;
        Ok(Arc::new(certified))
    }

    #[cfg(unix)]
    fn reload(&self) -> Result<(), String> {
        let next = Self::load(&self.cert_path, &self.key_path)?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| "TLS resolver lock poisoned".to_owned())?;
        *guard = next;
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.active.read().ok().map(|guard| Arc::clone(&guard))
    }
}

fn build_tls(
    cert_path: PathBuf,
    key_path: PathBuf,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCert>), String> {
    let certified = ReloadableCert::load(&cert_path, &key_path)?;
    let resolver = Arc::new(ReloadableCert {
        #[cfg(unix)]
        cert_path,
        #[cfg(unix)]
        key_path,
        active: RwLock::new(certified),
    });
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "failed to configure TLS versions".to_owned())?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), resolver))
}

async fn wait_for_shutdown(tls_reload: Option<Arc<ReloadableCert>>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        let Ok(mut interrupt) = signal(SignalKind::interrupt()) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        let mut hangup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = interrupt.recv() => break,
                _ = async {
                    match hangup.as_mut() {
                        Some(sig) => { sig.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if let Some(resolver) = &tls_reload {
                        match resolver.reload() {
                            Ok(()) => tracing::info!(event = "tls_reloaded"),
                            Err(reason) => tracing::error!(event = "tls_reload_failed", %reason),
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tls_reload;
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let args = match (args.command, args.serve) {
        (Some(command), _) => return Ok(issue(command)?),
        (None, Some(serve)) => serve,
        (None, None) => return Err("use --listen, or see --help".into()),
    };
    if args.listen.port() == 0 {
        return Err("listen port must be non-zero".into());
    }
    let tls = match (args.tls_cert, args.tls_key) {
        (Some(cert), Some(key)) => Some(build_tls(cert, key)?),
        (None, None) => {
            if !args.listen.ip().is_loopback() && !args.insecure_plaintext {
                return Err(
                    "non-loopback listener requires --tls-cert/--tls-key (or --insecure-plaintext behind a TLS reverse proxy)"
                        .into(),
                );
            }
            None
        }
        _ => return Err("both --tls-cert and --tls-key must be supplied together".into()),
    };

    let mut limits = Limits::default();
    if let Some(v) = args.max_connections {
        limits.connections = v;
        // The other defaults have to fit into fewer connections.
        limits.handshakes = limits.handshakes.min(v);
        limits.per_source = limits.per_source.min(v);
    }
    if let Some(v) = args.max_handshakes {
        limits.handshakes = v;
    }
    if let Some(v) = args.max_per_source {
        limits.per_source = v;
    }
    if let Some(v) = args.max_offers_per_source {
        limits.offers_per_source = v;
    }
    if let Some(v) = args.attempts_per_minute {
        limits.attempts_per_minute = v;
    }
    if let Some(v) = args.bytes_per_second {
        limits.bytes_per_second = v;
    }
    if let Some(v) = args.max_per_pass {
        limits.per_pass = v;
    }
    if let Some((most, each)) = args.relay_allowance.zip(args.relay_allowance_per_second) {
        limits.relay_allowance = most;
        limits.relay_allowance_per_second = each;
    }

    limits.check().map_err(|_| {
        format!(
            "A limit is out of range. Use 8 to 65536 connections, 2 to {} handshakes and \
             connections per source, 1 to 1024 offers per source, 4 to 60000 attempts per \
             minute, 16384 to 268435456 bytes per second, at least 1 connection per pass, \
             and a relay allowance of at least 262144 bytes that gets back at least 1024 in \
             each second, but not more than all of it.",
            limits.connections
        )
    })?;
    let passes = Passes::from_text(&args.pass_key, &args.block_holder).map_err(
        |_| "Use 1 to 8 pass keys of 64 hex digits each, and holders of 32 hex digits each.",
    )?;
    let needs_pass = passes.is_some();
    let switch = Switch::with_passes(limits, passes)?;
    let traffic = switch.traffic();
    let fence = Fence::revocable();
    let listener = TcpListener::bind(args.listen)?;
    if let Some(address) = args.stun_listen {
        let reflector = Reflector::bind(address)?;
        tracing::info!(event = "leynet_meet_stun", address = %reflector.address()?);
        tokio::spawn(reflector.serve(fence.clone()));
    }
    let (tls_cfg, tls_reload) = match tls {
        Some((cfg, resolver)) => (Some(cfg), Some(resolver)),
        None => (None, None),
    };
    tracing::info!(
        event = "leynet_meet_listening",
        address = %listener.local_addr()?,
        tls = tls_cfg.is_some(),
        needs_pass
    );

    let server_switch = switch.clone();
    let server_fence = fence.clone();
    let mut server =
        tokio::spawn(async move { server_switch.serve(listener, tls_cfg, server_fence).await });

    tokio::select! {
        res = &mut server => {
            res??;
            return Ok(());
        }
        _ = wait_for_shutdown(tls_reload) => {}
    }

    tracing::info!(event = "leynet_meet_draining");
    switch.drain();
    for _ in 0..20 {
        if traffic.connected.load(Relaxed) == 0 {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    fence.revoke();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(event = "leynet_meet_failed", reason = %error);
            std::process::ExitCode::FAILURE
        }
    }
}
