//! Operator service (`leynetd`) for one independent leased owner or one TLS
//! `/v1/meet` relay switch.

mod config;
mod control;
mod identity;
mod owner;
#[cfg(all(test, unix, feature = "postgres"))]
mod postgres_tests;
mod store;
mod supervisor;
mod topic_state;
#[cfg(windows)]
mod windows;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use config::Config;
use leynet_core::mesh::Access;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error(
        "Invalid service configuration. Check the service role, paths, cluster, network name and ports."
    )]
    Config,
    #[error(
        "The topic names, application namespace or roster do not match the stored topic checkpoints."
    )]
    Topics,
    #[error("Invalid configuration file: {0}.")]
    Parse(serde_json::Error),
    #[error(
        "The roster no longer fits this deployment's store. Remove members, or use standalone or PostgreSQL storage instead of Raft."
    )]
    Full,
    #[error("Use a private, non-symlink file or directory accessible only by the service account.")]
    Permissions,
    #[error(
        "A public listener needs a TLS certificate and matching private key. Check the configured trust roots."
    )]
    Tls,
    #[cfg(feature = "postgres")]
    #[error(
        "Database operation failed or timed out. Check connectivity, TLS, permissions and the installed schema."
    )]
    Database,
    #[error(
        "Cannot verify or publish the local SAC state. Check the file and storage permissions."
    )]
    Storage,
    #[error(
        "SAC requires recovery. Stop the service, preserve the store and verify its last durable state before restart."
    )]
    Recovery,
    #[cfg(feature = "raft")]
    #[error("Raft state or replication failed. Check the voter configuration and local state.")]
    Consensus,
    #[error("The stored network could not be authenticated. Check the owner key and cluster.")]
    Seal,
    #[error("This cluster is missing or awaiting completion of an offline move.")]
    Missing,
    #[error(
        "Cluster already exists or the original profile changed. No replacement was authorized."
    )]
    Conflict,
    #[error("The service lost its lease. Check current status before repeating an operation.")]
    Fenced,
    #[error("This operation requires the active owner.")]
    Inactive,
    #[error("The profile or service is busy. Check open sessions and the active instance.")]
    Busy,
    #[error("The active service declined the request.")]
    Refused,
    #[error(transparent)]
    Peer(#[from] leynet_core::Error),
    #[error("Local file or socket operation failed: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Copy, Default, ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    #[default]
    Services,
    Packets,
    Full,
}

impl From<Role> for Access {
    fn from(role: Role) -> Self {
        match role {
            Role::Services => Self::Services,
            Role::Packets => Self::Packets,
            Role::Full => Self::Full,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "leynetd",
    version,
    about = "Run a standalone or redundant LeyNet owner or managed /v1/meet relay switch"
)]
struct Options {
    /// Settings of this device in JSON, such as owner.json or relay.json.
    #[arg(long)]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    /// Create the cluster once. An owner requires --name and --meeting.
    Init {
        /// Name of the new network.
        #[arg(long)]
        name: Option<String>,
        /// Host name of the meeting point that its devices use.
        #[arg(long)]
        meeting: Option<String>,
    },
    /// Move one offline owner to a new cluster, retaining all existing member pins.
    MoveOwner {
        /// Folder with the `identity` and `peers.json` of that owner.
        #[arg(long)]
        directory: PathBuf,
        /// Name of its network in that folder.
        #[arg(long)]
        profile: String,
    },
    /// Validate the configuration and stored state without taking the lease.
    Check,
    /// Inspect or administer a running Raft service over its private endpoint.
    #[cfg(feature = "raft")]
    Raft {
        #[command(subcommand)]
        command: store::consensus::Admin,
    },
    /// Provision a new learner from its encrypted export into an unused path.
    #[cfg(feature = "raft")]
    RaftInstall {
        #[arg(long)]
        input: PathBuf,
    },
    /// Create one new cluster seed after permanently fencing the previous deployment.
    #[cfg(feature = "raft")]
    RaftRecover {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        previous_key_file: PathBuf,
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        confirm_fenced: bool,
    },
    /// Serve continuously, taking over automatically when eligible.
    Serve,
    /// Print local readiness and active owner membership.
    Status,
    /// Issue a single-use enrollment code. Default access is services.
    Invite {
        #[arg(long, value_enum)]
        access: Option<Role>,
    },
    /// Withdraw the outstanding invitation.
    Cancel,
    /// Update one enrolled member by its exact device ID.
    Member {
        /// Device ID, as `status` shows it.
        #[arg(long)]
        id: String,
        /// What to call it from now on.
        #[arg(long)]
        name: String,
        #[arg(long, value_enum)]
        access: Role,
    },
    /// Revoke a member and close its live channel.
    Remove {
        /// Device ID, as `status` shows it.
        #[arg(long)]
        id: String,
    },
}

#[cfg(unix)]
async fn serve(cfg: Arc<Config>) -> Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let (stop, rx) = watch::channel(false);
    let monitor = Arc::new(control::Monitor::default());
    let listeners = control::Listeners::bind(&cfg).await?;
    let leader = supervisor::run(cfg, monitor.clone(), rx);
    let controller = listeners.run(monitor.clone());
    tokio::pin!(leader, controller);
    loop {
        tokio::select! {
            result = &mut leader => return result,
            result = &mut controller => return result,
            _ = hangup.recv() => monitor.reload_tls(),
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    stop.send_replace(true);
    leader.await
}

#[cfg(not(unix))]
async fn serve(cfg: Arc<Config>) -> Result<()> {
    let (stop, rx) = watch::channel(false);
    let monitor = Arc::new(control::Monitor::default());
    let listeners = control::Listeners::bind(&cfg).await?;
    let leader = supervisor::run(cfg, monitor.clone(), rx);
    let controller = listeners.run(monitor);
    tokio::pin!(leader, controller);
    tokio::select! {
        result = &mut leader => return result,
        result = &mut controller => return result,
        _ = tokio::signal::ctrl_c() => (),
    }
    stop.send_replace(true);
    leader.await
}

async fn run() -> Result<()> {
    let opts = Options::parse();
    let cfg = Arc::new(Config::read(&opts.config)?);
    match opts.command {
        Command::Serve => serve(cfg).await,
        #[cfg(feature = "raft")]
        Command::RaftInstall { input } => store::consensus::install(&cfg, &input, None),
        #[cfg(feature = "raft")]
        Command::RaftRecover {
            input,
            previous_key_file,
            revision,
            confirm_fenced,
        } => store::consensus::install(
            &cfg,
            &input,
            Some((&previous_key_file, revision, confirm_fenced)),
        ),
        Command::Check => supervisor::check(&cfg).await,
        Command::Init { name, meeting } => {
            identity::initialize(&cfg, &store::Store::connect(&cfg).await?, name, meeting).await
        }
        Command::MoveOwner { directory, profile } => {
            identity::move_owner(
                &cfg,
                &store::Store::connect(&cfg).await?,
                &directory,
                profile,
            )
            .await
        }
        cmd => control::client(&cfg, cmd).await,
    }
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
            tracing::error!(event = "leynet_service_failed", reason = %error);
            std::process::ExitCode::FAILURE
        }
    }
}
