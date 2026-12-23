//! `leynet` connects your own devices from a terminal: pair them, send files
//! and share local services. It uses the same application API as any other
//! LeyNet program. Run `leynetd` instead for an always-on owner or relay.

mod home;
mod jobs;
mod node;
mod serve;
mod transfers;
mod tunnel;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use home::Home;
use jobs::{Console, Job};
use node::Node;
use serve::{Forward, Share, Up};

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("{0}")]
    Network(#[from] leynet_host::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

impl Failure {
    /// The network changed underneath. Trying again can help.
    fn passing(&self) -> bool {
        use leynet_host::Error::*;
        matches!(
            self,
            Self::Network(
                State | Unavailable | DeliveryUncertain | Expired | ServiceUnavailable | Capacity
            )
        )
    }
}
impl From<&str> for Failure {
    fn from(text: &str) -> Self {
        Self::Message(text.into())
    }
}
impl From<serde_json::Error> for Failure {
    fn from(_: serde_json::Error) -> Self {
        "Could not read a saved or received record.".into()
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// Connect your devices privately. Pair them once, then send files and share
/// local services between them.
#[derive(Parser)]
#[command(name = "leynet", version)]
struct Cli {
    /// Where this device keeps its key and network. Defaults to ~/.leynet.
    #[arg(long, global = true, env = "LEYNET_HOME")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start a new network that this device owns.
    Create(Create),
    /// Show a one-time code and wait for one device to join.
    Invite {
        /// What to call the new device.
        #[arg(long)]
        name: Option<String>,
        /// Approve the first device that presents the code without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Join a network. Reads the code from standard input.
    Join {
        #[command(flatten)]
        paths: Paths,
    },
    /// List devices and how each one is connected.
    Status {
        #[arg(long)]
        json: bool,
        /// Seconds to wait for devices to connect.
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(..=60))]
        wait: u64,
    },
    /// Rename a device. Only the owner can.
    Rename { peer: String, name: String },
    /// Remove a device and refuse it from now on. Only the owner can.
    Remove {
        peer: String,
        #[arg(long)]
        yes: bool,
    },
    /// Send files to a device that is running `leynet up --inbox`.
    Send {
        peer: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// List files that have not arrived yet.
    Transfers,
    /// Continue unfinished files, all of them or by ID. `leynet up` does this
    /// by itself when the other device is connected.
    Resume { ids: Vec<String> },
    /// Forget an outgoing file or discard an idle incoming partial by ID.
    Cancel { id: String },
    /// Stay connected. Receive files, share services and forward ports.
    Up(UpArgs),
    /// Show or change the backup relay of this device. Every device in the
    /// network needs the same one.
    Relay {
        #[arg(conflicts_with = "none")]
        host: Option<String>,
        /// Use only the first meeting point.
        #[arg(long)]
        none: bool,
    },
    /// Check this device's setup and connection.
    Doctor,
}

#[derive(Args)]
struct Paths {
    /// Server that tells this device its public address, for direct
    /// connections through routers. Defaults to the meeting point on UDP
    /// 3478. Leave it empty to only use local addresses.
    #[arg(long, value_name = "HOST:PORT")]
    stun: Option<String>,
    /// A second meeting point that carries connections while the first is
    /// down. Set the same one on every device. Change it with `leynet relay`.
    #[arg(long, value_name = "HOST")]
    backup_relay: Option<String>,
}

#[derive(Args)]
struct Create {
    #[command(flatten)]
    paths: Paths,
    /// Host name of a meeting point such as leynet-meet. Works anywhere.
    #[arg(long, conflicts_with = "lan")]
    meeting: Option<String>,
    /// This device's private address and a free port, such as
    /// 192.168.1.20:48774. Works inside one local network while this
    /// device is running.
    #[arg(long, required_unless_present = "meeting")]
    lan: Option<SocketAddr>,
    /// Hours that other devices stay connected after losing the owner.
    #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u64).range(..=168))]
    offline_hours: u64,
}

#[derive(Args)]
struct UpArgs {
    /// Save incoming files in this folder.
    #[arg(long)]
    inbox: Option<PathBuf>,
    /// Refuse larger incoming files.
    #[arg(long, default_value_t = 10_240, requires = "inbox")]
    max_file_mib: u64,
    /// Total advertised size of unfinished receives. Resuming reserves no extra space.
    #[arg(long, default_value_t = 40_960, requires = "inbox")]
    max_pending_mib: u64,
    /// Offer a TCP service to other devices, such as ssh=127.0.0.1:22.
    #[arg(long, value_name = "NAME=HOST:PORT")]
    share: Vec<Share>,
    /// Reach another device's service on a local port, such as 2222=laptop/ssh.
    #[arg(long, value_name = "[ADDRESS:]PORT=DEVICE/NAME")]
    forward: Vec<Forward>,
    /// Let only these devices send files or use shared services.
    #[arg(long, value_name = "DEVICE")]
    allow: Vec<String>,
}

async fn run(cli: Cli) -> Result<()> {
    let home = Home::locate(cli.home)?;
    let job = match cli.command {
        Command::Create(c) => {
            home.create(
                c.meeting,
                c.lan,
                c.paths.stun,
                c.paths.backup_relay,
                c.offline_hours,
            )?;
            println!("This device now owns a network. Add another with: leynet invite");
            return Ok(());
        }
        Command::Join { paths } => return jobs::join(&home, paths.stun, paths.backup_relay).await,
        Command::Up(args) => {
            return serve::up(
                &home,
                Up {
                    inbox: args.inbox,
                    max_file: args.max_file_mib.saturating_mul(1 << 20),
                    max_pending: args.max_pending_mib.saturating_mul(1 << 20),
                    shares: args.share,
                    forwards: args.forward,
                    allow: args.allow,
                },
            )
            .await;
        }
        Command::Relay { host, none } => return jobs::relay(&home, host, none).await,
        Command::Doctor => return jobs::doctor(&home).await,
        Command::Invite { name, yes } => Job::Invite { name, yes },
        Command::Status { json, wait } => Job::Status { json, wait },
        Command::Rename { peer, name } => Job::Rename { peer, name },
        Command::Remove { peer, yes } => Job::Remove { peer, yes },
        Command::Send { peer, files } => Job::Send {
            peer,
            files: files
                .into_iter()
                .map(std::fs::canonicalize)
                .collect::<std::io::Result<_>>()?,
        },
        Command::Transfers => Job::Transfers,
        Command::Resume { ids } => Job::Resume { ids },
        Command::Cancel { id } => Job::Cancel { id },
    };
    #[cfg(unix)]
    if serve::delegate(&home, &job).await? {
        return Ok(());
    }
    let node = Node::open(&home).await?;
    let mut console = Console::Terminal;
    let result = tokio::select! {
        result = jobs::perform(&node, job, &mut console) => result,
        _ = tokio::signal::ctrl_c() => Err(match node.transfers.sending() {
            Ok(list) if !list.is_empty() => "Stopped. Run leynet resume to continue.".into(),
            _ => "Stopped.".into(),
        }),
    };
    node.close().await;
    result
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("leynet: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(cli));
    // A prompt may still be waiting for a line of input.
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("leynet: {e}");
            ExitCode::FAILURE
        }
    }
}
