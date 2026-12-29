//! `leynet` connects your own devices from a terminal: pair them, send files
//! and share local services. It uses the same application API as any other
//! LeyNet program. Run `leynetd` instead for an always-on owner or relay.

mod completions;
mod discovery;
mod grants;
mod home;
mod jobs;
mod keyfile;
mod node;
mod pipe;
mod serve;
mod service;
mod socks;
mod sync;
mod transfers;
mod tunnel;
#[cfg(windows)]
mod windows;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::builder::{PathBufValueParser, TypedValueParser};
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

fn path() -> impl TypedValueParser<Value = PathBuf> {
    PathBufValueParser::new().try_map(home::from_home)
}

/// Connect your devices privately. Pair them once, then send files and share
/// local services between them.
#[derive(Parser)]
#[command(name = "leynet", version)]
struct Cli {
    /// Where this device keeps its key and network. Defaults to ~/.leynet.
    #[arg(long, global = true, env = "LEYNET_HOME", value_parser = path(), value_hint = clap::ValueHint::DirPath)]
    home: Option<PathBuf>,
    /// Use a named profile under the LeyNet folder (e.g. --profile work).
    #[arg(long, global = true, env = "LEYNET_PROFILE", value_name = "NAME")]
    profile: Option<String>,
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
        /// Show a scannable QR code on standard error.
        #[arg(long)]
        qr: bool,
        /// Print a leynet://pair/ link instead of a raw code.
        #[arg(long)]
        link: bool,
        /// Automatically revoke this guest after a duration such as 30m, 4h, or 7d.
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Restrict this guest to specific shared services or capabilities (files, proxy, pipe, sync:NAME).
        #[arg(long, value_name = "SERVICE")]
        only: Vec<String>,
    },
    /// Join a network. Reads the code from standard input.
    Join {
        #[command(flatten)]
        paths: Paths,
        /// Encrypt the saved device key at rest with a passphrase.
        #[arg(long)]
        protect: bool,
    },
    /// List devices and how each one is connected.
    Status {
        /// Print JSON, for scripts.
        #[arg(long)]
        json: bool,
        /// Seconds to wait for devices to connect.
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(..=60))]
        wait: u64,
    },
    /// Rename a device for everybody in the network. Only the owner can, and
    /// `owner` is the owner itself.
    Rename { peer: String, name: String },
    /// Remove a device and refuse it from now on. Only the owner can.
    Remove {
        peer: String,
        /// Remove without asking for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Send files or folders to a device that is running `leynet up --inbox`.
    Send {
        peer: String,
        #[arg(required = true, value_parser = path(), value_hint = clap::ValueHint::AnyPath)]
        files: Vec<PathBuf>,
    },
    /// List files that have not arrived yet.
    Transfers,
    /// Continue unfinished files, all of them or by ID. `leynet up` does this
    /// by itself when the other device is connected.
    Resume { ids: Vec<String> },
    /// Forget an outgoing file or discard an idle incoming partial by ID.
    Cancel { id: String },
    /// Stream standard input and output directly to another device across NATs.
    Pipe {
        /// Device name or ID to connect to (omit with --listen).
        #[arg(required_unless_present = "listen", conflicts_with = "listen")]
        peer: Option<String>,
        /// Wait for an incoming `leynet pipe` stream instead of connecting.
        #[arg(long)]
        listen: bool,
        /// Optional stream name when running multiple pipes at once.
        #[arg(long, default_value = "default")]
        name: String,
        /// Allow only these devices when listening.
        #[arg(long, value_name = "DEVICE", requires = "listen")]
        allow: Vec<String>,
    },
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
    Doctor {
        /// Output diagnostics as machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// View or update settings for this device's profile.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Remove this device's local network state and key from its folder.
    Leave {
        /// Remove without asking for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// List active scoped or time-limited guest grants.
    Grants {
        /// Print JSON, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Discover services shared by online devices in this network.
    Services {
        /// Print JSON, for scripts.
        #[arg(long)]
        json: bool,
        /// Seconds to wait for devices to connect.
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(..=60))]
        wait: u64,
    },
    /// List configured LeyNet profiles.
    Profiles {
        /// Print JSON, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Inspect or encrypt this device's saved identity key.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Generate or manage a user background service for `leynet up`.
    Service {
        #[command(subcommand)]
        action: service::ServiceAction,
    },
    /// Print shell completion scripts for bash, zsh, fish, or PowerShell.
    Completions {
        #[arg(value_enum)]
        shell: completions::Shell,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Encrypt an unencrypted identity.key into passphrase-protected identity.enc.
    Protect,
    /// Re-encrypt identity.enc under a new passphrase (current via LEYNET_KEY_PASSPHRASE, new via LEYNET_NEW_KEY_PASSPHRASE).
    Rotate,
    /// Show whether this device's identity key is encrypted at rest.
    Status,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show current settings for this profile.
    Show {
        /// Print JSON, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Update one or more settings for this profile.
    Set {
        /// Enable or disable optional LAN gateway port mapping (true/false).
        #[arg(long, value_name = "BOOL")]
        port_map: Option<bool>,
        /// Set the STUN server (HOST:PORT).
        #[arg(long, value_name = "HOST:PORT")]
        stun: Option<String>,
        /// Clear the STUN server (use local addresses and relay only).
        #[arg(long, conflicts_with = "stun")]
        no_stun: bool,
        /// Hours that other devices stay connected after losing the owner (0..=168).
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=home::MAX_OFFLINE_HOURS))]
        offline_hours: Option<u64>,
        /// Set the backup relay hostname.
        #[arg(long, value_name = "HOST")]
        backup_relay: Option<String>,
        /// Remove the backup relay.
        #[arg(long, conflicts_with = "backup_relay")]
        no_backup_relay: bool,
        /// Show the pass in this file to the meeting point.
        #[arg(long, value_name = "FILE", value_parser = path(), value_hint = clap::ValueHint::FilePath)]
        meeting_pass: Option<PathBuf>,
        /// Forget the pass for the meeting point.
        #[arg(long, conflicts_with = "meeting_pass")]
        no_meeting_pass: bool,
    },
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
    /// Ask the local LAN gateway (PCP, NAT-PMP, or UPnP-IGD) to map the UDP
    /// port for direct connections.
    #[arg(long)]
    port_map: bool,
}

#[derive(Args)]
struct Create {
    #[command(flatten)]
    paths: Paths,
    /// Host name of a meeting point such as leynet-meet. Works anywhere.
    #[arg(long, conflicts_with = "lan")]
    meeting: Option<String>,
    /// A file with a pass, if the meeting point asks for one. The other devices
    /// need none.
    #[arg(long, value_name = "FILE", value_parser = path(), value_hint = clap::ValueHint::FilePath, conflicts_with = "lan")]
    meeting_pass: Option<PathBuf>,
    /// This device's private address and optional port, such as
    /// 192.168.1.20:48774. Omit the address to use the detected private IPv4
    /// address and default port 48774.
    #[arg(
        long,
        required_unless_present = "meeting",
        num_args = 0..=1,
        default_missing_value = "auto",
        value_name = "IP[:PORT]"
    )]
    lan: Option<String>,
    /// Hours that other devices stay connected after losing the owner.
    #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u64).range(..=home::MAX_OFFLINE_HOURS))]
    offline_hours: u64,
    /// Encrypt the saved device key at rest with a passphrase.
    #[arg(long)]
    protect: bool,
}

#[derive(Args)]
pub struct UpArgs {
    /// Save incoming files in this folder.
    #[arg(long, value_parser = path(), value_hint = clap::ValueHint::DirPath)]
    pub inbox: Option<PathBuf>,
    /// Refuse larger incoming files.
    #[arg(long, default_value_t = 10_240, requires = "inbox")]
    pub max_file_mib: u64,
    /// Total advertised size of unfinished receives. Resuming reserves no extra space.
    #[arg(long, default_value_t = 40_960, requires = "inbox")]
    pub max_pending_mib: u64,
    /// Offer a TCP service to other devices, such as ssh=127.0.0.1:22.
    #[arg(long, value_name = "NAME=HOST:PORT")]
    pub share: Vec<Share>,
    /// Reach another device's service on a local port, such as 2222=laptop/ssh.
    #[arg(long, value_name = "[ADDRESS:]PORT=DEVICE/NAME")]
    pub forward: Vec<Forward>,
    /// Synchronize a local folder bidirectionally with matching devices, such as notes=~/Notes.
    #[arg(long, value_name = "NAME=DIR")]
    pub sync: Vec<sync::SyncSpec>,
    /// Offer an authenticated RFC 1928 SOCKS5 proxy to allowed devices.
    #[arg(long)]
    pub share_proxy: bool,
    /// Destination policy for `--share-proxy` (`lan` blocks loopback/metadata, `internet` allows public only, `any` allows loopback).
    #[arg(long, value_enum, default_value_t = socks::ProxyEgress::Lan)]
    pub proxy_egress: socks::ProxyEgress,
    /// Expose a remote device's SOCKS5 proxy on a local port, such as 1080=home.
    #[arg(long, value_name = "[ADDRESS:]PORT=DEVICE")]
    pub socks: Vec<socks::SocksForward>,
    /// Route `http://<service>.<device>.localhost:<port>/` to shared services.
    #[arg(long, value_name = "[ADDRESS:]PORT")]
    pub http: Option<discovery::HttpBind>,
    /// Let only these devices send files, sync folders, or use shared services and proxies.
    #[arg(long, value_name = "DEVICE")]
    pub allow: Vec<String>,
}

async fn run(cli: Cli) -> Result<()> {
    let Cli {
        home: home_arg,
        profile,
        command,
    } = cli;
    if let Command::Completions { shell } = command {
        completions::write(shell, &mut std::io::stdout().lock())?;
        return Ok(());
    }
    if let Command::Profiles { json } = command {
        let base = Home::base_dir(home_arg)?;
        return jobs::profiles(&base, json).await;
    }
    let home = Home::locate_profile(home_arg, profile);
    if let Command::Doctor { json } = command {
        return jobs::doctor(home, json).await;
    }
    let home = home?;
    let job = match command {
        Command::Profiles { .. } | Command::Completions { .. } | Command::Doctor { .. } => {
            return Ok(());
        }
        Command::Service { action } => return service::run(&home, action).await,
        Command::Key { action } => match action {
            KeyAction::Protect => return jobs::protect_key(&home).await,
            KeyAction::Rotate => return jobs::rotate_key(&home).await,
            KeyAction::Status => return jobs::key_status(&home),
        },
        Command::Create(c) => {
            let endpoint = home.create(
                c.meeting,
                c.meeting_pass.as_deref().map(home::read_pass).transpose()?,
                c.lan,
                c.paths.stun,
                c.paths.backup_relay,
                c.paths.port_map,
                c.offline_hours,
                c.protect,
            )?;
            println!(
                "This device now owns a network at {endpoint}. Add another with: leynet invite"
            );
            return Ok(());
        }
        Command::Join { paths, protect } => {
            return jobs::join(
                &home,
                paths.stun,
                paths.backup_relay,
                paths.port_map,
                protect,
            )
            .await;
        }
        Command::Pipe {
            peer,
            listen,
            name,
            allow,
        } => return pipe::run(&home, peer, name, listen, allow).await,
        Command::Up(args) => {
            return serve::up(
                &home,
                Up {
                    inbox: args.inbox,
                    max_file: args.max_file_mib.saturating_mul(1 << 20),
                    max_pending: args.max_pending_mib.saturating_mul(1 << 20),
                    shares: args.share,
                    forwards: args.forward,
                    syncs: args.sync,
                    share_proxy: args.share_proxy,
                    proxy_egress: args.proxy_egress,
                    socks: args.socks,
                    http: args.http,
                    allow: args.allow,
                },
            )
            .await;
        }
        Command::Relay { host, none } => return jobs::relay(&home, host, none).await,
        Command::Config { action } => match action {
            ConfigAction::Show { json } => return jobs::config_show(&home, json),
            ConfigAction::Set {
                port_map,
                stun,
                no_stun,
                offline_hours,
                backup_relay,
                no_backup_relay,
                meeting_pass,
                no_meeting_pass,
            } => {
                let pass = match no_meeting_pass {
                    true => Some(None),
                    false => meeting_pass
                        .as_deref()
                        .map(home::read_pass)
                        .transpose()?
                        .map(Some),
                };
                return jobs::config_set(
                    &home,
                    port_map,
                    stun,
                    no_stun,
                    offline_hours,
                    backup_relay,
                    no_backup_relay,
                    pass,
                )
                .await;
            }
        },
        Command::Leave { yes } => return jobs::leave(&home, yes).await,
        Command::Invite {
            name,
            yes,
            qr,
            link,
            ttl,
            only,
        } => Job::Invite {
            name,
            yes,
            qr,
            link,
            ttl,
            only,
        },
        Command::Grants { json } => Job::Grants { json },
        Command::Services { json, wait } => Job::Services { json, wait },
        Command::Status { json, wait } => Job::Status { json, wait },
        Command::Rename { peer, name } => Job::Rename { peer, name },
        Command::Remove { peer, yes } => Job::Remove { peer, yes },
        Command::Send { peer, files } => {
            let items = transfers::collect_send_items(&files)?;
            Job::Send { peer, items }
        }
        Command::Transfers => Job::Transfers,
        Command::Resume { ids } => Job::Resume { ids },
        Command::Cancel { id } => Job::Cancel { id },
    };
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
    if result.is_ok() {
        tokio::select! {
            missed = grants::before_leaving(&node) => {
                if let Some(note) = missed.ok().and_then(|names| grants::missed_note(&names)) {
                    eprintln!("{note}");
                }
            }
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    node.close().await;
    result
}

/// glibc keeps free memory for each thread and does not give it back. With the
/// many short tasks here that more than doubles what a large sync takes.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn share_free_memory() {
    // SAFETY: no other thread exists yet, and the value is a valid one.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, 2) };
}

fn main() -> ExitCode {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    share_free_memory();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_can_start_in_the_home_folder() {
        let home = std::env::home_dir().expect("home folder");
        let parse = |args: &[&str]| {
            let args = ["leynet"].iter().chain(args);
            Cli::try_parse_from(args).expect("arguments").command
        };
        let Command::Up(up) = parse(&[
            "up",
            "--inbox=~/In",
            "--sync=notes=~/Notes",
            "--sync=all=~",
            "--sync=odd=./~",
            "--sync=old=~old/a",
        ]) else {
            panic!("up");
        };
        assert_eq!(up.inbox, Some(home.join("In")));
        let folders: Vec<_> = up.sync.iter().map(|spec| spec.dir().to_owned()).collect();
        let odd = [PathBuf::from("./~"), "~old/a".into()];
        assert_eq!(folders[..2], [home.join("Notes"), home.clone()]);
        assert_eq!(folders[2..], odd);
        let Command::Send { files, .. } = parse(&["send", "laptop", "~/a", "b/~"]) else {
            panic!("send");
        };
        assert_eq!(files, [home.join("a"), "b/~".into()]);
    }
}
