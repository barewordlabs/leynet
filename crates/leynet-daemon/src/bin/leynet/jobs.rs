//! Commands that finish. They run in this process, or inside a running
//! `leynet up` that reports back over its private socket.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use leynet_host::{Error, Health, HealthState, Notice, PairCode, RestartReadiness};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::{io::AsyncWriteExt, net::unix::OwnedWriteHalf, sync::mpsc};
use zeroize::Zeroizing;

use crate::home::{Home, Settings};
use crate::node::{ACCESS, Node};
use crate::transfers::{self, Sending};
use crate::{Failure, Result};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "job", deny_unknown_fields)]
pub enum Job {
    Invite { name: Option<String>, yes: bool },
    Status { json: bool, wait: u64 },
    Rename { peer: String, name: String },
    Remove { peer: String, yes: bool },
    Send { peer: String, files: Vec<PathBuf> },
    Transfers,
    Resume { ids: Vec<String> },
    Cancel { id: String },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// Results go to standard output, everything else to standard error.
    Output(String),
    Note(String),
    Progress {
        name: String,
        bytes: u64,
        total: u64,
    },
    /// Needs a yes or no.
    Confirm(String),
    Done,
    Failed(String),
}

pub fn show(event: &Event) {
    let mut err = std::io::stderr().lock();
    let _ = match event {
        Event::Output(text) => writeln!(std::io::stdout().lock(), "{text}"),
        Event::Note(text) => writeln!(err, "{text}"),
        Event::Progress { name, bytes, total } if err.is_terminal() => {
            let percent = (bytes * 100).checked_div(*total).unwrap_or(100);
            write!(err, "\r{name}  {percent}%").and_then(|()| err.flush())
        }
        Event::Confirm(text) => write!(err, "{text} [y/N] ").and_then(|()| err.flush()),
        _ => Ok(()),
    };
}
pub async fn answer() -> bool {
    line()
        .await
        .is_some_and(|text| matches!(text.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}
async fn line() -> Option<Zeroizing<String>> {
    tokio::task::spawn_blocking(|| {
        let mut text = Zeroizing::new(String::with_capacity(512));
        std::io::Read::take(std::io::stdin().lock(), 512)
            .read_line(&mut text)
            .ok()
            .filter(|n| *n > 0)
            .map(|_| text)
    })
    .await
    .ok()
    .flatten()
}

pub enum Console {
    Terminal,
    /// Work that nobody is watching.
    Quiet,
    Batch(tokio::sync::mpsc::Sender<Event>),
    #[cfg(unix)]
    Remote(OwnedWriteHalf, mpsc::Receiver<bool>),
}
impl Console {
    pub async fn emit(&mut self, event: Event) -> Result<()> {
        match self {
            Self::Terminal => show(&event),
            Self::Quiet => {}
            Self::Batch(out) => out.send(event).await.map_err(|_| Error::State)?,
            #[cfg(unix)]
            Self::Remote(out, _) => {
                let mut line = Zeroizing::new(serde_json::to_vec(&event)?);
                line.push(b'\n');
                out.write_all(&line).await?;
            }
        }
        Ok(())
    }
    async fn confirm(&mut self, question: String) -> Result<bool> {
        self.emit(Event::Confirm(question)).await?;
        Ok(match self {
            Self::Terminal => answer().await,
            Self::Quiet | Self::Batch(_) => false,
            #[cfg(unix)]
            Self::Remote(_, answers) => answers.recv().await.unwrap_or(false),
        })
    }
}

pub async fn perform(node: &Node, job: Job, console: &mut Console) -> Result<()> {
    match job {
        Job::Invite { name, yes } => {
            let result = invite(node, name, yes, console).await;
            if result.is_err() {
                let _ = node.net.cancel_invite().await;
            }
            result
        }
        Job::Status { json, wait } => {
            node.settle(Duration::from_secs(wait)).await?;
            let text = if json {
                let mut value = serde_json::to_value(node.snapshot()?)?;
                value["health"] = serde_json::to_value(client_health(node).await?)?;
                serde_json::to_string_pretty(&value)?
            } else {
                status(node).await?
            };
            console.emit(Event::Output(text)).await
        }
        Job::Rename { peer, name } => {
            owner(node)?;
            let (peer, status) = node.find(&peer)?;
            node.net
                .set_member(peer.id(), name.as_str(), status.access)
                .await?;
            console
                .emit(Event::Note(format!("{} is now {name}.", status.name)))
                .await
        }
        Job::Remove { peer, yes } => {
            owner(node)?;
            let (peer, status) = node.find(&peer)?;
            let question = format!("Remove {} and refuse it from now on?", status.name);
            if !yes && !console.confirm(question).await? {
                return Err("Nothing changed.".into());
            }
            node.net.revoke(peer.id()).await?;
            console
                .emit(Event::Note(format!("{} was removed.", status.name)))
                .await
        }
        Job::Send { peer, files } => {
            let (_, status) = node.find(&peer)?;
            let plan = |file: &PathBuf| node.transfers.plan(&status, file);
            let entries = files.iter().map(plan).collect::<Result<_>>()?;
            deliver(node, entries, console).await
        }
        Job::Transfers => console.emit(Event::Output(waiting(node)?)).await,
        Job::Resume { ids } => {
            let entries = node.transfers.select(&ids)?;
            if entries.is_empty() {
                return console.emit(Event::Note("Nothing to resume.".into())).await;
            }
            deliver(node, entries, console).await
        }
        Job::Cancel { id } if id.starts_with("in-") => {
            let known = {
                let mut running = node.arrivals.lock().map_err(|_| Error::State)?;
                running.retain(|_, t| !t.is_finished());
                if node
                    .transfers
                    .incoming()?
                    .iter()
                    .any(|e| e.id() == id && running.contains_key(&e.path))
                {
                    return Err(
                        "Still receiving. Stop leynet up before discarding this transfer.".into(),
                    );
                }
                node.transfers.discard(&id)?
            };
            let note = if known {
                "Incoming transfer discarded."
            } else {
                "Offer forgotten. An older partial may need manual cleanup."
            };
            console.emit(Event::Note(note.into())).await
        }
        Job::Cancel { id } => {
            for entry in node.transfers.select(&[id])? {
                transfers::cancel(node, &entry).await?;
                let text = format!("{} will not be sent.", entry.name());
                console.emit(Event::Note(text)).await?;
                if !transfers::withdraw(node, &entry).await {
                    let text = format!(
                        "{} could not be told. If it has a part of the file, it keeps that for \
                         up to {} days.",
                        entry.device,
                        transfers::STALE / (24 * 3600)
                    );
                    console.emit(Event::Note(text)).await?;
                }
            }
            Ok(())
        }
    }
}

fn owner(node: &Node) -> Result<()> {
    if node.snapshot()?.owner == Some(false) {
        return Err("Only the device that owns this network can do that.".into());
    }
    Ok(())
}

async fn invite(node: &Node, name: Option<String>, yes: bool, console: &mut Console) -> Result<()> {
    owner(node)?;
    let code = node.net.invite_with_access(ACCESS).await?;
    console
        .emit(Event::Note(
            "On the other device run leynet join and enter this one-time code:".into(),
        ))
        .await?;
    console
        .emit(Event::Output(code.expose().to_owned()))
        .await?;
    let review = node.net.review();
    tokio::pin!(review);
    let pending = tokio::select! {
        pending = &mut review => pending?,
        Some(problem) = node.blocked() => {
            console.emit(Event::Note(problem)).await?;
            review.await?
        }
    };
    let id = pending.enrollment().peer;
    // The other device gives up after 15 seconds, so an answer must come soon.
    if !yes
        && !console
            .confirm(format!(
                "A device entered the code. Add it as {}?",
                id.text()
            ))
            .await?
    {
        return Err("The device was not added.".into());
    }
    let peer = match pending.approve().await {
        // The device is saved. It confirms the next time it connects.
        Err(Error::DeliveryUncertain) => node.net.peer(id)?,
        other => other?,
    };
    let name = match name {
        Some(name) => {
            node.net.set_member(id, name.as_str(), ACCESS).await?;
            name
        }
        None => peer.status()?.name,
    };
    console.emit(Event::Note(format!("Added {name}."))).await?;
    // Without leynet up this process is the owner's whole network. Stay until
    // the new device has its confirmation and leaves.
    if matches!(console, Console::Terminal) {
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        while peer.status()?.online && tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Ok(())
}

pub async fn join(home: &Home, stun: Option<String>, backup_relay: Option<String>) -> Result<()> {
    let before = match home.exists() {
        true => Some(home.settings()?),
        false => None,
    };
    if before.as_ref().is_some_and(|s| s.meeting.is_some()) {
        return Err(
            "This device already owns a network. Choose another folder with --home.".into(),
        );
    }
    if std::io::stdin().is_terminal() {
        eprint!("Code: ");
    }
    let code = line().await.ok_or("No code was entered.")?;
    PairCode::parse(code.trim().to_owned())?;
    // An earlier attempt may have left settings behind. These count now.
    match &before {
        None => home.create_member(stun, backup_relay)?,
        Some(old) => home.save(&Settings {
            stun: stun.or_else(|| old.stun.clone()),
            backup_relay: backup_relay.or_else(|| old.backup_relay.clone()),
            ..old.clone()
        })?,
    }
    let ready = async {
        home.settings()?
            .check_relays(code.trim().split('/').nth(1).unwrap_or_default())?;
        let node = Node::open(home).await?;
        if node.snapshot()?.owner.is_none() {
            return Ok(node);
        }
        node.close().await;
        Err::<Node, Failure>(
            "This device already joined a network. Choose another folder with --home.".into(),
        )
    };
    let node = match ready.await {
        Ok(node) => node,
        Err(e) => {
            if let Some(old) = &before {
                home.save(old)?;
            }
            return Err(e);
        }
    };
    eprintln!("Waiting for approval on the other device.");
    let result = tokio::select! {
        result = pair(&node, code.trim()) => match result {
            Ok(_) => {
                // The owner needs a moment to see this device too.
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok("Run leynet up to stay connected, or leynet status to look around.")
            }
            // The network is saved. The next command finishes the exchange.
            Err(Failure::Network(Error::DeliveryUncertain)) => {
                Ok("The owner has not answered yet. Run leynet status to check.")
            }
            Err(e) => Err(e),
        },
        _ = tokio::signal::ctrl_c() => Err(Failure::from("Stopped.")),
    };
    let id = node.snapshot().map(|s| s.id);
    node.close().await;
    let next = result?;
    eprintln!("Joined as {}. {next}", id?);
    Ok(())
}

/// A meeting point that did not answer has not used up the code, so a slow
/// network or firewall gets more than one chance.
async fn pair(node: &Node, code: &str) -> Result<()> {
    let endpoint = code.split('/').nth(1).unwrap_or_default();
    let mut attempt = 0;
    loop {
        attempt += 1;
        match node.net.pair(PairCode::parse(code.to_owned())?).await {
            Ok(_) => return Ok(()),
            Err(Error::Meeting) if attempt < 3 => {
                eprintln!("Still trying to reach {endpoint}.");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(Error::Meeting) => {
                let advice = match endpoint.parse::<std::net::SocketAddr>() {
                    Ok(_) => {
                        "Check that both devices are on the same network, that leynet invite is \
                         still waiting on the other one and that its firewall allows leynet."
                    }
                    Err(_) => "Check this device's connection and that the meeting point runs.",
                };
                return Err(Failure::Message(format!(
                    "Could not reach {endpoint}. {advice}"
                )));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

async fn client_health(node: &Node) -> Result<Health> {
    let mut health = node.net.health().await?;
    let n = node.transfers.sending()?.len();
    if n > 0 {
        health
            .notices
            .retain(|n| n.code != leynet_host::NoticeCode::FileWaiting);
        health.notices.push(Notice {
            code: leynet_host::NoticeCode::FileWaiting,
            title: "Files waiting".into(),
            detail: format!(
                "{n} pending. Run leynet resume or keep leynet up running with the original files available."
            ),
        });
    }
    Ok(health)
}
fn notices(health: &Health) -> String {
    let line = |n: &Notice| format!("\n{}. {}\n", n.title, n.detail);
    health.notices.iter().map(line).collect()
}

async fn status(node: &Node) -> Result<String> {
    let snapshot = node.snapshot()?;
    let health = client_health(node).await?;
    let role = match snapshot.owner {
        None => return Ok(notices(&health)),
        Some(true) => "owns",
        Some(false) => "joined",
    };
    let mut text = format!(
        "{}\nThis device is {} and {role} the network at {}.\n{}",
        health.summary,
        snapshot.id,
        snapshot
            .meeting
            .as_deref()
            .unwrap_or("an unknown meeting point"),
        notices(&health)
    );
    text.push_str(&format!(
        "\n{:<24}{:<18}{:<10}{:<8}LATENCY",
        "NAME", "ID", "STATE", "PATH"
    ));
    let mut devices = node.devices()?;
    devices.sort_by(|a, b| (!a.online, &a.name).cmp(&(!b.online, &b.name)));
    for d in devices {
        let (state, path) = match (d.online, d.relayed) {
            (false, _) => ("offline", "-"),
            (_, true) => ("online", "relay"),
            _ => ("online", "direct"),
        };
        let latency = d
            .latency_ms
            .filter(|_| d.online)
            .map_or("-".into(), |ms| format!("{ms} ms"));
        text.push_str(&format!(
            "\n{:<24}{:<18}{state:<10}{path:<8}{latency}",
            d.name, d.id
        ));
    }
    Ok(text)
}

/// Work through a list of files. One that fails stays on the list, and the
/// others still go.
async fn deliver(node: &Node, entries: Vec<Sending>, console: &mut Console) -> Result<()> {
    use futures_util::{StreamExt, stream};
    // `leynet up` leaves these alone until this command is through with them.
    let _queue = node.transfers.queue(&entries)?;
    let mut groups = std::collections::BTreeMap::<String, Vec<Sending>>::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        if seen.insert(entry.token.clone()) {
            groups.entry(entry.peer.clone()).or_default().push(entry);
        }
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let work = stream::iter(groups.into_values())
        .map(move |entries| {
            let mut out = Console::Batch(tx.clone());
            async move {
                let mut failed = false;
                for entry in entries {
                    if let Err(e) = transfers::deliver(node, &entry, &mut out).await {
                        out.emit(Event::Note(format!("\r{} was not sent: {e}", entry.name())))
                            .await?;
                        failed = true;
                    }
                }
                Ok::<_, Failure>(failed)
            }
        })
        .buffer_unordered(node.parallelism());
    let batch = async move {
        futures_util::pin_mut!(work);
        let mut failed = false;
        while let Some(result) = work.next().await {
            failed |= result?;
        }
        if failed {
            Err(Failure::from(
                "Unfinished files are kept. Run leynet resume to continue them.",
            ))
        } else {
            Ok(())
        }
    };
    let display = async move {
        while let Some(event) = rx.recv().await {
            console.emit(event).await?;
        }
        Ok::<_, Failure>(())
    };
    let (result, shown) = tokio::join!(batch, display);
    shown?;
    result
}
fn waiting(node: &Node) -> Result<String> {
    let (sending, incoming) = (node.transfers.sending()?, node.transfers.incoming()?);
    if sending.is_empty() && incoming.is_empty() {
        return Ok("No unfinished transfers.".into());
    }
    let mut text = format!("{:<17}{:<12}{:<24}FILE", "ID", "SIZE", "DEVICE");
    for s in sending {
        text.push_str(&format!(
            "\n{:<17}{:<12}{:<24}{}",
            s.short(),
            size(s.size),
            format!("to {}", s.device),
            s.path.display()
        ));
    }
    for r in incoming {
        let from = "incoming";
        text.push_str(&format!(
            "\n{:<17}{:<12}{from:<24}{}",
            r.id(),
            size(r.size),
            r.path.display()
        ));
    }
    Ok(text)
}
fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{} KiB", bytes / 1024),
        1_048_576..1_073_741_824 => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GiB", bytes as f64 / 1_073_741_824.0),
    }
}

pub fn file_channel(token: &str) -> String {
    format!("leynet.file.{token}")
}

/// Show or change the backup relay. It is saved only if this device's network
/// opens with it.
pub async fn relay(home: &Home, host: Option<String>, none: bool) -> Result<()> {
    let before = home.settings()?;
    if host.is_none() && !none {
        println!(
            "{}",
            match &before.backup_relay {
                Some(host) => format!("The backup relay is {host}."),
                None => "There is no backup relay.".into(),
            }
        );
        return Ok(());
    }
    home.save(&Settings {
        backup_relay: host,
        ..before.clone()
    })?;
    let checked = async {
        let node = Node::open(home).await?;
        let meeting = node.snapshot()?.meeting;
        node.close().await;
        match meeting.or_else(|| before.meeting.clone()) {
            Some(primary) => home.settings()?.check_relays(&primary),
            None => Ok(()),
        }
    };
    if let Err(e) = checked.await {
        home.save(&before)?;
        return Err(match e {
            Failure::Network(Error::Configuration) => {
                "Use another host name for the backup relay, such as backup.example.com.".into()
            }
            e => e,
        });
    }
    println!("Saved. Use the same backup relay on every device in this network.");
    Ok(())
}

/// Whether something accepts connections at a meeting point.
async fn accepts(endpoint: &str) -> bool {
    let target = match endpoint.contains(':') {
        true => endpoint.to_owned(),
        false => format!("{endpoint}:443"),
    };
    let connect = tokio::net::TcpStream::connect(target);
    tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .is_ok_and(|r| r.is_ok())
}

pub async fn doctor(home: &Home) -> Result<()> {
    let mut failed = false;
    let mut report = |ok: bool, text: String| {
        failed |= !ok;
        println!("{}  {text}", if ok { "ok  " } else { "FAIL" });
    };
    let settings = home.settings()?;
    match home.identity() {
        Ok(_) => report(
            true,
            format!("The key in {} is private.", home.path().display()),
        ),
        Err(e) => report(false, e.to_string()),
    }
    let bound = std::net::UdpSocket::bind("0.0.0.0:0");
    report(
        bound.is_ok(),
        "UDP sockets are available for direct paths.".into(),
    );
    #[cfg(unix)]
    let running = tokio::net::UnixStream::connect(home.socket()).await.is_ok();
    #[cfg(not(unix))]
    let running = false;
    let mut meeting = settings.meeting.clone();
    if running {
        report(
            true,
            "leynet up is running. See leynet status for connections.".into(),
        );
    } else {
        match Node::open(home).await {
            Ok(node) => {
                let _ = node.settle(Duration::from_secs(8)).await;
                let snapshot = node.snapshot()?;
                meeting = meeting.or(snapshot.meeting);
                let devices = node.devices()?;
                let online = devices.iter().filter(|d| d.online).count();
                report(
                    devices.is_empty() || online > 0,
                    format!("{online} of {} other devices are connected.", devices.len()),
                );
                if let Some(address) = node.hosts() {
                    let problem = node.blocked().await;
                    let answer = format!("This device answers at {address}.");
                    report(problem.is_none(), problem.unwrap_or(answer));
                }
                let health = client_health(&node).await?;
                report(
                    health.state != HealthState::WaitingForOwner,
                    "The list of devices is available.".into(),
                );
                report(
                    health.offline.restart != RestartReadiness::Failing,
                    "The list of devices can be saved for a restart.".into(),
                );
                for notice in &health.notices {
                    println!("note  {}. {}", notice.title, notice.detail);
                }
                node.close().await;
            }
            Err(e) => report(false, e.to_string()),
        }
    }
    if let Some(meeting) = meeting.filter(|_| !settings.lan) {
        let reached = accepts(&meeting).await;
        report(
            reached,
            format!("The meeting point {meeting} accepts connections."),
        );
    }
    if let Some(backup) = &settings.backup_relay {
        report(
            accepts(backup).await,
            format!("The backup relay {backup} accepts connections."),
        );
    }
    if failed {
        return Err("Something above needs attention.".into());
    }
    Ok(())
}
