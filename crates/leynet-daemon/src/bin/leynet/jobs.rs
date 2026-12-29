//! Commands that finish. They run in this process, or inside a running
//! `leynet up` that reports back over its private socket.

use std::io::{BufRead, IsTerminal, Write};
use std::pin::Pin;
use std::time::Duration;

use leynet_host::{
    Error, FileStorage, Health, HealthState, Notice, NoticeCode, PairCode, RestartReadiness,
};
use leynet_host::{meeting, pass::MeetingPass};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};
use zeroize::Zeroizing;

use crate::home::{Home, Settings};
use crate::node::{NAMES, Node, OUTSIDE};
use crate::serve;
use crate::sync::LeftOut;
use crate::transfers::{self, SendItem, Sending};
use crate::{Failure, Result};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "job", deny_unknown_fields)]
pub enum Job {
    Invite {
        name: Option<String>,
        yes: bool,
        #[serde(default)]
        qr: bool,
        #[serde(default)]
        link: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        only: Vec<String>,
    },
    Grants {
        json: bool,
    },
    Services {
        json: bool,
        wait: u64,
    },
    Status {
        json: bool,
        wait: u64,
    },
    Rename {
        peer: String,
        name: String,
    },
    Remove {
        peer: String,
        yes: bool,
    },
    Send {
        peer: String,
        items: Vec<SendItem>,
    },
    Transfers,
    Resume {
        ids: Vec<String>,
    },
    Cancel {
        id: String,
    },
    /// Without a device it waits for one. See [`crate::pipe`].
    Pipe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow: Vec<String>,
    },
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
    /// A pipe is connected. Its bytes follow instead of further events.
    Open,
    Done,
    Failed(String),
}

pub fn show(event: &Event) {
    let mut err = std::io::stderr().lock();
    let _ = match event {
        Event::Output(text) => writeln!(std::io::stdout().lock(), "{text}"),
        Event::Note(text) => writeln!(err, "{text}"),
        Event::Progress { name, bytes, total } if err.is_terminal() => {
            let percent = (u128::from(*bytes) * 100)
                .checked_div(u128::from(*total))
                .unwrap_or(100);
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
    Remote(Pin<Box<dyn AsyncWrite + Send>>, mpsc::Receiver<bool>),
}
impl Console {
    pub async fn emit(&mut self, event: Event) -> Result<()> {
        match self {
            Self::Terminal => show(&event),
            Self::Quiet => {}
            Self::Batch(out) => out.send(event).await.map_err(|_| Error::State)?,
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
            Self::Remote(_, answers) => answers.recv().await.unwrap_or(false),
        })
    }
}

pub async fn perform(node: &Node, job: Job, console: &mut Console) -> Result<()> {
    match job {
        Job::Invite {
            name,
            yes,
            qr,
            link,
            ttl,
            only,
        } => {
            let _ = node.grants.sweep_expired(&node.net).await;
            invite(node, name, yes, qr, link, ttl, only, console).await
        }
        Job::Grants { json } => {
            owner(node)?;
            let _ = node.grants.sweep_expired(&node.net).await;
            let text = if json {
                serde_json::to_string_pretty(&node.grants.list()?)?
            } else {
                node.grants.format_table()?
            };
            console.emit(Event::Output(text)).await
        }
        Job::Services { json, wait } => {
            let text = crate::discovery::list_services(node, json, wait).await?;
            console.emit(Event::Output(text)).await
        }
        Job::Status { json, wait } => {
            let _ = node.grants.sweep_expired(&node.net).await;
            node.settle(Duration::from_secs(wait)).await?;
            let text = if json {
                let report = node.report()?;
                let mut value = serde_json::to_value(&report)?;
                value["name"] = serde_json::to_value(node.grants.own_name(&report.id))?;
                let informed = node.grants.knows_soon(&node.net).await;
                value["health"] = serde_json::to_value(client_health(node, informed).await?)?;
                value["grants"] = serde_json::to_value(node.grants.list()?)?;
                let syncs = node.syncs.lock().map_err(|_| Error::State)?.clone();
                value["sync"] = serde_json::to_value(syncs)?;
                serde_json::to_string_pretty(&value)?
            } else {
                status(node).await?
            };
            console.emit(Event::Output(text)).await
        }
        Job::Rename { peer, name } => {
            owner(node)?;
            let name = crate::discovery::validate_device_display_name(&name)?;
            let found = node.find(&peer);
            if found.is_err() && node.is_this(&peer)? {
                node.is_free(&name, None)?;
                node.grants.call_this(&name)?;
                let note = format!("The other devices now call this one {name}.");
                return console.emit(Event::Note(note)).await;
            }
            let (peer, status) = found?;
            node.is_free(&name, Some(&status.id))?;
            node.net
                .set_member(peer.id(), name.as_str(), status.access)
                .await?;
            let _ = node.grants.rename(peer.id(), &name);
            node.grants.invalidate();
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
            node.grants.dismiss(&node.net, peer.id()).await?;
            console
                .emit(Event::Note(format!("{} was removed.", status.name)))
                .await
        }
        Job::Send { peer, items } => {
            let (_, status) = node.find_soon(&peer, NAMES).await?;
            let entries = node.transfers.plan_all(&status, items).await?;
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
        // It has a connection of its own.
        Job::Pipe { .. } => Err(Error::State.into()),
        Job::Cancel { id } => {
            for entry in node.transfers.select(&[id])? {
                transfers::cancel(node, &entry).await?;
                let text = format!("{} will not be sent.", entry.display_name());
                console.emit(Event::Note(text)).await?;
                if !transfers::withdraw(node, &entry).await {
                    let text = format!(
                        "{} could not be told. Run leynet up to retry cleanup. A partial can remain for \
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
    match node.owns(&node.snapshot()?) {
        Some(true) => Ok(()),
        Some(false) => Err("Only the device that owns this network can do that.".into()),
        None => Err(Failure::Message(format!(
            "This device is not in a network. {OUTSIDE}"
        ))),
    }
}

fn parse_invitation(input: &str) -> Result<PairCode> {
    let trimmed = input.trim();
    if trimmed.starts_with("leynet://pair/") {
        Ok(PairCode::from_link(trimmed)?)
    } else {
        Ok(PairCode::parse(trimmed.to_owned())?)
    }
}

#[allow(clippy::too_many_arguments)]
async fn invite(
    node: &Node,
    name: Option<String>,
    yes: bool,
    qr: bool,
    link: bool,
    ttl: Option<String>,
    only: Vec<String>,
    console: &mut Console,
) -> Result<()> {
    owner(node)?;
    let limits = crate::grants::Limits::new(&only, ttl.as_deref())?;
    let name = name
        .as_deref()
        .map(crate::discovery::validate_device_display_name)
        .transpose()?;
    name.as_deref()
        .map_or(Ok(()), |name| node.is_free(name, Some("")))?;
    let (invitation, code) = node.invite().await?;
    console
        .emit(Event::Note(
            "On the other device run leynet join and enter this one-time code:".into(),
        ))
        .await?;
    if qr {
        console
            .emit(Event::Note(code.qr_unicode()?.to_string()))
            .await?;
    }
    let presented = if link {
        code.deep_link().to_string()
    } else {
        code.expose().to_owned()
    };
    console.emit(Event::Output(presented)).await?;
    let pending = {
        let review = invitation.review();
        tokio::pin!(review);
        tokio::select! {
            pending = &mut review => pending?,
            Some(problem) = node.blocked() => {
                console.emit(Event::Note(problem)).await?;
                review.await?
            }
        }
    };
    let id = pending.enrollment().peer;
    if !yes {
        let left = pending.remaining();
        let question = format!(
            "A device entered the code. Add {}? It waits for {} seconds.",
            id.text(),
            left.as_secs()
        );
        // Dropping the approval tells the other device about both of these.
        let answer = tokio::time::timeout(left, console.confirm(question)).await;
        let answer = answer.map_err(|_| {
            Failure::from(
                "Nobody answered in time, so the device was not added. Create a new invitation.",
            )
        })?;
        if !answer? {
            return Err("The device was not added.".into());
        }
    }
    let (peer, name) = crate::grants::admit(node, pending, name, limits).await?;
    drop(invitation);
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

pub async fn join(
    home: &Home,
    stun: Option<String>,
    backup_relay: Option<String>,
    port_mapping: bool,
    protect: bool,
) -> Result<()> {
    let before = match home.exists() {
        true => Some(home.settings()?),
        false => None,
    };
    if before.as_ref().is_some_and(|s| s.meeting.is_some()) {
        return Err(
            "This device already owns a network. Choose another folder with --home or --profile."
                .into(),
        );
    }
    if std::io::stdin().is_terminal() {
        eprint!("Code: ");
    }
    let raw_code = line().await.ok_or("No code was entered.")?;
    let parsed = parse_invitation(&raw_code)?;
    let normalized = Zeroizing::new(parsed.expose().to_owned());
    let primary_endpoint = normalized.split('/').nth(1).unwrap_or_default();
    let candidate = match &before {
        None => Settings {
            format_version: 1,
            meeting: None,
            lan: false,
            stun: stun.clone(),
            backup_relay: backup_relay.clone(),
            meeting_pass: None,
            port_mapping,
            offline_hours: 24,
        },
        Some(old) => Settings {
            stun: stun.clone().or_else(|| old.stun.clone()),
            backup_relay: backup_relay.clone().or_else(|| old.backup_relay.clone()),
            port_mapping: old.port_mapping || port_mapping,
            ..old.clone()
        },
    };
    leynet_host::HostConfig {
        stun: candidate.stun.clone(),
        ..leynet_host::HostConfig::default()
    }
    .validate()
    .map_err(|_| Failure::from("Use HOST:PORT for the STUN server."))?;
    candidate.check_relays(primary_endpoint)?;
    // An earlier attempt may have left settings behind. These count now.
    let preloaded = match &before {
        None => home.create_member(stun, backup_relay, port_mapping, protect)?,
        Some(_) => {
            if protect && !home.is_protected() {
                return Err(
                    "An unencrypted key already exists in this folder. Run leynet key protect after joining."
                        .into(),
                );
            }
            home.save(&candidate)?;
            None
        }
    };
    let ready = async {
        home.settings()?.check_relays(primary_endpoint)?;
        let node = Node::open_with_identity(home, preloaded).await?;
        if node.snapshot()?.owner.is_none() {
            return Ok(node);
        }
        node.close().await;
        Err::<Node, Failure>(
            "This device already joined a network. Choose another folder with --home or --profile."
                .into(),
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
        result = pair(&node, &normalized) => match result {
            Ok(_) => {
                // The owner needs a moment to see this device too, and this one
                // needs its list to know the other devices.
                let seen = tokio::time::sleep(Duration::from_secs(1));
                let list = node.grants.wait_informed(Duration::from_secs(10));
                match tokio::join!(seen, list) {
                    ((), true) => Ok(
                        "Run leynet up to stay connected, or leynet status to look around.",
                    ),
                    ((), false) => Ok(crate::grants::UNINFORMED),
                }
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

/// How the network is doing, with everything that this program knows about it.
/// `informed` says whether the owner has told this device who may use it.
pub async fn client_health(node: &Node, informed: bool) -> Result<Health> {
    let mut health = node.health().await?;
    match node.transfers.sending() {
        Ok(list) if !list.is_empty() => {
            let n = list.len();
            health.notices.retain(|n| n.code != NoticeCode::FileWaiting);
            health.notices.push(Notice {
                code: NoticeCode::FileWaiting,
                title: "Files waiting".into(),
                detail: format!(
                    "{n} pending. Run leynet resume or keep leynet up running with the original files available."
                ),
            });
        }
        Ok(_) => {}
        Err(e) => {
            health.notices.retain(|n| n.code != NoticeCode::FileWaiting);
            health.notices.push(Notice {
                code: NoticeCode::FileWaiting,
                title: "Transfer journal damaged".into(),
                detail: e.to_string(),
            });
        }
    }
    let folders = node.syncs.lock().map_err(|_| Error::State)?.clone();
    for (name, folder) in folders {
        let mut notice = |title: String, detail: String| {
            let code = NoticeCode::SyncedFolder;
            health.notices.push(Notice {
                code,
                title,
                detail,
            });
        };
        if let Some(problem) = folder.problem {
            notice(format!("{name} is not synced"), problem);
        } else if let Some(conflict) = folder.conflict {
            let detail = match folder.conflicts {
                1 => format!(
                    "A file in {name} changed on two devices at once. The other version is {conflict}."
                ),
                n => format!(
                    "{n} files in {name} changed on two devices at once. The other versions have names such as {conflict}."
                ),
            };
            let advice = "Keep what you need, and delete or rename the rest.";
            notice("Conflicting changes".into(), format!("{detail} {advice}"));
        }
    }
    let code = NoticeCode::WaitingForOwner;
    let member = node.net.snapshot()?.owner == Some(false);
    if member && !informed && health.notices.iter().all(|n| n.code != code) {
        health.notices.push(Notice {
            code,
            title: "Waiting for the owner".into(),
            detail: crate::grants::UNINFORMED.into(),
        });
    }
    Ok(health)
}
fn notices(health: &Health) -> String {
    let line = |n: &Notice| format!("\n{}. {}\n", n.title, n.detail);
    health.notices.iter().map(line).collect()
}

async fn status(node: &Node) -> Result<String> {
    let informed = node.grants.knows_soon(&node.net).await;
    let health = client_health(node, informed).await?;
    let snapshot = node.report()?;
    let role = match snapshot.owner {
        None => return Ok(notices(&health)),
        // It was in one, but not any more.
        _ if health.state == HealthState::NotJoined => {
            return Ok(format!("{}\n{}", health.summary, notices(&health)));
        }
        Some(true) => "owns",
        Some(false) => "joined",
    };
    let this = match node.net.snapshot()?.owner {
        // It only gets its ID in this network with the first invitation.
        None => "This device".into(),
        Some(_) => match node.grants.own_name(&snapshot.id) {
            Some(name) => format!("This device is {name} ({}) and", snapshot.id),
            None => format!("This device is {} and", snapshot.id),
        },
    };
    let mut text = format!(
        "{}\n{this} {role} the network at {}.\n{}",
        health.summary,
        snapshot
            .meeting
            .as_deref()
            .unwrap_or("an unknown meeting point"),
        notices(&health)
    );
    for (name, folder) in node.syncs.lock().map_err(|_| Error::State)?.iter() {
        if folder.problem.is_some() {
            continue;
        }
        let files = if folder.files == 1 { "file" } else { "files" };
        text.push_str(&format!(
            "\nSyncing {name} ({}), {} {files}.",
            folder.folder, folder.files
        ));
        for LeftOut {
            why,
            count,
            example,
        } in &folder.left_out
        {
            let more = match count {
                1 => String::new(),
                _ => format!(" and {} more", count - 1),
            };
            text.push_str(&format!("\n  Not synced: {example}{more} ({why})."));
        }
        text.push('\n');
    }
    if node.devices()?.is_empty() {
        return Ok(text);
    }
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

/// A rejected file does not block the rest of the batch.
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
                        out.emit(Event::Note(format!(
                            "\r{} was not sent: {e}",
                            entry.display_name()
                        )))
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
                "Some files were not sent. Run leynet transfers to see which can be resumed or cancelled.",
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
    let names: std::collections::BTreeMap<_, _> = node
        .devices()?
        .into_iter()
        .map(|d| (d.id, d.name))
        .collect();
    let mut text = format!("{:<17}{:<12}{:<24}FILE", "ID", "SIZE", "DEVICE");
    for s in sending {
        let name = names.get(&s.peer).unwrap_or(&s.device);
        text.push_str(&format!(
            "\n{:<17}{:<12}{:<24}{}",
            s.short(),
            size(s.size),
            format!("to {name}"),
            s.path.display()
        ));
    }
    for r in incoming {
        let from = format!("from {}", names.get(r.peer()).map_or(r.peer(), |n| n));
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

/// Show or change the backup relay. It is saved only if the network of this
/// device can use it.
pub async fn relay(home: &Home, host: Option<String>, none: bool) -> Result<()> {
    if host.is_none() && !none {
        println!(
            "{}",
            match home.settings()?.backup_relay {
                Some(host) => format!("The backup relay is {host}."),
                None => "There is no backup relay.".into(),
            }
        );
        return Ok(());
    }
    config_set(home, None, None, false, None, host, none, None).await?;
    println!("Use the same backup relay on every device in this network.");
    Ok(())
}

/// The meeting point of the network here. Only its owner has it in the
/// settings. The others know it from the network itself.
async fn meeting_point(home: &Home, settings: &Settings) -> Result<Option<String>> {
    if settings.meeting.is_some() {
        return Ok(settings.meeting.clone());
    }
    if let Some(status) = crate::serve::status_json(home).await? {
        return Ok(status["meeting"].as_str().map(str::to_owned));
    }
    let node = Node::open_configured(home, settings.clone(), None).await?;
    let snapshot = node.snapshot();
    node.close().await;
    Ok(snapshot?.meeting)
}

/// How long the pass for the meeting point is still valid, in words. Fails with the same
/// if it is over.
fn pass_lasts(pass: &MeetingPass) -> std::result::Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_secs());
    match pass.until().saturating_sub(now) {
        0 => Err("is over".into()),
        left if left < 2 * 86_400 => Ok(format!("is valid for {} more hours", left / 3600)),
        left => Ok(format!("is valid for {} more days", left / 86_400)),
    }
}

pub fn config_show(home: &Home, json: bool) -> Result<()> {
    let settings = home.settings()?;
    let key_protection = home.key_state().unwrap_or("unknown");
    let role = if settings.meeting.is_some() {
        "owner"
    } else {
        "member"
    };
    if json {
        let out = serde_json::json!({
            "role": role,
            "meeting": settings.meeting,
            "lan": settings.lan,
            "stun": settings.stun,
            "backup_relay": settings.backup_relay,
            "meeting_pass_until": settings.meeting_pass.as_ref().map(MeetingPass::until),
            "port_mapping": settings.port_mapping,
            "offline_hours": settings.offline_hours,
            "key_protection": key_protection,
            "path": home.path().display().to_string(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("role:           {role}");
    println!(
        "meeting:        {}",
        settings.meeting.as_deref().unwrap_or("-")
    );
    println!("lan:            {}", settings.lan);
    println!(
        "stun:           {}",
        settings.stun.as_deref().unwrap_or("default")
    );
    println!(
        "backup_relay:   {}",
        settings.backup_relay.as_deref().unwrap_or("none")
    );
    let pass = settings.meeting_pass.as_ref().map(pass_lasts);
    println!(
        "meeting_pass:   {}",
        pass.map_or("none".into(), |lasts| lasts.unwrap_or_else(|over| over))
    );
    println!(
        "port_mapping:   {}",
        if settings.port_mapping { "on" } else { "off" }
    );
    println!("offline_hours:  {}", settings.offline_hours);
    println!("key_protection: {key_protection}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn config_set(
    home: &Home,
    port_map: Option<bool>,
    stun: Option<String>,
    no_stun: bool,
    offline_hours: Option<u64>,
    backup_relay: Option<String>,
    no_backup_relay: bool,
    // `Some(None)` forgets the pass.
    meeting_pass: Option<Option<MeetingPass>>,
) -> Result<()> {
    if port_map.is_none()
        && stun.is_none()
        && !no_stun
        && offline_hours.is_none()
        && backup_relay.is_none()
        && !no_backup_relay
        && meeting_pass.is_none()
    {
        return Err(
            "Specify at least one setting to change (e.g. --port-map true, --stun HOST:PORT, --no-stun, --offline-hours N, --backup-relay HOST, --meeting-pass FILE)."
                .into(),
        );
    }
    let before = home.settings_for_update(offline_hours)?;
    let mut next = before.clone();
    if let Some(enabled) = port_map {
        next.port_mapping = enabled;
    }
    if no_stun {
        next.stun = Some(String::new());
    } else if let Some(server) = stun {
        next.stun = Some(server);
    }
    if let Some(hours) = offline_hours {
        if hours > crate::home::MAX_OFFLINE_HOURS {
            return Err(Failure::Message(format!(
                "offline_hours must be at most {}.",
                crate::home::MAX_OFFLINE_HOURS
            )));
        }
        next.offline_hours = hours;
    }
    if no_backup_relay {
        next.backup_relay = None;
    } else if let Some(relay_host) = backup_relay {
        next.backup_relay = Some(relay_host);
    }
    if let Some(pass) = meeting_pass {
        next.meeting_pass = pass;
    }

    let host_cfg = leynet_host::HostConfig {
        stun: next.stun.clone(),
        relay_fallback: next.backup_relay.clone(),
        port_mapping: next.port_mapping,
        ..leynet_host::HostConfig::default()
    };
    host_cfg
        .validate()
        .map_err(|_| Failure::from("Invalid STUN or network configuration setting."))?;
    if next.backup_relay.is_some()
        && next.backup_relay != before.backup_relay
        && let Some(primary) = meeting_point(home, &before).await?
    {
        next.check_relays(&primary)?;
    }

    home.save(&next)?;
    if crate::serve::is_running(home).await {
        println!("Saved settings. Restart leynet up for the new settings to take effect.");
    } else {
        println!("Saved settings.");
    }
    Ok(())
}

fn others_ok(joined: bool, online: usize, devices: usize) -> bool {
    joined && (devices == 0 || online > 0)
}
fn others(joined: bool, online: usize, devices: usize) -> String {
    match devices {
        _ if !joined => "This device is not in a network.".into(),
        0 => "This network has no other devices yet.".into(),
        _ => format!("{online} of {devices} other devices are connected."),
    }
}

#[derive(Serialize)]
struct DoctorCheck {
    ok: bool,
    name: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<meeting::Probe>,
}

#[derive(Clone, Copy)]
enum LocalPass {
    Missing,
    PeerCanSupply,
    Expired,
    Current,
}

struct DoctorReport {
    json: bool,
    checks: Vec<DoctorCheck>,
    notes: Vec<String>,
}

impl DoctorReport {
    fn check(&mut self, name: &'static str, ok: bool, detail: String) {
        self.record(DoctorCheck {
            ok,
            name,
            detail,
            outcome: None,
        });
    }

    fn record(&mut self, check: DoctorCheck) {
        if !self.json {
            let status = match (check.ok, check.outcome) {
                (true, Some(meeting::Probe::PassRequired)) => "note",
                (true, _) => "ok  ",
                (false, _) => "FAIL",
            };
            println!("{status}  {}", check.detail);
        }
        self.checks.push(check);
    }

    fn note(&mut self, text: String) {
        if !self.json {
            println!("note  {text}");
        }
        self.notes.push(text);
    }

    fn notice(&mut self, refusal: bool, title: &str, detail: &str) {
        let text = format!("{title}. {detail}");
        if refusal {
            self.check("meeting_access", false, text);
        } else {
            self.note(text);
        }
    }

    fn endpoint(
        &mut self,
        name: &'static str,
        service: &str,
        endpoint: &str,
        outcome: meeting::Probe,
        pass: LocalPass,
    ) {
        use meeting::Probe;
        // The probe never transmits a credential. A policy reply proves reachability
        // even when this profile could not start an invitation.
        let mut ok = outcome == Probe::Ready;
        let detail = match outcome {
            Probe::Ready => format!("The {service} {endpoint} confirmed a LeyNet registration."),
            Probe::PassRequired => {
                let reason = match pass {
                    LocalPass::Missing => {
                        "This owner has no pass. Set one with `leynet config set --meeting-pass FILE`."
                    }
                    LocalPass::PeerCanSupply => {
                        ok = true;
                        "This member relies on the other device's pass. Access was not checked."
                    }
                    LocalPass::Expired => {
                        "The saved pass has expired. Replace it with `leynet config set --meeting-pass FILE`."
                    }
                    LocalPass::Current if !meeting::can_send_pass(endpoint) => {
                        "This address cannot receive a pass. Use a TLS hostname."
                    }
                    LocalPass::Current => {
                        ok = true;
                        "The diagnostic confirmed the policy without checking access."
                    }
                };
                format!("The {service} {endpoint} requires a meeting pass. {reason}")
            }
            Probe::Busy => format!(
                "The {service} {endpoint} is temporarily unavailable. Retry or check its capacity and proxy."
            ),
            Probe::InvalidEndpoint => {
                format!("The {service} address is invalid. Check the configured endpoint.")
            }
            Probe::Unreachable => format!(
                "Could not connect to the {service} {endpoint}. Check its address, DNS, firewall, and listener."
            ),
            Probe::TlsFailed => format!(
                "TLS failed for the {service} {endpoint}. Check its hostname and certificate chain."
            ),
            Probe::UpgradeRejected => format!(
                "The {service} {endpoint} did not accept the /v1/meet WebSocket upgrade. Check the endpoint or proxy route."
            ),
            Probe::RegistrationClosed => format!(
                "The {service} {endpoint} accepted the WebSocket but closed before confirming registration. Check pending invitations and offer limits, or retry if the connection was interrupted."
            ),
            Probe::InvalidReply => format!(
                "The {service} {endpoint} gave no valid LeyNet registration reply. Check the meeting server and its limits."
            ),
            Probe::TimedOut => format!(
                "The {service} {endpoint} did not complete a LeyNet registration within 5 seconds. Check connectivity and server load."
            ),
        };
        self.record(DoctorCheck {
            ok,
            name,
            detail,
            outcome: Some(outcome),
        });
    }

    fn directory(&mut self, available: bool) {
        let detail = if available {
            "The list of devices is available."
        } else {
            "The list of devices is unavailable. Check this device's connection to the owner."
        };
        self.check("directory", available, detail.into());
    }

    fn restart(&mut self, readiness: Option<RestartReadiness>) {
        let (ok, detail) = match readiness {
            Some(RestartReadiness::Saved) => {
                (true, "A current list of devices is saved for restart.")
            }
            Some(RestartReadiness::NotApplicable) => (
                true,
                "This setup does not require a saved list of devices for restart.",
            ),
            Some(RestartReadiness::Failing) => (
                false,
                "Saving the list of devices failed. Check that the LeyNet folder is writable and has free space.",
            ),
            Some(RestartReadiness::Pending) => (
                false,
                "A current list of devices is still being saved. Keep this device connected to the owner.",
            ),
            Some(RestartReadiness::Unsupported) => (
                false,
                "This device cannot save the list of devices. Make sure it can reach the owner after restart.",
            ),
            None => (
                false,
                "Restart readiness is unknown. Check the running LeyNet service.",
            ),
        };
        self.check("restart_readiness", ok, detail.into());
    }
}

const DOCTOR_PROBE_LIMIT: Duration = Duration::from_secs(5);

async fn probe_endpoint(endpoint: Option<&str>) -> Option<(&str, meeting::Probe)> {
    let endpoint = endpoint?;
    Some((endpoint, meeting::probe(endpoint, DOCTOR_PROBE_LIMIT).await))
}

pub async fn doctor(home: Result<Home>, json: bool) -> Result<()> {
    let mut report = DoctorReport {
        json,
        checks: Vec::new(),
        notes: Vec::new(),
    };

    match home {
        Err(error) => report.check("profile", false, error.to_string()),
        Ok(home) => {
            if let Err(error) = inspect_profile(&home, &mut report).await {
                report.check("inspection", false, error.to_string());
            }
        }
    }
    let failed = report.checks.iter().any(|check| !check.ok);
    if json {
        let mut probes = report
            .checks
            .iter()
            .filter_map(|check| check.outcome)
            .peekable();
        let verified = probes
            .peek()
            .is_some()
            .then(|| probes.all(|p| p == meeting::Probe::Ready));
        let payload = serde_json::json!({
            "registration_verified": verified,
            "ok": !failed,
            "checks": report.checks,
            "notes": report.notes,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    }
    if failed {
        return Err("Something above needs attention.".into());
    }
    Ok(())
}

async fn inspect_profile(home: &Home, report: &mut DoctorReport) -> Result<()> {
    let settings = match home.settings() {
        Ok(settings) => settings,
        Err(error) => {
            report.check("settings", false, error.to_string());
            return Ok(());
        }
    };
    let status = serve::status_json(home).await;
    let absent = matches!(status, Ok(None));
    let running = match status {
        Ok(snapshot) => snapshot,
        Err(error) => {
            report.check("daemon", false, error.to_string());
            None
        }
    };
    if !absent && home.is_protected() {
        match home.check().and_then(|()| home.key_state()) {
            Ok(state) => report.check(
                "identity",
                true,
                format!(
                    "The {state} key in {} is private and encrypted.",
                    home.path().display()
                ),
            ),
            Err(e) => report.check("identity", false, e.to_string()),
        }
    } else {
        match home.identity() {
            Ok(loaded) => {
                let kind = if loaded.wrapped {
                    "encrypted key"
                } else {
                    "key"
                };
                report.check(
                    "identity",
                    true,
                    format!("The {kind} in {} is private.", home.path().display()),
                );
            }
            Err(e) => report.check("identity", false, e.to_string()),
        }
    }
    match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(_) => report.check("udp", true, "A local UDP socket can bind for direct paths.".into()),
        Err(error) => report.check(
            "udp",
            false,
            format!("Could not bind a local UDP socket for direct paths ({error}). Check local networking and socket limits."),
        ),
    }
    if settings.port_mapping {
        let probe = leynet_host::host::portmap::probe_gateway(Duration::from_millis(900)).await;
        let detail = match (probe.gateway, probe.protocol, probe.external) {
            (Some(gw), Some(proto), Some(ext)) => format!(
                "LAN gateway {gw} supports {proto} (verified external mapping {ext}; test lease released)."
            ),
            (Some(gw), _, _) => format!(
                "LAN gateway port mapping is enabled (gateway {gw} did not advertise PCP, NAT-PMP, or UPnP-IGD)."
            ),
            (None, _, _) => {
                "LAN gateway port mapping is enabled (no private LAN IPv4 gateway detected on this interface)."
                    .into()
            }
        };
        report.check("port_mapping", true, detail);
    } else {
        report.note("LAN gateway port mapping is off. Enable with `leynet config set --port-map true` if behind strict NAT.".into());
    }
    let store = crate::grants::GrantStore::open(home);
    match &store {
        Ok(store) if settings.meeting.is_some() => match store.list() {
            Ok(list) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let expired = list
                    .iter()
                    .filter(|g| g.expires_at.is_some_and(|exp| now >= exp))
                    .count();
                report.check(
                    "grants",
                    expired == 0,
                    if expired > 0 {
                        format!(
                            "{} guest grant(s) active; {expired} expired grant(s) awaiting revocation (run leynet up or leynet grants).",
                            list.len() - expired
                        )
                    } else {
                        format!("{} active guest grant(s).", list.len())
                    },
                );
            }
            Err(e) => report.check("grants", false, e.to_string()),
        },
        // A member gets them from the owner, which can still happen below.
        Ok(_) => {}
        Err(e) => report.check("grants", false, e.to_string()),
    }
    match crate::transfers::Transfers::open(home) {
        Ok(transfers) => match transfers.damage() {
            Some(msg) => report.check("transfers", false, msg),
            None => report.check("transfers", true, "Transfer journal is intact.".into()),
        },
        Err(e) => report.check("transfers", false, e.to_string()),
    }
    match crate::service::installed_path(home) {
        Some(path) => report.note(format!(
            "User background service is installed at {}.",
            path.display()
        )),
        None => report.note("No user background service installed. Use `leynet service install` to keep leynet up running.".into()),
    }

    let mut meeting = settings.meeting.clone();
    // Whatever else is wrong, a device without a network has nobody to ask.
    let mut joined = true;
    if let Some(snapshot) = running {
        report.check("daemon", true, "leynet up is running.".into());
        meeting = meeting.or_else(|| snapshot["meeting"].as_str().map(str::to_owned));
        let devices = snapshot["peers"].as_array().map_or(0, Vec::len);
        let online = snapshot["peers"].as_array().map_or(0, |list| {
            list.iter().filter(|p| p["online"] == true).count()
        });
        let health = &snapshot["health"];
        let state = health["state"].as_str();
        joined = matches!(
            state,
            Some("ready" | "working_offline" | "waiting_for_owner" | "paused")
        );
        report.check(
            "peers",
            others_ok(joined, online, devices),
            others(joined, online, devices),
        );
        report.directory(matches!(state, Some("ready" | "working_offline")));
        let restart = match health["offline"]["restart"].as_str() {
            Some("saved") => Some(RestartReadiness::Saved),
            Some("not_applicable") => Some(RestartReadiness::NotApplicable),
            Some("pending") => Some(RestartReadiness::Pending),
            Some("unsupported") => Some(RestartReadiness::Unsupported),
            Some("failing") => Some(RestartReadiness::Failing),
            _ => None,
        };
        report.restart(restart);
        if let Some(list) = health["notices"].as_array() {
            for item in list {
                if let (Some(title), Some(detail)) =
                    (item["title"].as_str(), item["detail"].as_str())
                {
                    report.notice(item["code"] == "meeting_refused", title, detail);
                }
            }
        }
    } else if absent {
        match Node::open(home).await {
            Ok(node) => {
                let _ = node.settle(Duration::from_secs(8)).await;
                let snapshot = node.snapshot()?;
                meeting = meeting.or(snapshot.meeting);
                let informed = node.grants.knows_soon(&node.net).await;
                let health = client_health(&node, informed).await?;
                let devices = node.devices()?;
                let online = devices.iter().filter(|d| d.online).count();
                joined = health.state != HealthState::NotJoined;
                report.check(
                    "peers",
                    others_ok(joined, online, devices.len()),
                    others(joined, online, devices.len()),
                );
                if let Some(address) = node.hosts() {
                    let problem = node.blocked().await;
                    let answer = format!("This device answers at {address}.");
                    report.check("lan_station", problem.is_none(), problem.unwrap_or(answer));
                }
                report.directory(matches!(
                    health.state,
                    HealthState::Ready | HealthState::WorkingOffline
                ));
                report.restart(Some(health.offline.restart));
                for item in &health.notices {
                    report.notice(
                        item.code == NoticeCode::MeetingRefused,
                        &item.title,
                        &item.detail,
                    );
                }
                let _ = crate::grants::before_leaving(&node).await;
                node.close().await;
            }
            Err(e) => report.check("node", false, e.to_string()),
        }
    }
    if settings.meeting.is_none()
        && joined
        && let Ok(store) = &store
    {
        match store.synced_list() {
            Ok(Some(limits)) => report.check(
                "grants",
                true,
                format!(
                    "The owner has told this device who may use it, with limits for {} guest(s).",
                    limits.len()
                ),
            ),
            Ok(None) => report.check("grants", false, crate::grants::UNINFORMED.into()),
            Err(e) => report.check("grants", false, e.to_string()),
        }
    }
    let (primary, backup) = tokio::join!(
        probe_endpoint(meeting.as_deref().filter(|_| !settings.lan)),
        probe_endpoint(settings.backup_relay.as_deref()),
    );
    let lasts = settings.meeting_pass.as_ref().map(pass_lasts);
    // Inviting requires the owner's own pass. Already enrolled members
    // may use an authenticated data session paid for by their peer.
    let current = match &lasts {
        None if settings.meeting.is_none() => LocalPass::PeerCanSupply,
        None => LocalPass::Missing,
        Some(Ok(_)) => LocalPass::Current,
        Some(Err(_)) => LocalPass::Expired,
    };
    if let Some((endpoint, outcome)) = primary {
        report.endpoint("meeting", "meeting point", endpoint, outcome, current);
    }
    if let Some(lasts) = lasts {
        report.check(
            "meeting_pass",
            lasts.is_ok(),
            format!(
                "The pass for the meeting point {}.",
                lasts.unwrap_or_else(|over| over)
            ),
        );
    }
    if let Some((endpoint, outcome)) = backup {
        report.endpoint("backup_relay", "backup relay", endpoint, outcome, current);
    }
    Ok(())
}

/// Remove this device's local network state and key after confirming no
/// active `leynet up` or other command owns the store.
pub async fn leave(home: &Home, yes: bool) -> Result<()> {
    let settings = home.settings()?;
    home.check()?;
    if serve::is_running(home).await {
        return Err("Stop leynet up before leaving this network.".into());
    }
    // Verify exclusive access before removing files.
    let lock = FileStorage::open(home.network()).map_err(|e| match e {
        Error::State => {
            Failure::from("Another leynet command is using this network. Wait for it or stop it.")
        }
        other => other.into(),
    })?;
    let role = if settings.meeting.is_some() {
        "Delete this owner's key and network from this device? Other devices will lose their owner."
    } else {
        "Remove this device's key and network state from this device?"
    };
    if !yes {
        show(&Event::Confirm(role.into()));
        if !answer().await {
            return Err("Nothing changed.".into());
        }
    }
    drop(lock);
    home.remove_network()?;
    eprintln!(
        "Removed local network state from {}.",
        home.path().display()
    );
    Ok(())
}

/// Encrypt an existing plaintext `identity.key` into `identity.enc`.
pub async fn protect_key(home: &Home) -> Result<()> {
    let _ = home.settings()?;
    home.check()?;
    if serve::is_running(home).await {
        return Err("Stop leynet up before encrypting this device's key.".into());
    }
    let lock = FileStorage::open(home.network()).map_err(|e| match e {
        Error::State => {
            Failure::from("Another leynet command is using this network. Wait for it or stop it.")
        }
        other => other.into(),
    })?;
    home.protect_key()?;
    drop(lock);
    println!(
        "Encrypted device key in {} (identity.enc). Set LEYNET_KEY_PASSPHRASE or enter the passphrase when starting leynet.",
        home.path().display()
    );
    Ok(())
}

/// Re-encrypt `identity.enc` with a new passphrase while preserving device identity.
pub async fn rotate_key(home: &Home) -> Result<()> {
    let _ = home.settings()?;
    home.check()?;
    if serve::is_running(home).await {
        return Err("Stop leynet up before rotating this device's key passphrase.".into());
    }
    let lock = FileStorage::open(home.network()).map_err(|e| match e {
        Error::State => {
            Failure::from("Another leynet command is using this network. Wait for it or stop it.")
        }
        other => other.into(),
    })?;
    home.rotate_key()?;
    drop(lock);
    println!(
        "Rotated passphrase for encrypted device key in {} (identity.enc).",
        home.path().display()
    );
    Ok(())
}

/// Show how this device's identity key is protected at rest.
pub fn key_status(home: &Home) -> Result<()> {
    home.check()?;
    let _ = home.settings()?;
    let state = home.key_state()?;
    if state == "wrapped" {
        println!(
            "Key protection: wrapped (encrypted at rest in {}).",
            home.path().join("identity.enc").display()
        );
    } else {
        println!(
            "Key protection: software (unencrypted in {}). Run `leynet key protect` to encrypt it.",
            home.path().join("identity.key").display()
        );
    }
    Ok(())
}

/// List configured profiles under the base LeyNet folder.
pub async fn profiles(base: &std::path::Path, json: bool) -> Result<()> {
    #[derive(Serialize)]
    struct Row {
        profile: String,
        role: &'static str,
        key_protection: String,
        running: bool,
        meeting: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        settings_error: Option<String>,
        path: String,
    }
    let list = Home::list_profiles(base)?;
    let mut rows = Vec::with_capacity(list.len());
    for (name, profile_home) in list {
        let (role, meeting, settings_error) = match profile_home.settings() {
            Ok(settings) => match settings.meeting {
                Some(meeting) => ("owner", Some(meeting), None),
                None => ("member", None, None),
            },
            Err(error) => ("unknown", None, Some(error.to_string())),
        };
        let key_protection = profile_home.key_state().unwrap_or("unknown").to_owned();
        let running = serve::is_running(&profile_home).await;
        rows.push(Row {
            profile: name,
            role,
            key_protection,
            running,
            meeting,
            settings_error,
            path: profile_home.path().display().to_string(),
        });
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if rows.is_empty() {
        println!(
            "No profiles configured in {}. Run `leynet create` or `leynet join`.",
            base.display()
        );
        return Ok(());
    }
    println!(
        "{:<18}{:<10}{:<12}{:<10}MEETING",
        "PROFILE", "ROLE", "KEY", "RUNNING"
    );
    for row in rows {
        println!(
            "{:<18}{:<10}{:<12}{:<10}{}",
            row.profile,
            row.role,
            row.key_protection,
            if row.running { "yes" } else { "no" },
            row.meeting
                .as_deref()
                .or(row.settings_error.as_deref())
                .unwrap_or("-")
        );
    }
    Ok(())
}
