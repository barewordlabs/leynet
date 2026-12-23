//! Composable cross-machine authenticated pipes (`leynet pipe`).

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::time::Duration;

use leynet_host::{Error, Peer, mesh::Status};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::home::Home;
use crate::node::Node;
use crate::{Failure, Result, tunnel};

/// Maximum JSON payload for pipe control RPC messages.
const MAX_PIPE_MSG: usize = 512;
/// How long to wait for `--allow` or member directory resolution.
const DIRECTORY_WAIT: Duration = Duration::from_secs(15);
/// How long an initiator retries opening the remote pipe service.
const CONNECT_WAIT: Duration = Duration::from_secs(20);
/// Per-attempt timeout for the `PipeOpen` RPC call.
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct PipeOpen {
    stream: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
enum PipeReply {
    Ready {},
    Refused { reason: String },
}

fn valid_pipe_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn pipe_service_name(peer_id: &str, name: &str) -> String {
    format!("leynet.pipe.v1.{peer_id}.{name}")
}

fn pipe_channel_name(name: &str) -> String {
    format!("leynet.pipe.{name}")
}

fn sanitize_reason(reason: &str) -> String {
    let clean: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    if clean.is_empty() {
        "The remote device refused the pipe.".into()
    } else {
        clean
    }
}

fn decode_open(body: &[u8]) -> std::result::Result<PipeOpen, String> {
    if body.len() > MAX_PIPE_MSG {
        return Err("Pipe request exceeds size limit.".into());
    }
    let open: PipeOpen =
        serde_json::from_slice(body).map_err(|_| "Malformed pipe request.".to_owned())?;
    if open.stream == 0 {
        return Err("Pipe stream ID must be nonzero.".into());
    }
    Ok(open)
}

fn decode_reply(body: &[u8]) -> Result<PipeReply> {
    if body.len() > MAX_PIPE_MSG {
        return Err(Error::Packet.into());
    }
    Ok(serde_json::from_slice(body)?)
}

fn random_stream_id() -> Result<u32> {
    let mut id = [0u8; 4];
    getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
    Ok(u32::from_be_bytes(id) | 1)
}

async fn stopped() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn find_with_wait(node: &Node, wanted: &str, limit: Duration) -> Result<(Peer, Status)> {
    let end = Instant::now() + limit;
    loop {
        match node.find(wanted) {
            Ok(found) => return Ok(found),
            Err(e) => {
                // The owner already holds the authoritative roster locally.
                let is_owner = node.snapshot().ok().and_then(|s| s.owner) == Some(true);
                if is_owner || Instant::now() >= end {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn send_reply(request: leynet_host::Request, reply: &PipeReply) -> Result<()> {
    let data = serde_json::to_vec(reply)?;
    request.respond(data).await?;
    Ok(())
}

async fn bridge_stdio(peer: Peer, name: &str, stream: u32) -> Result<()> {
    const IO_BUF: usize = 32 << 10;
    const DUPLEX_CAP: usize = 64 << 10;

    let (mut stdin_tx, stdin_rx) = tokio::io::duplex(DUPLEX_CAP);
    let (stdout_tx, mut stdout_rx) = tokio::io::duplex(DUPLEX_CAP);
    let handle = tokio::runtime::Handle::current();

    // Use a detached OS thread for blocking stdin reads so an idle stdin on
    // Ctrl-C or early peer close never stalls process teardown.
    let in_handle = handle.clone();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; IO_BUF];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = in_handle.block_on(stdin_tx.shutdown());
                    break;
                }
                Ok(n) => {
                    if in_handle.block_on(stdin_tx.write_all(&buf[..n])).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let out_handle = handle;
    let stdout_task = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut stdout = std::io::stdout().lock();
        let mut buf = vec![0u8; IO_BUF];
        loop {
            let n = out_handle.block_on(stdout_rx.read(&mut buf))?;
            if n == 0 {
                stdout.flush()?;
                return Ok(());
            }
            stdout.write_all(&buf[..n])?;
            stdout.flush()?;
        }
    });

    let channel = pipe_channel_name(name);
    let io_result = tunnel::run_io(peer, &channel, stream, stdin_rx, stdout_tx).await;
    // `stdout_tx` is dropped when `run_io` returns, signaling EOF to `stdout_task`
    // once all buffered bytes have been written and flushed to stdout.
    let flush_result = stdout_task.await.map_err(|_| Error::State)?;
    io_result?;
    flush_result?;
    Ok(())
}

async fn run_listener(node: &Node, name: &str, allow: &[String]) -> Result<()> {
    let mut allowed = BTreeSet::new();
    for device in allow {
        let end = Instant::now() + DIRECTORY_WAIT;
        let peer = loop {
            match node.find(device) {
                Ok((peer, _)) => break peer,
                Err(e) if Instant::now() >= end => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        allowed.insert(peer.id());
    }

    let own = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break snapshot.id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let _ = node.grants.sweep_expired(&node.net).await;
    let _ = crate::grants::sync_once(node).await;
    let service_name = pipe_service_name(&own, name);
    let services = node.net.serve(&service_name);
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };
    let capability = format!("pipe:{name}");

    eprintln!("Listening for pipe '{name}' as {own}...");

    let (first_request, peer, stream) = loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let peer = request.peer().clone();
        if !allowed.is_empty() && !allowed.contains(&peer.id()) {
            let _ = send_reply(
                request,
                &PipeReply::Refused {
                    reason: "That device is not allowed to use this pipe.".into(),
                },
            )
            .await;
            continue;
        }
        if let Err(err) = node.grants.check(peer.id(), &capability) {
            let _ = send_reply(
                request,
                &PipeReply::Refused {
                    reason: err.to_string(),
                },
            )
            .await;
            continue;
        }
        match decode_open(&request.body) {
            Ok(open) => break (request, peer, open.stream),
            Err(reason) => {
                let _ = send_reply(request, &PipeReply::Refused { reason }).await;
            }
        }
    };

    // Reply concurrently with opening the data stream and keep answering
    // idempotent retries of the same `(peer, stream)` while active. This
    // avoids deadlocking if the initiator drops the RPC client before the
    // server sees the END ack, or retries `PipeOpen` after a path switch.
    let active_peer = peer.id();
    let responder = tokio::spawn(async move {
        let _ = send_reply(first_request, &PipeReply::Ready {}).await;
        loop {
            let Ok(request) = services.accept().await else {
                break;
            };
            let retry_same = request.peer().id() == active_peer
                && decode_open(&request.body).is_ok_and(|open| open.stream == stream);
            let reply = if retry_same {
                PipeReply::Ready {}
            } else {
                PipeReply::Refused {
                    reason: "This pipe is already in use.".into(),
                }
            };
            let _ = send_reply(request, &reply).await;
        }
    });

    let result = bridge_stdio(peer, name, stream).await;
    responder.abort();
    let _ = responder.await;
    result
}

async fn request_open(
    node: &Node,
    peer: &Peer,
    status: &Status,
    name: &str,
    stream: u32,
) -> Result<()> {
    let service_name = pipe_service_name(&status.id, name);
    let payload = serde_json::to_vec(&PipeOpen { stream })?;
    let end = Instant::now() + CONNECT_WAIT;

    loop {
        node.online(peer, &status.name).await?;
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::Message(format!(
                "{} is not listening for pipe '{name}'.",
                status.name
            )));
        }

        let attempt = async {
            let client = tokio::time::timeout_at(end, peer.service_client(&service_name))
                .await
                .map_err(|_| Failure::Network(Error::ServiceUnavailable))??;
            let call_timeout = remaining.min(RPC_TIMEOUT);
            let mut responses = client.call(&payload, call_timeout).await?;
            let data = responses.next().await?.ok_or(Error::Packet)?;
            while responses.next().await?.is_some() {}
            drop(responses);
            drop(client);
            decode_reply(&data)
        };

        match attempt.await {
            Ok(PipeReply::Ready {}) => return Ok(()),
            Ok(PipeReply::Refused { reason }) => {
                return Err(Failure::Message(sanitize_reason(&reason)));
            }
            Err(e) if e.passing() && Instant::now() < end => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(Failure::Network(Error::ServiceUnavailable | Error::Unavailable)) => {
                return Err(Failure::Message(format!(
                    "{} is not listening for pipe '{name}'.",
                    status.name
                )));
            }
            Err(e) => return Err(e),
        }
    }
}

async fn run_initiator(node: &Node, wanted: &str, name: &str) -> Result<()> {
    let (peer, status) = find_with_wait(node, wanted, DIRECTORY_WAIT).await?;
    node.online(&peer, &status.name).await?;
    let stream = random_stream_id()?;
    request_open(node, &peer, &status, name, stream).await?;
    bridge_stdio(peer, name, stream).await
}

pub async fn run(
    home: &Home,
    peer: Option<String>,
    name: String,
    listen: bool,
    allow: Vec<String>,
) -> Result<()> {
    if !valid_pipe_name(&name) {
        return Err("Invalid pipe name: use 1 to 32 lowercase letters, digits, or '-'.".into());
    }
    if listen && peer.is_some() {
        return Err("Cannot specify a device when using --listen.".into());
    }
    if !listen && !allow.is_empty() {
        return Err("--allow can only be used with --listen.".into());
    }

    let target_peer = if listen {
        None
    } else {
        match peer {
            Some(p) if !p.is_empty() => Some(p),
            _ => return Err("Specify a device name or ID, or pass --listen.".into()),
        }
    };

    let node = Node::open(home).await?;
    let result = tokio::select! {
        result = async {
            if listen {
                run_listener(&node, &name, &allow).await
            } else if let Some(wanted) = target_peer.as_deref() {
                run_initiator(&node, wanted, &name).await
            } else {
                Err("Specify a device name or ID, or pass --listen.".into())
            }
        } => result,
        () = stopped() => Err("Stopped.".into()),
    };
    node.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pipe_name_checks_length_and_charset() {
        assert!(valid_pipe_name("default"));
        assert!(valid_pipe_name("a"));
        assert!(valid_pipe_name("backup-2026"));
        assert!(valid_pipe_name(&"a".repeat(32)));

        assert!(!valid_pipe_name(""));
        assert!(!valid_pipe_name(&"a".repeat(33)));
        assert!(!valid_pipe_name("Backup"));
        assert!(!valid_pipe_name("my_pipe"));
        assert!(!valid_pipe_name("a.b"));
        assert!(!valid_pipe_name("a/b"));
        assert!(!valid_pipe_name("a b"));
        assert!(!valid_pipe_name("a\0b"));
    }

    #[test]
    fn service_and_channel_names_match_protocol() {
        assert_eq!(
            pipe_service_name("0123456789abcdef", "backup"),
            "leynet.pipe.v1.0123456789abcdef.backup"
        );
        assert_eq!(pipe_channel_name("backup"), "leynet.pipe.backup");
    }

    #[test]
    fn decode_open_enforces_bounds_and_nonzero_stream() {
        let ok = serde_json::to_vec(&PipeOpen { stream: 7 }).unwrap();
        assert_eq!(decode_open(&ok), Ok(PipeOpen { stream: 7 }));

        let zero = serde_json::to_vec(&PipeOpen { stream: 0 }).unwrap();
        assert!(decode_open(&zero).is_err());

        let unknown = br#"{"stream":7,"extra":true}"#;
        assert!(decode_open(unknown).is_err());

        let oversized = vec![b' '; MAX_PIPE_MSG + 1];
        assert!(decode_open(&oversized).is_err());

        assert!(decode_open(b"not json").is_err());
    }

    #[test]
    fn decode_reply_enforces_bounds_and_sanitizes_reason() {
        let ready = serde_json::to_vec(&PipeReply::Ready {}).unwrap();
        assert_eq!(decode_reply(&ready).unwrap(), PipeReply::Ready {});

        let refused = serde_json::to_vec(&PipeReply::Refused {
            reason: "denied".into(),
        })
        .unwrap();
        assert_eq!(
            decode_reply(&refused).unwrap(),
            PipeReply::Refused {
                reason: "denied".into()
            }
        );

        let oversized = vec![b' '; MAX_PIPE_MSG + 1];
        assert!(decode_reply(&oversized).is_err());

        let unknown = br#"{"status":"ready","extra":1}"#;
        assert!(decode_reply(unknown).is_err());

        assert_eq!(sanitize_reason("bad\x1b[31m\n\0msg"), "bad[31mmsg");
        assert_eq!(sanitize_reason(&"x".repeat(300)).len(), 200);
        assert!(!sanitize_reason("\n\r\t").is_empty());
    }
}
