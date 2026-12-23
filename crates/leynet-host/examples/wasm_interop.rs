//! Live native Rust `leynet-host` <-> `leynet-wasm` wire interoperability helper.
//!
//! Invoked by `crates/leynet-wasm/ts/test.mjs` (`infra/scripts/check-wasm.py`) to
//! verify real end-to-end SPAKE2 pairing (`LNJ1`), Noise KK handshakes (`LNM1`),
//! and multi-fragment reliable ordered `LNC1` messaging between a native Rust
//! `leynet-host::Host` and a TypeScript/WebAssembly `LeyNetWebClient` over live
//! `leynet-meet`.

use std::io::{self, BufRead, Write};
use std::thread;
use std::time::{Duration, Instant};

use leynet_host::channel::{AppScope, ChannelEvent, ChannelProfile, ChannelSession};
use leynet_host::config::app_domain_from_namespace;
use leynet_host::identity::{Identity, format_contact_card};
use leynet_host::invite::claim_invite;
use leynet_host::mesh::{Access, Contact, contact_id};
use leynet_host::{ChannelInbound, Error, Host, HostConfig, Options, Result};
use sha2::{Digest, Sha256};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!(
            "usage: wasm_interop <meeting_endpoint> <namespace> <purpose_u8> <scope_u8> <channel_id_u32>"
        );
        return Err(Error::Configuration);
    }

    let endpoint = args[1].clone();
    let namespace = args[2].clone();
    let purpose: u8 = args[3].parse().map_err(|_| Error::Configuration)?;
    let scope_raw: u8 = args[4].parse().map_err(|_| Error::Configuration)?;
    let channel_id: u32 = args[5].parse().map_err(|_| Error::Configuration)?;

    let scope = AppScope::try_new(scope_raw).ok_or(Error::Configuration)?;
    let app_domain = app_domain_from_namespace(&namespace);

    let mut code = String::new();
    io::stdin().lock().read_line(&mut code)?;
    let digits = code.trim().to_owned();
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::WrongCode);
    }

    let identity = Identity::generate()?;
    let pairing = claim_invite(
        &endpoint,
        app_domain,
        digits,
        purpose,
        identity.public_key(),
    )?;

    // Prove identical SPAKE2 app_secret via a domain-separated SHA-256 digest
    // instead of printing secret bytes.
    let mut secret_hasher = Sha256::new();
    secret_hasher.update(b"leynet-wasm-interop-secret-check:");
    secret_hasher.update(*pairing.app_secret);
    let secret_check = hex::encode(secret_hasher.finalize());

    let peer_card = format_contact_card(&pairing.peer);
    let contact = Contact {
        name: "WasmPeer".into(),
        card: peer_card,
        endpoint: None,
        access: Access::Full,
        via: None,
        meet: None,
        automatic: false,
    };
    let peer_id = contact_id(&contact).ok_or(Error::Packet)?;

    println!("PAIRED {} {}", identity.id.text(), secret_check);
    io::stdout().flush()?;

    let cfg = HostConfig {
        app_domain,
        stun: Some(String::new()),
        ..Default::default()
    };
    let mut host = Host::with_config(*identity.storage_key(), vec![contact], cfg)?;
    host.start_switched(
        Options {
            port: 0,
            ..Default::default()
        },
        &endpoint,
        None,
    )?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let snap = host.snapshot()?;
        if snap
            .peers
            .iter()
            .any(|p| p.id == peer_id.text() && p.online)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !host
        .snapshot()?
        .peers
        .iter()
        .any(|p| p.id == peer_id.text() && p.online)
    {
        host.stop();
        return Err(Error::Unavailable);
    }

    host.grant_app_scope(peer_id, scope)?;
    let channel = host.open_channel(peer_id, scope)?;

    let profile = ChannelProfile {
        max_message_bytes: 256 * 1024,
        initial_credit: 64,
        max_outbound_queue: 512,
        retransmit_interval: Duration::from_millis(250),
        max_retransmits: 12,
    };

    let mut current_rev = channel.path_revision();
    let mut session = ChannelSession::new(peer_id, scope, current_rev, channel_id, profile)?;

    let received = loop {
        match channel.recv_timeout(Duration::from_secs(15)) {
            Ok(ChannelInbound::Frame {
                body,
                path_revision,
            }) => {
                if path_revision != current_rev {
                    current_rev = path_revision;
                    session =
                        ChannelSession::new(peer_id, scope, path_revision, channel_id, profile)?;
                }
                match session.receive_frame(&body, path_revision, Instant::now())? {
                    ChannelEvent::Opened { ack_frame } => {
                        channel.send_frame(&ack_frame)?;
                    }
                    ChannelEvent::Messages {
                        mut messages,
                        ack_frame,
                    } => {
                        channel.send_frame(&ack_frame)?;
                        if let Some(msg) = messages.pop() {
                            break msg.payload;
                        }
                    }
                    ChannelEvent::AckOnly { ack_frame } => {
                        channel.send_frame(&ack_frame)?;
                    }
                    _ => {}
                }
            }
            Ok(ChannelInbound::PathReset { new_revision }) => {
                if let Some(rev) = new_revision {
                    current_rev = rev;
                    session = ChannelSession::new(peer_id, scope, rev, channel_id, profile)?;
                }
            }
            Err(_) => {
                for frame in session.poll_retransmits(Instant::now())? {
                    channel.send_frame(&frame)?;
                }
                if Instant::now() >= deadline + Duration::from_secs(15) {
                    host.stop();
                    return Err(Error::Unavailable);
                }
            }
        }
    };

    let payload_sha = hex::encode(Sha256::digest(&received));
    let reply = format!("rust-host-ack:{}:{payload_sha}", received.len());
    for frame in session.send_message(1, reply.as_bytes(), true, Instant::now())? {
        channel.send_frame(&frame)?;
    }

    // Wait briefly for the peer's ACK so the reply is reliably delivered before stopping.
    let ack_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ack_deadline {
        match channel.recv_timeout(Duration::from_millis(100)) {
            Ok(ChannelInbound::Frame {
                body,
                path_revision,
            }) => {
                let _ = session.receive_frame(&body, path_revision, Instant::now());
                if session.inflight_count() == 0 {
                    break;
                }
            }
            Ok(ChannelInbound::PathReset { .. }) => break,
            Err(_) => {
                for frame in session.poll_retransmits(Instant::now())? {
                    channel.send_frame(&frame)?;
                }
                if session.inflight_count() == 0 {
                    break;
                }
            }
        }
    }

    println!("DONE {} {}", received.len(), payload_sha);
    io::stdout().flush()?;

    drop(channel);
    host.stop();
    Ok(())
}
