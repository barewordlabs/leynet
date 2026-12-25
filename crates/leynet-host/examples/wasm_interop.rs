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

use leynet_host::channel::{
    AppScope, ChannelEvent, ChannelFrameRef, ChannelProfile, ChannelSession,
};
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

    // Grant scope BEFORE waiting for online so early peer OPEN/DATA frames arriving
    // right as the handshake settles are never rejected as Denied.
    host.grant_app_scope(peer_id, scope)?;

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

    let mut channel = host.open_channel(peer_id, scope)?;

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
                    if channel.path_revision() != path_revision {
                        channel = host.open_channel(peer_id, scope)?;
                    }
                    session =
                        ChannelSession::new(peer_id, scope, path_revision, channel_id, profile)?;
                }
                match session.receive_frame(&body, path_revision, Instant::now()) {
                    Ok(ChannelEvent::Opened { ack_frame }) => {
                        channel.send_frame(&ack_frame)?;
                    }
                    Ok(ChannelEvent::Messages {
                        mut messages,
                        ack_frame,
                    }) => {
                        channel.send_frame(&ack_frame)?;
                        if let Some(msg) = messages.pop() {
                            break msg.payload;
                        }
                    }
                    Ok(ChannelEvent::AckOnly { ack_frame }) => {
                        channel.send_frame(&ack_frame)?;
                    }
                    Ok(_) | Err(Error::State) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(ChannelInbound::PathReset { new_revision }) => {
                if let Some(rev) = new_revision {
                    current_rev = rev;
                    channel = host.open_channel(peer_id, scope)?;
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

    // Wait briefly for the peer's ACK so the reply is reliably delivered before moving on.
    let ack_deadline = Instant::now() + Duration::from_secs(5);
    let mut deferred_ch2_frames: Vec<(Vec<u8>, u64)> = Vec::new();
    while Instant::now() < ack_deadline {
        match channel.recv_timeout(Duration::from_millis(100)) {
            Ok(ChannelInbound::Frame {
                body,
                path_revision,
            }) => {
                if let Ok(frame) = ChannelFrameRef::decode(&body)
                    && frame.channel_id == channel_id + 1
                {
                    deferred_ch2_frames.push((body, path_revision));
                    continue;
                }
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

    // Phase 2: Native Rust <-> WASM canonical LFT1 file transfer on `channel_id + 1`
    // with a 40 KiB verified prefix resume (`LFT1` -> `LFO1` -> `LFP1` -> `LFA1` -> chunks -> `LFE1` -> `LFR1`).
    let lft_channel_id = channel_id + 1;
    let mut lft_session =
        ChannelSession::new(peer_id, scope, current_rev, lft_channel_id, profile)?;
    let mut lft_inbox: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();

    let feed_lft_frame = |body: &[u8],
                          path_revision: u64,
                          lft_session: &mut ChannelSession,
                          lft_inbox: &mut std::collections::VecDeque<Vec<u8>>|
     -> Result<()> {
        let Ok(frame) = ChannelFrameRef::decode(body) else {
            return Ok(());
        };
        if frame.channel_id != lft_channel_id {
            return Ok(());
        }
        match lft_session.receive_frame(body, path_revision, Instant::now()) {
            Ok(ChannelEvent::Opened { ack_frame }) => {
                channel.send_frame(&ack_frame)?;
            }
            Ok(ChannelEvent::Messages {
                messages,
                ack_frame,
            }) => {
                channel.send_frame(&ack_frame)?;
                for m in messages {
                    lft_inbox.push_back(m.payload);
                }
            }
            Ok(ChannelEvent::AckOnly { ack_frame }) => {
                channel.send_frame(&ack_frame)?;
            }
            Ok(ChannelEvent::OutboundReady { frames }) => {
                for out in frames {
                    channel.send_frame(&out)?;
                }
            }
            Ok(_) | Err(Error::State) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    };

    for (body, rev) in deferred_ch2_frames.drain(..) {
        feed_lft_frame(&body, rev, &mut lft_session, &mut lft_inbox)?;
    }

    let lft_deadline = Instant::now() + Duration::from_secs(20);
    let next_lft_msg = |lft_session: &mut ChannelSession,
                        lft_inbox: &mut std::collections::VecDeque<Vec<u8>>|
     -> Result<Vec<u8>> {
        loop {
            if let Some(msg) = lft_inbox.pop_front() {
                return Ok(msg);
            }
            if Instant::now() >= lft_deadline {
                return Err(Error::Unavailable);
            }
            match channel.recv_timeout(Duration::from_millis(100)) {
                Ok(ChannelInbound::Frame {
                    body,
                    path_revision,
                }) => {
                    feed_lft_frame(&body, path_revision, lft_session, lft_inbox)?;
                }
                Ok(ChannelInbound::PathReset { .. }) => return Err(Error::State),
                Err(_) => {
                    for frame in lft_session.poll_retransmits(Instant::now())? {
                        channel.send_frame(&frame)?;
                    }
                }
            }
        }
    };

    let send_lft_msg = |lft_session: &mut ChannelSession, payload: &[u8]| -> Result<()> {
        for frame in lft_session.send_message(1, payload, true, Instant::now())? {
            channel.send_frame(&frame)?;
        }
        Ok(())
    };

    // 1) LFT1 offer: magic(4) || total_bytes(u64 BE) || sha256(32).
    let offer = next_lft_msg(&mut lft_session, &mut lft_inbox)?;
    if offer.len() != 44 || &offer[..4] != b"LFT1" {
        return Err(Error::Packet);
    }
    let total_bytes = u64::from_be_bytes(offer[4..12].try_into().map_err(|_| Error::Packet)?);
    let expected_sha: [u8; 32] = offer[12..44].try_into().map_err(|_| Error::Packet)?;

    // Reconstruct deterministic 40 KiB prefix (matching test.mjs seed 131) to exercise LFO1/LFP1 resume!
    let resume_offset: u64 = 40 * 1024;
    if total_bytes < resume_offset {
        return Err(Error::Packet);
    }
    let prefix: Vec<u8> = (0..resume_offset as usize)
        .map(|i| ((i * 37 + 131) & 0xff) as u8)
        .collect();
    let local_prefix_sha: [u8; 32] = Sha256::digest(&prefix).into();

    // 2) LFO1 offset advertisement.
    let mut lfo = Vec::with_capacity(12);
    lfo.extend_from_slice(b"LFO1");
    lfo.extend_from_slice(&resume_offset.to_be_bytes());
    send_lft_msg(&mut lft_session, &lfo)?;

    // 3) LFP1 prefix digest check.
    let lfp = next_lft_msg(&mut lft_session, &mut lft_inbox)?;
    if lfp.len() != 36 || &lfp[..4] != b"LFP1" || lfp[4..36] != local_prefix_sha {
        return Err(Error::Packet);
    }

    // 4) LFA1 agreement.
    send_lft_msg(&mut lft_session, b"LFA1")?;

    // 5) Receive exact min(65536, remaining) raw chunks and hash incrementally.
    let mut full_hasher = Sha256::new();
    full_hasher.update(&prefix);
    let mut remaining = total_bytes - resume_offset;
    while remaining > 0 {
        let chunk = next_lft_msg(&mut lft_session, &mut lft_inbox)?;
        let expected_len = remaining.min(65_536) as usize;
        if chunk.len() != expected_len {
            return Err(Error::Packet);
        }
        full_hasher.update(&chunk);
        remaining -= expected_len as u64;
    }

    // 6) LFE1 end digest check.
    let lfe = next_lft_msg(&mut lft_session, &mut lft_inbox)?;
    let actual_sha: [u8; 32] = full_hasher.finalize().into();
    if lfe.len() != 36
        || &lfe[..4] != b"LFE1"
        || lfe[4..36] != expected_sha
        || actual_sha != expected_sha
    {
        return Err(Error::Packet);
    }

    // 7) LFR1 verified receipt + wait for ACK + CLOSE.
    let mut lfr = Vec::with_capacity(36);
    lfr.extend_from_slice(b"LFR1");
    lfr.extend_from_slice(&actual_sha);
    send_lft_msg(&mut lft_session, &lfr)?;

    let lfr_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < lfr_deadline && lft_session.inflight_count() > 0 {
        match channel.recv_timeout(Duration::from_millis(100)) {
            Ok(ChannelInbound::Frame {
                body,
                path_revision,
            }) => {
                feed_lft_frame(&body, path_revision, &mut lft_session, &mut lft_inbox)?;
            }
            Ok(ChannelInbound::PathReset { .. }) => break,
            Err(_) => {
                for frame in lft_session.poll_retransmits(Instant::now())? {
                    channel.send_frame(&frame)?;
                }
            }
        }
    }
    if let Ok(close_frame) = lft_session.close_frame() {
        let _ = channel.send_frame(&close_frame);
    }

    println!(
        "DONE {} {} {} {}",
        received.len(),
        payload_sha,
        total_bytes,
        hex::encode(actual_sha)
    );
    io::stdout().flush()?;

    drop(channel);
    host.stop();
    Ok(())
}
