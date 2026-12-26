//! Adversarial concurrency, backpressure, fault-injection, corruption, and
//! hostile-client tests for `leynet-host` (`LeyNet`, RPC, file transfers,
//! `Profiles`/`FileStorage`, and `meeting::Server`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use leynet_host::identity::Identity;
use leynet_host::meeting::{MEET_PATH, Server};
use leynet_host::mesh::Access;
use leynet_host::rendezvous::{
    KIND_DATA, KIND_RENDEZVOUS, ROLE_OFFERER, ROLE_RESERVE, Registration, SelectorPolicy,
    reserve_room,
};
use leynet_host::{
    Error, FileStorage, LeyNet, MAX_MESSAGE, MemoryStorage, PairCode, Peer, Profiles, Result,
    TransferControl,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

async fn pair_networks(owner: &LeyNet, member: &LeyNet) -> Result<(Peer, Peer)> {
    let code = owner.invite_with_access(Access::Full).await?;
    let encoded = code.expose().to_owned();
    tokio::try_join!(owner.accept(), member.pair(PairCode::parse(encoded)?))
}

async fn make_node(namespace: &str, meeting: Option<&str>) -> Result<LeyNet> {
    let mut b = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace(namespace)
        .storage(MemoryStorage::default());
    if let Some(ep) = meeting {
        b = b.meeting(ep);
    }
    b.build().await
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn deterministic_data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 7)) as u8).wrapping_add(seed))
        .collect()
}

#[tokio::test]
async fn rpc_multiplexed_large_streams_cancel_error_cleanup_and_teardown() -> Result<()> {
    let owner = make_node("com.example.adv.rpc", None).await?;
    let member = make_node("com.example.adv.rpc", None).await?;
    let (_to_member, to_owner) = pair_networks(&owner, &member).await?;

    let cancelled_detected = Arc::new(AtomicBool::new(false));
    let cancelled_bg = cancelled_detected.clone();
    let served_count = Arc::new(AtomicUsize::new(0));
    let served_bg = served_count.clone();

    let mut listener = owner.serve("bulk-rpc").allow_members();
    let server_task = tokio::spawn(async move {
        while let Ok(mut req) = listener.accept().await {
            let cancelled_bg = cancelled_bg.clone();
            let served_bg = served_bg.clone();
            tokio::spawn(async move {
                let body = req.body.clone();
                if body.starts_with(b"stream:") {
                    let seed = body.get(7).copied().unwrap_or(1);
                    let chunk = deterministic_data(32 * 1024, seed);
                    // 20 chunks > WINDOW (16) so credit refill MUST happen mid-stream!
                    for seq in 0..20u8 {
                        let mut frame = Vec::with_capacity(1 + chunk.len());
                        frame.push(seq);
                        frame.extend_from_slice(&chunk);
                        if req.chunk(frame).await.is_err() {
                            return;
                        }
                    }
                    served_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = req.finish().await;
                } else if body == b"stall-cancel" {
                    // Push more than WINDOW chunks so server blocks on flow-control credit
                    // until the client cancels by dropping `Responses`.
                    let chunk = vec![0xab; 1024];
                    for _ in 0..64 {
                        if req.chunk(&chunk).await.is_err() {
                            cancelled_bg.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                    let _ = req.finish().await;
                } else if body == b"hang-teardown" {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else if body == b"ping" {
                    let _ = req.respond(b"pong").await;
                }
            });
        }
    });

    let client = to_owner.service_client("bulk-rpc").await?;

    // 1) 24 concurrent multiplexed large streaming calls (24 * 20 * 32 KiB = 15 MiB total).
    let mut handles = Vec::new();
    for i in 0..24u8 {
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            let mut responses = c
                .call([&b"stream:"[..], &[i]].concat(), Duration::from_secs(45))
                .await?;
            let expected_chunk = deterministic_data(32 * 1024, i);
            let mut count = 0u8;
            while let Some(frame) = responses.next().await? {
                assert_eq!(frame.len(), 1 + expected_chunk.len());
                assert_eq!(frame[0], count, "out-of-order chunk on call {i}");
                assert_eq!(
                    &frame[1..],
                    expected_chunk.as_slice(),
                    "corrupted chunk on call {i}"
                );
                count += 1;
            }
            assert_eq!(count, 20, "missing chunks on call {i}");
            Ok::<_, Error>(())
        }));
    }
    for h in handles {
        h.await.map_err(|_| Error::State)??;
    }
    assert_eq!(served_count.load(Ordering::SeqCst), 24);

    // 2) 40 consecutive oversized/failing calls must NEVER leak active call slots.
    let too_big = vec![0u8; MAX_MESSAGE];
    for _ in 0..40 {
        let err = client.call(&too_big, Duration::from_secs(5)).await.err();
        assert!(matches!(err, Some(Error::Capacity)));
    }
    let mut ok_after = client.call(b"ping", Duration::from_secs(10)).await?;
    assert_eq!(ok_after.next().await?, Some(b"pong".to_vec()));
    assert_eq!(ok_after.next().await?, None);

    // 3) Dropping `Responses` mid-stream cancels and unblocks a credit-stalled server handler.
    {
        let mut stalled = client
            .call(b"stall-cancel", Duration::from_secs(15))
            .await?;
        let first = stalled.next().await?;
        assert!(first.is_some());
        // Drop `stalled` without draining -> must send CANCEL to server.
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cancelled_detected.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cancelled_detected.load(Ordering::SeqCst),
        "server handler did not observe cancellation after Responses drop"
    );

    // 4) Abrupt server shutdown fails pending RPC promptly instead of hanging for 30s.
    let mut hanging = client
        .call(b"hang-teardown", Duration::from_secs(30))
        .await?;
    let t0 = Instant::now();
    owner.shutdown().await?;
    server_task.abort();
    let res = tokio::time::timeout(Duration::from_secs(10), hanging.next()).await;
    assert!(
        res.is_ok(),
        "pending RPC hung past 10s after server peer shutdown"
    );
    assert!(
        res.unwrap().is_err(),
        "expected error when server peer shut down mid-RPC"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "teardown took too long: {:?}",
        t0.elapsed()
    );

    member.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn file_transfer_concurrent_zero_byte_resume_tamper_and_offer_rejection() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let owner = make_node("com.example.adv.transfer", None).await?;
    let member = make_node("com.example.adv.transfer", None).await?;
    let (to_member, to_owner) = pair_networks(&owner, &member).await?;

    // 1) Zero-byte file transfer succeeds cleanly.
    let zero_src = tmp.path().join("empty.bin");
    let zero_dst = tmp.path().join("empty.out");
    tokio::fs::write(&zero_src, b"").await?;
    let (sr, rr) = tokio::try_join!(
        to_member.send_file("zero-file", &zero_src),
        to_owner.receive_file("zero-file", &zero_dst, 1024),
    )?;
    assert_eq!(sr.bytes, 0);
    assert_eq!(rr.bytes, 0);
    assert_eq!(sr.sha256, sha256_bytes(b""));
    assert_eq!(rr.sha256, sr.sha256);
    assert_eq!(tokio::fs::read(&zero_dst).await?, b"");

    // 2) Oversized file (> limit) fails closed without publishing destination.
    let big_src = tmp.path().join("too-big.bin");
    let big_dst = tmp.path().join("too-big.out");
    tokio::fs::write(&big_src, vec![0x5a; 8192]).await?;
    let (s_res, r_res) = tokio::join!(
        to_member.send_file("limit-check", &big_src),
        to_owner.receive_file("limit-check", &big_dst, 4096),
    );
    assert!(s_res.is_err() && r_res.is_err());
    assert!(!big_dst.exists(), "oversized file must not be published");

    // 3) on_offer callback rejection refuses before touching destination or .part file.
    let ref_src = tmp.path().join("refused.bin");
    let ref_dst = tmp.path().join("refused.out");
    let ref_data = deterministic_data(4096, 3);
    tokio::fs::write(&ref_src, &ref_data).await?;
    let ref_ctrl = TransferControl::default().on_offer(|_| Err(Error::Denied));
    let (s_res, r_res) = tokio::join!(
        to_member.send_file("offer-deny", &ref_src),
        to_owner.receive_file_with("offer-deny", &ref_dst, 8192, &ref_ctrl),
    );
    assert!(s_res.is_err() && r_res.is_err());
    assert!(!ref_dst.exists());
    let ref_part =
        TransferControl::partial_path(to_owner.id(), &ref_dst, &sha256_bytes(&ref_data))?;
    assert!(
        !ref_part.exists(),
        "rejected offer must not leave .part file"
    );

    // 4) Three concurrent bidirectional multi-MiB transfers simultaneously.
    let specs = [
        ("bi-1", 2 * 1024 * 1024, 11u8, true),
        ("bi-2", 1_500_000, 23u8, false),
        ("bi-3", 1_024_000, 47u8, true),
    ];
    let mut srcs = Vec::new();
    let mut dsts = Vec::new();
    let mut hashes = Vec::new();
    for (name, size, seed, _) in &specs {
        let data = deterministic_data(*size, *seed);
        let src = tmp.path().join(format!("{name}.in"));
        let dst = tmp.path().join(format!("{name}.out"));
        tokio::fs::write(&src, &data).await?;
        hashes.push(sha256_bytes(&data));
        srcs.push(src);
        dsts.push(dst);
    }

    let mut tasks = Vec::new();
    for (idx, (name, size, _, owner_sends)) in specs.iter().enumerate() {
        let (sender, receiver) = if *owner_sends {
            (to_member.clone(), to_owner.clone())
        } else {
            (to_owner.clone(), to_member.clone())
        };
        let src = srcs[idx].clone();
        let dst = dsts[idx].clone();
        let expected_hash = hashes[idx];
        let name = (*name).to_owned();
        let limit = *size as u64;
        tasks.push(tokio::spawn(async move {
            let (sr, rr) = tokio::try_join!(
                sender.send_file(&name, &src),
                receiver.receive_file(&name, &dst, limit),
            )?;
            assert_eq!(sr.bytes, limit);
            assert_eq!(rr.bytes, limit);
            assert_eq!(sr.sha256, expected_hash);
            assert_eq!(rr.sha256, expected_hash);
            let disk = tokio::fs::read(&dst).await?;
            assert_eq!(sha256_bytes(&disk), expected_hash);
            Ok::<_, Error>(())
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        t.await
            .map_err(|_| Error::State)?
            .unwrap_or_else(|e| panic!("concurrent transfer {i} failed: {e:?}"));
    }

    // 5) Corrupted/tampered pre-existing .part file MUST fail closed without
    //    publishing corrupted bytes: loose permissions fail with Error::Denied (Unix),
    //    and a 0o600 partial with tampered bytes fails prefix verification with Error::State.
    let tam_data = deterministic_data(256 * 1024, 99);
    let tam_hash = sha256_bytes(&tam_data);
    let tam_src = tmp.path().join("tamper.in");
    let tam_dst = tmp.path().join("tamper.out");
    tokio::fs::write(&tam_src, &tam_data).await?;
    let part = TransferControl::partial_path(to_owner.id(), &tam_dst, &tam_hash)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::write(&part, vec![0xffu8; 64 * 1024]).await?;
        tokio::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o644)).await?;
        let (s_perm, r_perm) = tokio::join!(
            to_member.send_file("tamper-perm", &tam_src),
            to_owner.receive_file("tamper-perm", &tam_dst, 512 * 1024),
        );
        assert!(
            matches!(r_perm, Err(Error::Denied)),
            "expected Error::Denied on loose-permission .part, got {r_perm:?}"
        );
        assert!(s_perm.is_err());
        assert!(!tam_dst.exists());
        tokio::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o600)).await?;
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(&part, vec![0xffu8; 64 * 1024]).await?;
    }

    let (s_tam, r_tam) = tokio::join!(
        to_member.send_file("tamper-resume", &tam_src),
        to_owner.receive_file("tamper-resume", &tam_dst, 512 * 1024),
    );
    assert!(
        matches!(r_tam, Err(Error::State)),
        "expected Error::State on corrupted .part, got {r_tam:?}"
    );
    assert!(s_tam.is_err());
    assert!(!tam_dst.exists(), "corrupted .part must never be published");

    // The next attempt discards the corrupted partial and starts over.
    assert_eq!(tokio::fs::metadata(&part).await?.len(), 0);
    let (sr, rr) = tokio::try_join!(
        to_member.send_file("tamper-resume-clean", &tam_src),
        to_owner.receive_file("tamper-resume-clean", &tam_dst, 512 * 1024),
    )?;
    assert_eq!(rr.resumed_from, 0);
    assert_eq!(sr.sha256, tam_hash);
    assert_eq!(rr.sha256, tam_hash);
    assert_eq!(sha256_bytes(&tokio::fs::read(&tam_dst).await?), tam_hash);

    owner.shutdown().await?;
    member.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn profiles_decode_and_file_storage_corruption_fail_closed() -> Result<()> {
    // 1) Fuzz Profiles::decode with 1,500 corrupted/truncated/wrong-version inputs.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("store");
    {
        let owner = LeyNet::builder()
            .identity(Identity::from_secret([0x44; 32])?)
            .namespace("com.example.adv.storage")
            .storage(FileStorage::open(&dir)?)
            .build()
            .await?;
        let _code = owner.invite_with_access(Access::Full).await?;
        owner.cancel_invite().await?;
        // Second concurrent FileStorage::open on same folder must fail closed (lock held).
        assert!(FileStorage::open(&dir).is_err());
        owner.shutdown().await?;
    }

    let profile_path = dir.join("network.json");
    let valid_bytes = tokio::fs::read(&profile_path).await?;
    assert!(!valid_bytes.is_empty());

    // Random and boundary corruptions of Profiles::decode never panic.
    let mut state = 0xfeed_beef_1234_5678u64;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    for i in 0..1500usize {
        if i % 3 == 0 {
            let cut = (next_u64() as usize) % valid_bytes.len();
            assert!(Profiles::decode(&valid_bytes[..cut]).is_err());
        } else if i % 3 == 1 {
            let mut mutated = valid_bytes.clone();
            let pos = (next_u64() as usize) % mutated.len();
            mutated[pos] ^= ((next_u64() % 255) + 1) as u8;
            let _ = Profiles::decode(&mutated);
        } else {
            let len = (next_u64() as usize) % 512;
            let garbage: Vec<u8> = (0..len).map(|_| (next_u64() & 0xff) as u8).collect();
            assert!(Profiles::decode(&garbage).is_err());
        }
    }

    // Wrong format_version must fail closed.
    assert!(Profiles::decode(br#"{"format_version":999,"networks":[]}"#).is_err());
    // Oversized blob exceeding PROFILE_BYTES must fail closed before JSON parsing.
    let huge = vec![b' '; leynet_host::PROFILE_BYTES + 1];
    assert!(Profiles::decode(&huge).is_err());

    // Corrupted network.json on disk fails closed when reopening LeyNet.
    tokio::fs::write(&profile_path, b"{truncated-json").await?;
    let reopen = LeyNet::builder()
        .identity(Identity::from_secret([0x44; 32])?)
        .namespace("com.example.adv.storage")
        .storage(FileStorage::open(&dir)?)
        .build()
        .await;
    assert!(reopen.is_err(), "corrupted network.json must fail closed");

    Ok(())
}

#[tokio::test]
async fn meeting_switch_resists_hostile_ws_flood_while_serving_honest_pair() -> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let addr = server.address();
    let endpoint = addr.to_string();
    let ws_url = format!("ws://{endpoint}{MEET_PATH}");

    let stop = Arc::new(AtomicBool::new(false));
    let mut attackers = Vec::new();

    // Launch 16 concurrent hostile clients exercising distinct failure modes.
    for i in 0..16usize {
        let stop_bg = stop.clone();
        let url = ws_url.clone();
        attackers.push(tokio::spawn(async move {
            let mut round = 0u8;
            while !stop_bg.load(Ordering::Relaxed) && round < 8 {
                round = round.wrapping_add(1);
                match i % 4 {
                    0 => {
                        // Raw HTTP wrong path / Origin header rejection.
                        if let Ok(mut tcp) = TcpStream::connect(addr).await {
                            let req = if round.is_multiple_of(2) {
                                format!(
                                    "GET /wrong HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                                )
                            } else {
                                format!(
                                    "GET {MEET_PATH} HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                                )
                            };
                            let _ = tcp.write_all(req.as_bytes()).await;
                            let mut buf = [0u8; 64];
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                tcp.read(&mut buf),
                            )
                            .await;
                        }
                    }
                    1 => {
                        // Valid WS upgrade, then send text frame or malformed binary frame.
                        if let Ok(tcp) = TcpStream::connect(addr).await
                            && let Ok((mut ws, _)) = tokio_tungstenite::client_async(&url, tcp).await
                        {
                            let msg = if round.is_multiple_of(2) {
                                Message::Text("not-binary".into())
                            } else {
                                Message::Binary(vec![0xde, 0xad, 0xbe, 0xef].into())
                            };
                            let _ = ws.send(msg).await;
                            let _ = tokio::time::timeout(Duration::from_millis(150), ws.next()).await;
                        }
                    }
                    2 => {
                        // Same-polarity DATA collision churn on an isolated attacker domain.
                        if let Ok(tcp) = TcpStream::connect(addr).await
                            && let Ok((mut ws, _)) = tokio_tungstenite::client_async(&url, tcp).await
                        {
                            let reg = Registration {
                                kind: KIND_DATA,
                                role: ROLE_OFFERER,
                                purpose: 0,
                                app_domain: [0xee; 8],
                                room: [i as u8; 32],
                            }
                            .encode()
                            .unwrap();
                            let _ = ws.send(Message::Binary(reg.to_vec().into())).await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            let _ = ws.close(None).await;
                        }
                    }
                    _ => {
                        // Rendezvous ROLE_RESERVE churn on attacker domain (must never starve honest domain).
                        if let Ok(tcp) = TcpStream::connect(addr).await
                            && let Ok((mut ws, _)) = tokio_tungstenite::client_async(&url, tcp).await
                        {
                            let reg = Registration {
                                kind: KIND_RENDEZVOUS,
                                role: ROLE_RESERVE,
                                purpose: 2,
                                app_domain: [0xdd; 8],
                                room: reserve_room(b"12345678", SelectorPolicy::unrestricted())
                                    .unwrap(),
                            }
                            .encode()
                            .unwrap();
                            let _ = ws.send(Message::Binary(reg.to_vec().into())).await;
                            let _ = tokio::time::timeout(Duration::from_millis(100), ws.next()).await;
                            let _ = ws.close(None).await;
                        }
                    }
                }
            }
        }));
    }

    // While the hostile flood runs, an honest owner + member pair and exchange 64 KiB cleanly!
    let owner = make_node("com.example.adv.honest.switch", Some(&endpoint)).await?;
    let member = make_node("com.example.adv.honest.switch", Some(&endpoint)).await?;
    let (to_member, to_owner) = pair_networks(&owner, &member).await?;

    let (ch_a, ch_b) = tokio::try_join!(
        to_member.channel("honest").reliable().ordered().open(),
        to_owner.channel("honest").reliable().ordered().open(),
    )?;
    let payload = deterministic_data(MAX_MESSAGE, 77);
    ch_a.send(&payload).await?;
    let got = ch_b.receive().await?;
    assert_eq!(got, payload);

    stop.store(true, Ordering::Relaxed);
    for a in attackers {
        let _ = a.await;
    }
    tokio::join!(ch_a.close(), ch_b.close());
    owner.shutdown().await?;
    member.shutdown().await?;
    drop(server);
    Ok(())
}

/// A caller that has the whole answer may leave at once. The server must not
/// take that for a cancelled call.
#[tokio::test(flavor = "multi_thread")]
async fn a_finished_answer_is_not_reported_as_cancelled() -> Result<()> {
    let owner = make_node("com.example.adv.leave", None).await?;
    let member = make_node("com.example.adv.leave", None).await?;
    let (_, to_owner) = pair_networks(&owner, &member).await?;
    let mut services = owner.serve("answer").allow_members();
    let server = tokio::spawn(async move {
        let mut failed = Vec::new();
        for _ in 0..150 {
            let mut request = services.accept().await?;
            request.chunk(b"answer").await?;
            if let Err(e) = request.finish().await {
                failed.push(e);
            }
        }
        Ok::<_, Error>(failed)
    });
    for _ in 0..150 {
        let client = loop {
            match to_owner.service_client("answer").await {
                // The previous channel is still closing.
                Err(Error::State) => tokio::time::sleep(Duration::from_millis(5)).await,
                result => break result?,
            }
        };
        let mut answer = client.call(b"ask", Duration::from_secs(20)).await?;
        while answer.next().await?.is_some() {}
        // Ends the channel while the last receipt may still be on its way.
        drop((answer, client));
    }
    let failed = server.await.map_err(|_| Error::State)??;
    assert!(failed.is_empty(), "{} of 150: {failed:?}", failed.len());
    owner.shutdown().await?;
    member.shutdown().await
}

/// Flooding a saturated RPC listener must fail overflow calls immediately with
/// `ServiceUnavailable` instead of silently dropping `FAIL` frames and stalling
/// callers until their deadlines expire.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_overload_flood_never_drops_fail_replies_or_stalls_callers() -> Result<()> {
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.adv.rpc.overload")
        .profile(leynet_host::DeploymentProfile::Constrained)
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let member = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.adv.rpc.overload")
        .profile(leynet_host::DeploymentProfile::Desktop)
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let (to_member, to_owner) = pair_networks(&owner, &member).await?;

    // Constrained profile has calls_per_service = 2. Hold `listener` without
    // calling `accept()` while flooding 24 concurrent calls from Desktop peer.
    let (mut listener, client) = tokio::try_join!(
        to_member.listen_service("burst"),
        to_owner.service_client("burst"),
    )?;

    let mut calls = Vec::with_capacity(24);
    for i in 0..24u8 {
        calls.push(client.call(vec![i; 64], Duration::from_secs(10)).await?);
    }

    // Overflow calls (22 of 24) MUST fail fast with ServiceUnavailable, never hanging 10s!
    let mut accepted = Vec::new();
    let mut rejected = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    for (idx, mut resp) in calls.into_iter().enumerate() {
        if idx < 2 {
            accepted.push(resp);
            continue;
        }
        let res = tokio::time::timeout_at(deadline, resp.next())
            .await
            .expect("overflow RPC call must not hang waiting for a dropped FAIL frame");
        assert!(
            matches!(res, Err(Error::ServiceUnavailable)),
            "overflow call {idx} must get immediate ServiceUnavailable, got {res:?}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, 22);

    // The 2 calls within budget must still be accepted and answered cleanly!
    for mut resp in accepted {
        let req = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("within-budget request must arrive")?;
        req.respond(b"ok").await?;
        assert_eq!(resp.next().await?, Some(b"ok".to_vec()));
        assert_eq!(resp.next().await?, None);
    }

    // Verify CANCEL on an in-flight call still propagates promptly while
    // concurrent overflow calls flood the service.
    let active_call = client.call(b"cancel-me", Duration::from_secs(10)).await?;
    let mut active_req = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("active request must arrive")?;
    let mut flood = Vec::with_capacity(16);
    for i in 0..16u8 {
        flood.push(client.call(vec![i; 32], Duration::from_secs(10)).await?);
    }
    drop(active_call);
    tokio::time::timeout(Duration::from_secs(5), active_req.cancelled())
        .await
        .expect("CANCEL was stalled by overload FAIL flood");
    drop(active_req);
    drop(flood);

    drop((listener, client));
    owner.shutdown().await?;
    member.shutdown().await
}

/// Repeated consecutive direct-UDP host pairings (over loopback) and managed
/// `LeyNet` pairings must reliably complete Noise handshakes, exchange LNC1
/// payloads, and cleanly shut down across consecutive rounds.
#[tokio::test(flavor = "multi_thread")]
async fn local_direct_path_reliability_soak() -> Result<()> {
    use leynet_host::channel::AppScope;
    use leynet_host::mesh::Contact;
    use leynet_host::{Host, Options};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // 1) Six consecutive direct-UDP Host rounds over loopback (127.0.0.1),
    //    exercising real OS UDP sockets, socket buffer tuning, Worker I/O,
    //    Noise_KK handshakes, and LNC1 message channels deterministically.
    let scope = AppScope::try_new(1).ok_or(Error::Configuration)?;
    for round in 0..6u8 {
        let id_a = Identity::generate()?;
        let id_b = Identity::generate()?;
        let key_a = *id_a.storage_key();
        let key_b = *id_b.storage_key();
        let card_a = id_a.contact();
        let card_b = id_b.contact();
        let peer_a = id_a.id;
        let peer_b = id_b.id;

        let mut host_b = Host::new(
            key_b,
            vec![Contact {
                name: "a".into(),
                card: card_a,
                access: Access::Full,
                automatic: false,
                endpoint: None,
                via: None,
                meet: None,
            }],
        )?;
        host_b.start(Options {
            port: 0,
            ..Options::default()
        })?;
        let port_b = host_b.snapshot()?.options.ok_or(Error::State)?.port;

        let mut host_a = Host::new(
            key_a,
            vec![Contact {
                name: "b".into(),
                card: card_b,
                access: Access::Full,
                automatic: false,
                endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b)),
                via: None,
                meet: None,
            }],
        )?;
        host_a.start(Options {
            port: 0,
            ..Options::default()
        })?;
        host_a.grant_app_scope(peer_b, scope)?;
        host_b.grant_app_scope(peer_a, scope)?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut online = false;
        while tokio::time::Instant::now() < deadline {
            let a_ok = host_a
                .snapshot()?
                .peers
                .iter()
                .any(|p| p.id == peer_b.text() && p.online && !p.relayed);
            let b_ok = host_b
                .snapshot()?
                .peers
                .iter()
                .any(|p| p.id == peer_a.text() && p.online && !p.relayed);
            if a_ok && b_ok {
                online = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            online,
            "direct UDP loopback round {round} failed to connect"
        );

        let ch_a = host_a.open_channel(peer_b, scope)?;
        let ch_b = host_b.open_channel(peer_a, scope)?;
        let frame = vec![round.wrapping_mul(37).wrapping_add(1); 1024];
        ch_a.send_frame(&frame)?;
        let mut got = None;
        let rx_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < rx_deadline {
            match ch_b.recv_timeout(Duration::from_millis(50)) {
                Ok(leynet_host::ChannelInbound::Frame { body, .. }) => {
                    got = Some(body);
                    break;
                }
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(Error::State),
            }
        }
        assert_eq!(got.as_deref(), Some(frame.as_slice()));
        drop((ch_a, ch_b));
        host_a.stop();
        host_b.stop();
    }

    // 2) Four consecutive managed LeyNet pairing + 16 KiB channel rounds.
    //    Verify both peers come online, exchange payloads reliably, and shut
    //    down cleanly across consecutive sessions.
    for round in 0..4u8 {
        let ns = format!("com.example.adv.direct.soak.{round}");
        let owner = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace(&ns)
            .storage(MemoryStorage::default())
            .build()
            .await?;
        let member = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace(&ns)
            .storage(MemoryStorage::default())
            .build()
            .await?;
        let (to_member, to_owner) = pair_networks(&owner, &member).await?;

        let (tx, rx) = tokio::try_join!(
            to_member.channel("soak").open(),
            to_owner.channel("soak").open()
        )?;
        let payload = vec![round.wrapping_mul(37).wrapping_add(1); 16_384];
        tx.send(&payload).await?;
        let got = rx.receive().await?;
        assert_eq!(got, payload);
        tx.close().await;
        rx.close().await;
        owner.shutdown().await?;
        member.shutdown().await?;
    }
    Ok(())
}

/// An application that carries the packets itself may have no way to one device.
/// The others still connect, whichever comes first.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_carrier_without_a_way_to_one_device_serves_the_others() -> Result<()> {
    use leynet_host::DatagramCarrier;
    use leynet_host::mesh::Contact;
    use std::net::SocketAddr;
    use tokio::sync::mpsc;

    struct Port(SocketAddr, mpsc::UnboundedSender<Vec<u8>>);
    impl DatagramCarrier for Port {
        fn try_send(&self, to: SocketAddr, packet: Vec<u8>) -> Result<()> {
            if to != self.0 {
                return Err(Error::NoRoute);
            }
            self.1.send(packet).map_err(|_| Error::Unavailable)
        }
    }
    let address = |n: usize| SocketAddr::from(([192, 0, 2, 1], 9000 + n as u16));
    for absent in 0..3 {
        let mut keys = (1..=3)
            .map(|n| Identity::from_secret([80 + n; 32]))
            .collect::<Result<Vec<_>>>()?;
        keys.sort_by_key(|key| key.id);
        let contact = |n: usize| Contact {
            name: format!("Device {n}"),
            card: keys[n].contact(),
            endpoint: Some(address(n)),
            via: None,
            meet: None,
            automatic: false,
            access: Access::Full,
        };
        let (one, two) = ((absent + 1) % 3, (absent + 2) % 3);
        let mut devices = vec![];
        for (n, other) in [(one, two), (two, one)] {
            let (send, sent) = mpsc::unbounded_channel();
            let network = LeyNet::builder()
                .namespace("com.example.adv.carrier")
                .identity(Identity::from_secret(*keys[n].storage_key())?)
                .carrier(
                    vec![contact(absent), contact(other)],
                    Arc::new(Port(address(other), send)),
                )
                .build()
                .await?;
            devices.push((network, sent));
        }
        let mut online = false;
        for _ in 0..300 {
            for (network, _) in &devices {
                network.drive(None)?;
            }
            for (from, to, sender) in [(0, 1, one), (1, 0, two)] {
                while let Ok(packet) = devices[from].1.try_recv() {
                    let _ = devices[to].0.drive(Some((address(sender), packet)));
                }
            }
            online = devices[0].0.peer(keys[two].id)?.status()?.online
                && devices[1].0.peer(keys[one].id)?.status()?.online;
            if online {
                break;
            }
            tokio::time::advance(Duration::from_millis(200)).await;
        }
        assert!(online, "device {absent} is absent");
    }
    Ok(())
}
