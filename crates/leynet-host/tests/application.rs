use leynet_host::{
    Error, FileStorage, LeyNet, MAX_MESSAGE, MemoryStorage, PairCode, Peer, Result, Storage,
    identity::{Id, Identity},
    mesh::Access,
};
use std::time::Duration;

async fn ephemeral() -> Result<LeyNet> {
    LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .build()
        .await
}

async fn join(a: &LeyNet, b: &LeyNet) -> Result<(Peer, Peer)> {
    let code = a.invite_with_access(Access::Full).await?;
    let encoded = code.expose().to_owned();
    tokio::try_join!(a.accept(), b.pair(PairCode::parse(encoded)?))
}

/// An app that chose a folder like that has to learn what to change.
#[cfg(unix)]
#[test]
fn storage_that_others_can_open_is_refused_with_the_reason() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("open");
    std::fs::create_dir(&dir)?;
    let allow = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    for mode in [0o755, 0o750, 0o701] {
        allow(mode)?;
        let refused = FileStorage::open(&dir).err().ok_or(Error::State)?;
        assert!(refused.to_string().contains("mode 0700"), "{refused}");
    }
    allow(0o700)?;
    drop(FileStorage::open(&dir)?);
    Ok(())
}

#[tokio::test]
async fn documents_and_service_across_restart() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("member");
    let owner_dir = temp.path().join("owner");
    let build = |seed, ns: &str, path: &std::path::Path| -> Result<leynet_host::Builder> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([seed; 32])?)
            .namespace(ns)
            .storage(FileStorage::open(path)?))
    };
    let ns = "com.example.workspace";
    let (owner_id, member_id) = {
        let owner = build(1, ns, &owner_dir)?.build().await?;
        let member = build(2, ns, &dir)?.build().await?;
        assert!(FileStorage::open(&dir).is_err());
        let (to_member, to_owner) = join(&owner, &member).await?;
        let (a, b) = tokio::try_join!(
            to_member.channel("documents").reliable().ordered().open(),
            to_owner.channel("documents").reliable().ordered().open(),
        )?;
        assert!(matches!(
            to_owner
                .channel("documents")
                .reliable()
                .ordered()
                .open()
                .await,
            Err(Error::State)
        ));
        let data: Vec<u8> = (0..MAX_MESSAGE).map(|n| (n % 251) as u8).collect();
        assert!(a.send_on(0, b"invalid").await.is_err());
        assert!(a.send(vec![0; MAX_MESSAGE + 1]).await.is_err());
        a.send_on(16, &data).await?;
        let msg = b.receive_message().await?;
        assert_eq!(msg.stream_id, 16);
        assert_eq!(msg.payload, data);
        b.send([]).await?;
        assert_eq!(a.receive().await?, Vec::<u8>::new());
        assert!(a.stats()?.ready);
        tokio::try_join!(
            async {
                let response = to_owner
                    .request("echo", b"request", Duration::from_secs(15))
                    .await?;
                assert_eq!(response, b"reply");
                Ok::<_, Error>(())
            },
            to_member.serve_once("echo", |request| async move {
                assert_eq!(request, b"request");
                Ok(b"reply".to_vec())
            })
        )?;
        tokio::join!(a.close(), b.close());
        owner
            .set_member(to_member.id(), "Editor", Access::Services)
            .await?;
        assert!(
            member
                .set_member(to_owner.id(), "invalid", Access::Full)
                .await
                .is_err()
        );
        let ids = (to_owner.id(), to_member.id());
        owner.shutdown().await?;
        member.shutdown().await?;
        ids
    };
    assert!(build(3, ns, &dir)?.build().await.is_err());
    assert!(build(2, "com.example.other", &dir)?.build().await.is_err());
    let owner = build(1, ns, &owner_dir)?.build().await?;
    let member = build(2, ns, &dir)?.build().await?;
    let left = owner.peer(member_id)?;
    assert_eq!(left.status()?.name, "Editor");
    assert_eq!(left.status()?.access, Access::Services);
    let right = member.peer(owner_id)?;
    let (a, b) = tokio::try_join!(
        left.channel("documents").reliable().ordered().open(),
        right.channel("documents").reliable().ordered().open()
    )?;
    b.send(b"restored").await?;
    assert_eq!(a.receive().await?, b"restored");
    owner.forget(member_id).await?;
    assert!(left.status().is_err());
    assert!(a.send(b"revoked").await.is_err());
    Ok(())
}

#[tokio::test]
async fn rejected_storage_cannot_confirm_enrollment() -> Result<()> {
    struct Reject;
    impl Storage for Reject {
        fn load(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            Ok(None)
        }
        fn commit(&mut self, _: &[u8]) -> Result<()> {
            Err(Error::Capacity)
        }
    }
    let network = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(Reject)
        .build()
        .await?;
    assert!(matches!(network.invite().await, Err(Error::Capacity)));
    assert!(!network.snapshot()?.inviting);
    assert!(PairCode::parse("lyn1/localhost/invalid".into()).is_err());
    let a = ephemeral().await?;
    let _code = a.invite().await?;
    a.cancel_invite().await?;
    assert!(a.accept().await.is_err());
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn production_channels_survive_loss_and_apply_backpressure() -> Result<()> {
    use leynet_host::simulation::{Lab, Link};
    let mut lab = Lab::new(
        vec![
            Identity::from_secret([41; 32])?,
            Identity::from_secret([42; 32])?,
        ],
        771,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    let pair = tokio::spawn(async move {
        tokio::try_join!(
            a.channel("documents").reliable().ordered().open(),
            b.channel("documents").reliable().ordered().open()
        )
    });
    lab.advance(Duration::from_secs(2)).await?;
    assert!(pair.is_finished());
    let (a, b) = pair.await.unwrap()?;
    lab.partition(&[0], &[1])?;
    let write = tokio::spawn(async move {
        let bytes = vec![0x42; 40000];
        for n in 0..24 {
            if let Err(e) = a.send_on(n % 12 + 1, &bytes).await {
                panic!("send {n} failed {e:?} stats {:?}", a.stats());
            }
        }
        Ok::<_, Error>(a)
    });
    lab.advance(Duration::from_secs(1)).await?;
    assert!(!write.is_finished());
    lab.heal()?;
    lab.advance(Duration::from_secs(4)).await?;
    assert_eq!(b.stats()?.unread_messages, b.stats()?.queue_capacity);
    assert!(b.stats()?.backpressure > 0 && !write.is_finished());
    lab.link(
        0,
        1,
        Link {
            loss_per_mille: 75,
            duplicate_per_mille: 200,
            jitter_ms: 30,
            ..Default::default()
        },
    )?;
    let read = tokio::spawn(async move {
        for n in 0..24 {
            let message = b
                .receive_message()
                .await
                .unwrap_or_else(|e| panic!("receive {n} failed {e:?} stats {:?}", b.stats()));
            assert_eq!(message.stream_id, n % 12 + 1);
            assert_eq!(message.payload, vec![0x42; 40000]);
        }
        Ok::<_, Error>(b)
    });
    lab.advance(Duration::from_secs(35)).await?;
    assert!(write.is_finished() && read.is_finished());
    let a = write.await.unwrap()?;
    let b = read.await.unwrap()?;
    assert_eq!(a.stats()?.sent, 24);
    assert!(a.stats()?.retransmitted_frames > 0);
    assert_eq!(b.stats()?.received, 24);
    assert!(lab.stats()?.dropped > 0 && lab.stats()?.duplicated > 0);
    lab.heal()?;
    let rev = a.stats()?.path_revision;
    lab.reset(0)?;
    lab.advance(Duration::from_secs(3)).await?;
    assert!(a.stats()?.ready && b.stats()?.ready);
    assert_ne!(a.stats()?.path_revision, rev);
    assert_eq!(a.stats()?.reconnects, 1);
    let write = tokio::spawn(async move {
        a.send(b"new path").await?;
        Ok::<_, Error>(a)
    });
    lab.advance(Duration::from_secs(1)).await?;
    assert!(write.is_finished());
    let a = write.await.unwrap()?;
    assert_eq!(b.receive().await?, b"new path");
    lab.partition(&[0], &[1])?;
    let write = tokio::spawn(async move {
        let result = a.send(b"mutation").await;
        (result, a)
    });
    lab.advance(Duration::from_millis(500)).await?;
    assert!(!write.is_finished());
    lab.reset(0)?;
    lab.heal()?;
    lab.advance(Duration::from_secs(2)).await?;
    assert!(write.is_finished());
    let (result, a) = write.await.unwrap();
    assert!(matches!(result, Err(Error::DeliveryUncertain)));
    assert_eq!(
        a.stats()?.state,
        leynet_host::ChannelState::DeliveryUncertain
    );
    assert_eq!(b.stats()?.received, 25);
    let trace = serde_json::to_vec(&lab.trace()?).map_err(|_| Error::State)?;
    let replay: leynet_host::simulation::Trace =
        serde_json::from_slice(&trace).map_err(|_| Error::State)?;
    assert_eq!(replay.replay()?, lab.stats()?);
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn equal_routing_tags_do_not_authorize_different_names() -> Result<()> {
    let mut lab = leynet_host::simulation::Lab::new(
        vec![
            Identity::from_secret([41; 32])?,
            Identity::from_secret([42; 32])?,
        ],
        771,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    // Both LNB1 channel names route to tag 13.
    let pair = tokio::spawn(async move {
        tokio::join!(
            a.channel("0").reliable().ordered().open(),
            b.channel("20").reliable().ordered().open()
        )
    });
    lab.advance(Duration::from_secs(31)).await?;
    assert!(pair.is_finished());
    let (a, b) = pair.await.unwrap();
    assert!(a.is_err() && b.is_err());
    assert!(matches!(a, Err(Error::Unavailable)) && matches!(b, Err(Error::Unavailable)));
    Ok(())
}

#[tokio::test]
async fn managed_members_share_the_same_route_for_messages_and_packets() -> Result<()> {
    use leynet_host::{HostConfig, LocalIpProvider, mesh::Layer};
    use std::{net::Ipv4Addr, sync::Arc};
    struct NoLan;
    impl LocalIpProvider for NoLan {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            None
        }
    }
    async fn node(seed: u8) -> Result<LeyNet> {
        LeyNet::builder()
            .identity(Identity::from_secret([seed; 32])?)
            .namespace("com.example.workspace")
            .storage(MemoryStorage::default())
            .config(HostConfig {
                local_ip_provider: Arc::new(NoLan),
                ..Default::default()
            })
            .build()
            .await
    }
    let (owner, a, b) = tokio::try_join!(node(11), node(12), node(13))?;
    let (first, _) = join(&owner, &a).await?;
    let (second, _) = join(&owner, &b).await?;
    let (ab, ba) = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let (Ok(left), Ok(right)) = (a.peer(second.id()), b.peer(first.id())) {
                break (left, right);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .map_err(|_| Error::Unavailable)?;
    let (tx, rx) = tokio::try_join!(
        ab.channel("documents").reliable().ordered().open(),
        ba.channel("documents").reliable().ordered().open()
    )?;
    assert!(ab.status()?.relayed && ba.status()?.relayed);
    let prior = owner.snapshot()?.forwarded;
    tx.send(b"via owner").await?;
    assert_eq!(rx.receive().await?, b"via owner");
    assert!(owner.snapshot()?.forwarded > prior);
    let mut packet = vec![0u8; 1280];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&1280u16.to_be_bytes());
    packet[12..16].copy_from_slice(&a.snapshot()?.address.parse::<Ipv4Addr>().unwrap().octets());
    packet[16..20].copy_from_slice(&b.snapshot()?.address.parse::<Ipv4Addr>().unwrap().octets());
    a.inject(Layer::Ip, &packet)?;
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(item) = b.read()? {
                break Ok::<_, Error>(item);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    assert_eq!(delivered, (Layer::Ip, packet));
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn colliding_topics_and_independent_streams_isolate_pressure_and_ownership() -> Result<()> {
    let mut lab = leynet_host::simulation::Lab::new(
        vec![
            Identity::from_secret([51; 32])?,
            Identity::from_secret([52; 32])?,
        ],
        33,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    let task = tokio::spawn(async move {
        let (first, first_rx, other, other_rx) = tokio::try_join!(
            a.channel("0").reliable().ordered().open(),
            b.channel("0").reliable().ordered().open(),
            a.channel("20").reliable().ordered().open(),
            b.channel("20").reliable().ordered().open(),
        )?;
        first.send(b"on zero").await?;
        other.send(b"on twenty").await?;
        assert_eq!(first_rx.receive().await?, b"on zero");
        assert_eq!(other_rx.receive().await?, b"on twenty");
        tokio::join!(first.close(), first_rx.close());
        other.send(b"still authorized").await?;
        assert_eq!(other_rx.receive().await?, b"still authorized");
        let pairs =
            futures_util::future::try_join_all((1..=31).map(|i| {
                let (a, b) = (&a, &b);
                async move {
                    tokio::try_join!(a.open_stream("documents", i), b.open_stream("documents", i))
                }
            }))
            .await?;
        assert!(matches!(
            a.open_stream("documents", 32).await,
            Err(Error::Capacity)
        ));
        let (slow, slow_rx) = &pairs[0];
        let (fast, fast_rx) = &pairs[30];
        let queue = slow_rx.stats()?.queue_capacity as u8;
        for i in 0..queue {
            slow.send([i]).await?;
        }
        let extra = slow.send([queue]);
        tokio::pin!(extra);
        tokio::select! {
            r=&mut extra=>panic!("a message completed without receive space {r:?}"),
            _=tokio::time::sleep(Duration::from_millis(500))=>{}
        }
        assert!(slow_rx.stats()?.backpressure > 0);
        fast.send(b"urgent").await?;
        assert_eq!(fast_rx.receive().await?, b"urgent");
        assert_eq!(fast.stats()?.bytes_sent, 6);
        assert_eq!(fast_rx.stats()?.bytes_received, 6);
        assert_eq!(slow_rx.receive().await?, [0]);
        extra.await?;
        for i in 1..=queue {
            assert_eq!(slow_rx.receive().await?, [i]);
        }
        Ok::<_, Error>(())
    });
    lab.advance(Duration::from_secs(9)).await?;
    assert!(task.is_finished());
    task.await.unwrap()
}

#[tokio::test]
async fn interrupted_file_resumes_and_retry_never_overwrites_a_different_file() -> Result<()> {
    use sha2::{Digest, Sha256};
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("input");
    let dest = temp.path().join("output");
    let data: Vec<u8> = (0..MAX_MESSAGE * 5 + 71).map(|i| (i % 241) as u8).collect();
    std::fs::write(&path, &data)?;
    let (o, m) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (a, b) = join(&o, &m).await?;
    let limit = data.len() as u64;
    let partial = async {
        loop {
            let item = std::fs::read_dir(temp.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .find(|f| {
                    f.path().extension().is_some_and(|e| e == "part")
                        && f.metadata().is_ok_and(|m| m.len() >= MAX_MESSAGE as u64)
                });
            if let Some(f) = item {
                break f.path();
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let staging = tokio::select! {
        path=partial=>path,
        r=async{tokio::try_join!(a.send_file("archive",&path),b.receive_file("archive",&dest,limit))}=>panic!("transfer ended before interruption {r:?}"),
    };
    assert!(!dest.exists());
    // Dropping both futures cancels this attempt. Let the actor release its registration.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let saved = std::fs::metadata(&staging)?.len();
    assert!(saved >= MAX_MESSAGE as u64 && saved < limit);
    let (sent, received) = tokio::try_join!(
        a.send_file("archive", &path),
        b.receive_file("archive", &dest, limit)
    )?;
    assert_eq!(sent, received);
    assert_eq!(sent.resumed_from, saved);
    assert_eq!(sent.sha256, <[u8; 32]>::from(Sha256::digest(&data)));
    assert_eq!(std::fs::read(&dest)?, data);
    assert!(!staging.exists());
    let (again, replayed) = tokio::try_join!(
        a.send_file("archive", &path),
        b.receive_file("archive", &dest, limit)
    )?;
    assert_eq!(again, replayed);
    assert_eq!(again.resumed_from, limit);
    let different = temp.path().join("other");
    std::fs::write(&different, vec![0; data.len()])?;
    let (tx, rx) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            a.send_file("different", &path),
            b.receive_file("different", &different, limit)
        )
    })
    .await
    .map_err(|_| Error::Unavailable)?;
    assert!(tx.is_err() && rx.is_err());
    assert_eq!(std::fs::read(&different)?, vec![0; data.len()]);
    let prohibited = temp.path().join("too-big");
    let (tx, rx) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            a.send_file("limited", &path),
            b.receive_file("limited", &prohibited, limit - 1)
        )
    })
    .await
    .map_err(|_| Error::Unavailable)?;
    assert!(tx.is_err() && matches!(rx, Err(Error::Capacity)));
    assert!(!prohibited.exists());
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn one_sided_path_recovery_and_shaped_link_delivery() -> Result<()> {
    let mut lab = leynet_host::simulation::Lab::new(
        vec![
            Identity::from_secret([71; 32])?,
            Identity::from_secret([72; 32])?,
        ],
        128,
    )?;
    let (first, second) = (lab.peer(0, 1)?, lab.peer(1, 0)?);
    let pair = tokio::spawn(async move {
        tokio::try_join!(
            first.open_stream("files", 1),
            second.open_stream("files", 1)
        )
    });
    lab.advance(Duration::from_secs(2)).await?;
    assert!(pair.is_finished());
    let (a, b) = pair.await.unwrap()?;
    lab.rebind(0)?;
    lab.advance(Duration::from_secs(5)).await?;
    for ch in [&a, &b] {
        assert!(ch.stats()?.ready, "{:?}", ch.stats()?);
        assert_eq!(ch.stats()?.reconnects, 1);
    }
    let before = lab.stats()?.sent;
    lab.advance(Duration::from_secs(2)).await?;
    assert!(
        lab.stats()?.sent - before <= 4,
        "a handshake loop continued after rebind"
    );
    lab.bandwidth(0, 1, 64000, 3400)?;
    let transfer = tokio::spawn(async move {
        a.send(vec![99; MAX_MESSAGE]).await?;
        assert_eq!(b.receive().await?, vec![99; MAX_MESSAGE]);
        a.stats()
    });
    lab.advance(Duration::from_millis(400)).await?;
    assert!(!transfer.is_finished());
    lab.advance(Duration::from_secs(29)).await?;
    assert!(transfer.is_finished());
    let stats = transfer.await.unwrap()?;
    assert!(stats.retransmitted_frames > 0 && stats.smoothed_rtt_us.is_some());
    assert!(lab.stats()?.queue_drops > 0);
    Ok(())
}

#[tokio::test]
async fn discovery_listener_latest_deadline_and_mobility() -> Result<()> {
    use leynet_host::{NetworkEvent, Priority};
    let a = ephemeral().await?;
    let b = ephemeral().await?;
    let mut events = a.subscribe();
    let code = a.invite().await?;
    assert!(code.qr_svg()?.starts_with("<?xml"));
    let scan = b.nearby(([127, 0, 0, 1], 0).into())?;
    a.announce("Desktop", scan.address()?).await?;
    let devices = b.discover(scan, Duration::from_millis(150)).await?;
    assert_eq!(devices, [a.device("Desktop")?]);
    let (ab, ba) = tokio::try_join!(
        a.accept(),
        b.pair_verified(PairCode::from_link(&code.deep_link())?, &devices[0])
    )?;
    assert!(matches!(events.try_recv(),Ok(NetworkEvent::Paired{peer}) if peer==ab.id().text()));
    assert!(matches!(
        a.listen("documents").accept().await,
        Err(Error::Denied)
    ));
    let mut listener = a.listen("documents").allow([ab.id()]);
    let (rx, tx) = tokio::try_join!(listener.accept(), ba.channel("documents").open())?;
    assert_eq!(rx.peer().id(), ab.id());
    assert!(matches!(
        tx.send_with_deadline(b"expired", tokio::time::Instant::now())
            .await,
        Err(Error::Expired)
    ));
    let sends = (0..8u8).map(|n| tx.send([n]));
    futures_util::future::try_join_all(sends).await?;
    for n in 0..8u8 {
        assert_eq!(rx.receive().await?, [n])
    }
    let cursor = |p: &Peer| {
        p.channel("cursor")
            .unreliable()
            .sequenced()
            .latest_only()
            .priority(Priority::Interactive)
            .expires_after(Duration::from_secs(5))
    };
    let (updates, display) = tokio::try_join!(cursor(&ba).open(), cursor(&ab).accept())?;
    assert!(matches!(updates.send([0; 1201]).await, Err(Error::Packet)));
    for n in 0..4 {
        updates.send([n]).await?;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while display.stats()?.received < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    assert_eq!(display.receive().await?, [3]);
    assert_eq!(display.stats()?.dropped, 3);
    b.suspend().await?;
    assert!(b.invite().await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.resume().await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        tx.send(b"awake").await?;
        assert_eq!(rx.receive().await?, b"awake");
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    assert!(tx.stats()?.reconnects > 0);
    Ok(())
}

#[tokio::test]
async fn concurrent_responses_and_transfer_controls() -> Result<()> {
    use leynet_host::TransferControl;
    let (a, b) = join(&ephemeral().await?, &ephemeral().await?).await?;
    let (client, mut server) =
        tokio::try_join!(a.service_client("history"), b.listen_service("history"))?;
    let timeout = Duration::from_secs(5);
    let mut first = client.call(b"first", timeout).await?;
    let mut second = client.call(b"second", timeout).await?;
    let mut pending = server.accept().await?;
    let fast = server.accept().await?;
    assert_eq!(pending.body, b"first");
    assert_eq!(fast.body, b"second");
    pending.chunk(b"a").await?;
    fast.respond(b"b").await?;
    assert_eq!(second.next().await?, Some(b"b".to_vec()));
    assert_eq!(second.next().await?, None);
    assert_eq!(first.next().await?, Some(b"a".to_vec()));
    first.cancel();
    tokio::time::timeout(timeout, pending.cancelled())
        .await
        .map_err(|_| Error::Unavailable)?;
    assert!(matches!(
        pending.chunk(b"late").await,
        Err(Error::Cancelled)
    ));
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("source");
    let dst = dir.path().join("target");
    std::fs::write(&src, vec![7; MAX_MESSAGE * 2])?;
    let c = TransferControl::default();
    c.pause();
    let mut progress = c.progress();
    let (sent, stored, ()) = tokio::try_join!(
        a.send_file_with("sample", &src, &c),
        b.receive_file("sample", &dst, 200000),
        async {
            progress.changed().await.map_err(|_| Error::State)?;
            assert_eq!(progress.borrow().bytes, 0);
            assert!(!dst.exists());
            c.resume();
            Ok(())
        }
    )?;
    assert_eq!(sent, stored);
    assert!(progress.borrow().published);
    assert_eq!(std::fs::read(&dst)?, std::fs::read(&src)?);
    let cancelled = TransferControl::default();
    cancelled.cancel();
    assert!(matches!(
        a.send_file_with("cancel", &src, &cancelled).await,
        Err(Error::Cancelled)
    ));
    Ok(())
}

#[tokio::test]
async fn extension_policy_controls_real_opens_and_admission() -> Result<()> {
    use leynet_host::{ChannelKind, IdentityProvider, Policy, Priority, Scheduler, identity::Id};
    struct Extensions;
    impl IdentityProvider for Extensions {
        fn load(&self, namespace: &str) -> Result<Identity> {
            assert_eq!(namespace, "com.example.workspace");
            Identity::generate()
        }
    }
    impl Policy for Extensions {
        fn approve(&self, key: &[u8; 32], _: Access) -> bool {
            *key != [0; 32]
        }
        fn allow_channel(&self, _: Id, name: &str, kind: ChannelKind) -> bool {
            name == "documents" && kind == ChannelKind::Messages
        }
    }
    impl Scheduler for Extensions {
        fn weight(&self, p: Priority) -> u8 {
            assert_eq!(p, Priority::Interactive);
            8
        }
        fn bytes_per_second(&self, _: Id) -> u32 {
            1024
        }
    }
    let owner = LeyNet::builder()
        .identity_provider(Extensions)
        .policy(Extensions)
        .scheduler(Extensions)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let (a, b) = join(&owner, &ephemeral().await?).await?;
    assert!(matches!(
        a.channel("documents").unreliable().open().await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        a.open_stream("private", 1).await,
        Err(Error::Denied)
    ));
    let (tx, rx) = tokio::try_join!(
        a.channel("documents")
            .priority(Priority::Interactive)
            .open(),
        b.channel("documents").accept()
    )?;
    tx.send([7; 4096]).await?;
    assert_eq!(rx.receive().await?, [7; 4096]);
    // Four seconds of paced work ahead, however slow this machine is.
    let busy = tx.queue([8; 4096]).await?;
    assert!(matches!(
        tx.send_with_deadline(
            b"late",
            tokio::time::Instant::now() + Duration::from_millis(25)
        )
        .await,
        Err(Error::Expired)
    ));
    assert_eq!(rx.receive().await?, [8; 4096]);
    busy.delivered().await?;
    assert_eq!(tx.stats()?.sent, 2, "the late message was never sent");
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn pipelined_messages_reorder_without_early_completion() -> Result<()> {
    use leynet_host::simulation::{Lab, Link};
    let mut lab = Lab::new(
        vec![
            Identity::from_secret([19; 32])?,
            Identity::from_secret([20; 32])?,
        ],
        334,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    let open = tokio::spawn(async move {
        tokio::try_join!(a.channel("pipeline").open(), b.channel("pipeline").accept())
    });
    lab.advance(Duration::from_secs(2)).await?;
    assert!(open.is_finished());
    let (tx, rx) = open.await.unwrap()?;
    lab.link(
        0,
        1,
        Link {
            jitter_ms: 50,
            duplicate_per_mille: 100,
            ..Default::default()
        },
    )?;
    let writes = tokio::spawn(async move {
        futures_util::future::try_join_all((0..32).map(|n| tx.send([n; 600]))).await?;
        Ok::<_, Error>(tx)
    });
    lab.advance(Duration::from_secs(2)).await?;
    assert_eq!(rx.stats()?.unread_messages, rx.stats()?.queue_capacity);
    assert!(!writes.is_finished());
    let read = tokio::spawn(async move {
        for i in 0..32u8 {
            assert_eq!(rx.receive().await?, [i; 600]);
        }
        Ok::<_, Error>(rx)
    });
    lab.advance(Duration::from_secs(16)).await?;
    assert!(writes.is_finished() && read.is_finished());
    assert_eq!(writes.await.unwrap()?.stats()?.sent, 32);
    assert_eq!(read.await.unwrap()?.stats()?.received, 32);
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn datagram_expiration_uses_the_lab_clock_without_retransmission() -> Result<()> {
    use leynet_host::simulation::{Lab, Link};
    let mut lab = Lab::new(
        vec![
            Identity::from_secret([22; 32])?,
            Identity::from_secret([23; 32])?,
        ],
        89,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    let open = tokio::spawn(async move {
        tokio::try_join!(
            a.channel("positions")
                .unreliable()
                .sequenced()
                .expires_after(Duration::from_millis(80))
                .open(),
            b.channel("positions").unreliable().sequenced().accept()
        )
    });
    lab.advance(Duration::from_secs(2)).await?;
    assert!(open.is_finished());
    let (tx, rx) = open.await.unwrap()?;
    let before = tx.stats()?.retransmitted_frames;
    lab.link(
        0,
        1,
        Link {
            delay: Duration::from_millis(220),
            ..Default::default()
        },
    )?;
    tx.send([1]).await?;
    lab.advance(Duration::from_millis(500)).await?;
    assert_eq!(rx.stats()?.dropped, 1);
    assert_eq!(rx.stats()?.received, 0);
    lab.heal()?;
    tx.send([2]).await?;
    lab.advance(Duration::from_millis(200)).await?;
    tx.send([3]).await?;
    lab.advance(Duration::from_millis(30)).await?;
    assert_eq!(rx.receive().await?, [3]);
    assert_eq!(rx.stats()?.dropped, 2);
    assert_eq!(tx.stats()?.retransmitted_frames, before);
    Ok(())
}

#[tokio::test]
async fn external_framed_carrier_uses_the_application_driver_without_sockets() -> Result<()> {
    use leynet_host::{
        DatagramCarrier,
        mesh::Contact,
        stream_carrier::{encode_stream_record, read_stream_record},
    };
    use std::{net::SocketAddr, sync::Arc};
    use tokio::sync::mpsc;
    struct Port(SocketAddr, mpsc::Sender<Vec<u8>>);
    impl DatagramCarrier for Port {
        fn try_send(&self, to: SocketAddr, bytes: Vec<u8>) -> Result<()> {
            if to != self.0 {
                return Err(Error::NoRoute);
            }
            self.1
                .try_send(encode_stream_record(&bytes)?)
                .map_err(|_| Error::Capacity)
        }
    }
    let left = Identity::generate()?;
    let right = Identity::generate()?;
    let (l, r) = (left.id, right.id);
    let make = |key: Identity, card: String, endpoint: SocketAddr, tx| {
        let peer = Contact {
            name: "Pinned".into(),
            card,
            endpoint: Some(endpoint),
            via: None,
            meet: None,
            automatic: false,
            access: Access::Full,
        };
        LeyNet::builder()
            .namespace("com.example.carrier")
            .identity(key)
            .carrier(vec![peer], Arc::new(Port(endpoint, tx)))
            .build()
    };
    let local = SocketAddr::from(([192, 0, 2, 1], 9876));
    let remote = SocketAddr::from(([192, 0, 2, 2], 9876));
    let (lr, mut from_left) = mpsc::channel(128);
    let (rl, mut from_right) = mpsc::channel(128);
    let card = left.contact();
    let a = make(left, right.contact(), remote, lr.clone()).await?;

    let b = make(right, card, local, rl).await?;
    assert!(matches!(a.invite().await, Err(Error::Denied)));
    assert!(matches!(
        a.drive(Some((remote, vec![0; 65536]))),
        Err(Error::Packet)
    ));
    let exchange = async {
        let (tx, rx) = tokio::try_join!(
            a.peer(r)?.channel("documents").open(),
            b.peer(l)?.channel("documents").accept()
        )?;
        tx.send(b"before").await?;
        assert_eq!(rx.receive().await?, b"before");
        let revision = tx.stats()?.path_revision;
        let paths = Arc::new(leynet_host::Multipath::new(vec![
            Arc::new(Port(local, lr.clone())),
            Arc::new(Port(remote, lr)),
        ])?);
        a.replace_carrier(paths.clone()).await?;
        tx.send(vec![93; MAX_MESSAGE]).await?;
        assert_eq!(rx.receive().await?, vec![93; MAX_MESSAGE]);
        tokio::time::timeout(Duration::from_secs(6), async {
            while paths.measurements(r)?[1].samples == 0 {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Ok::<_, Error>(())
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        assert_eq!(paths.measurements(r)?[0].samples, 0);
        assert_eq!(tx.stats()?.path_revision, revision);
        assert_eq!(tx.stats()?.reconnects, 0);
        assert!(paths.stats()?[0].refused > 0 && paths.stats()?[1].accepted > 0);
        assert!(
            a.diagnostics()?
                .observations
                .iter()
                .any(|e| e.cause == "carrier_changed")
        );
        Ok::<_, Error>(())
    };
    tokio::pin!(exchange);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let end = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        tokio::select! {
            result=&mut exchange=>return result,
            _=tick.tick()=>{a.drive(None)?;b.drive(None)?;}
            Some(record)=from_left.recv()=>b.drive(Some((local,read_stream_record(&mut record.as_slice())?)))?,
            Some(record)=from_right.recv()=>a.drive(Some((remote,read_stream_record(&mut record.as_slice())?)))?,
            _=tokio::time::sleep_until(end)=>return Err(Error::Unavailable),
        }
    }
}

#[tokio::test]
async fn streaming_credit_reserves_completion_and_isolates_stalled_calls() -> Result<()> {
    let (a, b) = join(&ephemeral().await?, &ephemeral().await?).await?;
    let (client, mut server) =
        tokio::try_join!(a.service_client("history"), b.listen_service("history"))?;
    let deadline = Duration::from_secs(20);
    for count in [7, 8, 9, 16] {
        let mut replies = client.call([count], deadline).await?;
        let mut req = server.accept().await?;
        for i in 0..count {
            req.chunk([i]).await?;
        }
        req.finish().await?;
        for i in 0..count {
            assert_eq!(replies.next().await?, Some(vec![i]));
        }
        assert_eq!(replies.next().await?, None);
    }
    let mut blocked = client.call([], deadline).await?;
    let mut slow = server.accept().await?;
    for _ in 0..16 {
        slow.chunk([1]).await?;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(80), slow.chunk([2]))
            .await
            .is_err()
    );
    let mut live = client.call([], deadline).await?;
    let mut request = server.accept().await?;
    tokio::try_join!(
        async move {
            for i in 0..100 {
                request.chunk([i]).await?;
            }
            request.finish().await
        },
        async {
            for i in 0..100 {
                assert_eq!(live.next().await?, Some(vec![i]));
            }
            assert_eq!(live.next().await?, None);
            Ok(())
        }
    )?;
    blocked.cancel();
    assert!(matches!(
        tokio::time::timeout(deadline, slow.chunk([])).await,
        Ok(Err(Error::Cancelled))
    ));
    Ok(())
}

#[tokio::test]
async fn listener_rearms_and_service_handles_recover_after_suspend() -> Result<()> {
    let owner = ephemeral().await?;
    let remote = ephemeral().await?;
    let (a, b) = join(&owner, &remote).await?;
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut listener = owner.listen("docs").allow([a.id()]);
        for n in 0..3 {
            let (rx, tx) = tokio::try_join!(listener.accept(), b.channel("docs").open())?;
            tx.send([n]).await?;
            assert_eq!(rx.receive().await?, [n]);
            tokio::join!(tx.close(), rx.close());
        }
        let (client, mut server) =
            tokio::try_join!(a.service_client("history"), b.listen_service("history"))?;
        let mut replies = client.call([], Duration::from_secs(5)).await?;
        let stale = server.accept().await?;
        owner.suspend().await?;
        assert!(matches!(
            replies.next().await,
            Err(Error::DeliveryUncertain)
        ));
        owner.resume().await?;
        let mut replies = client.call([1], Duration::from_secs(15)).await?;
        let request = server.accept().await?;
        assert_eq!(request.body, [1]);
        assert!(stale.respond([2]).await.is_err());
        request.respond([3]).await?;
        assert_eq!(replies.next().await?, Some(vec![3]));
        assert_eq!(replies.next().await?, None);
        Ok(())
    })
    .await
    .map_err(|_| Error::Unavailable)?
}

/// Many programs open a client for one question and drop it, and then do the same
/// again. The end of the first one takes a moment that nobody can wait for.
#[tokio::test(flavor = "multi_thread")]
async fn whatever_was_dropped_can_be_opened_again_at_once() -> Result<()> {
    let (owner, remote) = (ephemeral().await?, ephemeral().await?);
    let (a, b) = join(&owner, &remote).await?;
    let mut server = remote.serve("echo").allow([b.id()]);
    let serve = async {
        loop {
            let request = server.accept().await?;
            let body = request.body.clone();
            // Whoever dropped the client does not want it any more.
            let _ = request.respond(body).await;
        }
        #[allow(unreachable_code)]
        Ok::<_, Error>(())
    };
    let ask = async {
        for n in 0..100u8 {
            let client = a.service_client("echo").await?;
            if n % 2 == 0 {
                let mut reply = client.call([n], Duration::from_secs(15)).await?;
                assert_eq!(reply.next().await?, Some(vec![n]));
            }
        }
        // Two at the same time are still a mistake.
        let _one = a.service_client("echo").await?;
        let two = a.service_client("echo").await;
        assert!(matches!(two, Err(Error::State)));
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::select! {
            result = serve => result,
            result = ask => result,
        }
    })
    .await
    .map_err(|_| Error::Unavailable)?
}

#[tokio::test]
async fn approval_does_not_hold_host_lock_and_stale_decisions_cannot_commit() -> Result<()> {
    let owner = ephemeral().await?;
    let guest = ephemeral().await?;
    let code = owner.invite().await?;
    let owner = &owner;
    let (decision, joined) = tokio::join!(
        owner.accept_with(|request| async move {
            assert!(owner.snapshot().is_ok());
            assert_eq!(request.access, Access::Services);
            assert!(owner.cancel_invite().await.is_ok());
            true
        }),
        guest.pair(code)
    );
    assert!(matches!(decision, Err(Error::Cancelled)));
    assert!(joined.is_err());
    assert!(owner.snapshot()?.peers.is_empty());
    assert!(owner.pending_enrollments()?.is_empty());
    let (a, _) = join(owner, &guest).await?;
    assert!(owner.pending_enrollments()?.is_empty());
    assert!(guest.pending_enrollments()?.is_empty());
    assert_eq!(owner.reconcile(a.id(), Duration::ZERO).await?.id(), a.id());
    Ok(())
}

#[tokio::test]
async fn constrained_budget_limits_live_channels_and_interoperates() -> Result<()> {
    use leynet_host::DeploymentProfile;
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .profile(DeploymentProfile::Constrained)
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let (a, b) = join(&owner, &ephemeral().await?).await?;
    let ids = (0..=owner.resource_budget().channels)
        .map(|i| leynet_host::identity::Id::from_bytes((i as u64).to_be_bytes()));
    assert!(matches!(
        owner.listen("strangers").allow(ids).accept().await,
        Err(Error::NoRoute)
    ));
    let mut channels = vec![];
    for n in 0..owner.resource_budget().channels_per_peer {
        let name = format!("docs-{n}");
        let (tx, rx) = tokio::try_join!(a.channel(&name).open(), b.channel(&name).accept())?;
        tx.send([1; 4096]).await?;
        assert_eq!(rx.receive().await?, [1; 4096]);
        let stats = tx.stats()?;
        assert_eq!(stats.queue_capacity, 2);
        assert_eq!(stats.peer_window_bytes, 65536);
        channels.push((tx, rx));
    }
    assert!(matches!(
        a.channel("overflow").open().await,
        Err(Error::Capacity)
    ));
    Ok(())
}

#[tokio::test]
async fn durable_jobs_restore_without_republishing_and_reject_retargeting() -> Result<()> {
    use leynet_host::{TransferControl, TransferJob};
    let (a, b) = join(&ephemeral().await?, &ephemeral().await?).await?;
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("source");
    let dst = dir.path().join("target");
    let upload = dir.path().join("upload");
    let download = dir.path().join("download");
    let data = vec![47u8; MAX_MESSAGE * 2 + 1];
    std::fs::write(&src, &data)?;
    let mut job = TransferJob::open(a.clone(), "archive", &src, None, &upload).await?;
    let control = TransferControl::default();
    control.cancel();
    assert!(matches!(job.run(&control, 1).await, Err(Error::Cancelled)));
    assert!(job.receipt()?.is_none());
    drop(job);
    let send = TransferJob::open(a.clone(), "archive", &src, None, &upload)
        .await?
        .spawn(TransferControl::default(), 2);
    let recv = TransferJob::open(b, "archive", &dst, Some(200000), &download)
        .await?
        .spawn(TransferControl::default(), 2);
    let (sent, received) = tokio::join!(send, recv);
    let receipt = sent.map_err(|_| Error::State)??;
    assert_eq!(receipt, received.map_err(|_| Error::State)??);
    assert_eq!(std::fs::read(&dst)?, data);
    assert!(matches!(
        TransferJob::open(a.clone(), "archive", &dst, None, &upload).await,
        Err(Error::Denied)
    ));
    let mut restored = TransferJob::open(a, "archive", &src, None, &upload).await?;
    assert_eq!(restored.run(&TransferControl::default(), 1).await?, receipt);
    Ok(())
}

#[tokio::test]
async fn durable_commands_deduplicate_and_reject_conflicting_retries() -> Result<()> {
    use sha2::{Digest, Sha256};
    let (a, b) = join(&ephemeral().await?, &ephemeral().await?).await?;
    let dir = tempfile::tempdir()?;
    let (client, mut service) =
        tokio::try_join!(a.service_client("edit"), b.listen_service("edit"))?;
    assert!(matches!(
        client.call([], Duration::ZERO).await,
        Err(Error::Expired)
    ));
    let mut first = None;
    for (sequence, body, expected) in [
        (1, 1, Some(1)),
        (1, 1, Some(1)),
        (1, 2, None),
        (3, 3, None),
        (2, 2, Some(3)),
        (1, 1, None),
    ] {
        let replay = first.is_some() && sequence == 1;
        let (reply, applied) = tokio::join!(
            client.commit(sequence, [body], Duration::from_secs(5)),
            async {
                service
                    .accept()
                    .await?
                    .apply(dir.path().join("checkpoint"), move |state, command| {
                        assert!(!replay);
                        Ok(vec![state.first().copied().unwrap_or(0) + command[0]])
                    })
                    .await
            }
        );
        if let Some(value) = expected {
            let receipt = reply?;
            assert_eq!(receipt, applied?);
            assert_eq!(
                receipt.state_sha256,
                <[u8; 32]>::from(Sha256::digest([value]))
            );
            if sequence == 1 {
                assert_eq!(*first.get_or_insert(receipt), receipt);
            }
        } else {
            assert!(matches!(applied, Err(Error::Denied)));
            assert!(matches!(reply, Err(Error::ServiceUnavailable)));
        }
    }
    Ok(())
}

#[tokio::test]
async fn bound_transfer_rechecks_the_source_before_sending_bytes() -> Result<()> {
    use sha2::{Digest, Sha256};
    let (owner, member) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (to, from) = join(&owner, &member).await?;
    let folder = tempfile::tempdir()?;
    let source = folder.path().join("source");
    let target = folder.path().join("received");
    let original = vec![7u8; 100_000];
    std::fs::write(&source, &original)?;
    let mut job = owner
        .recovery()
        .transfer("send", to.id(), "files", &source, None)
        .await?;
    job.bind_content(original.len() as u64, Sha256::digest(&original).into())
        .await?;
    let control = Default::default();
    let work = async {
        std::fs::write(&source, vec![8u8; original.len()])?;
        let (result, rejected) = tokio::join!(
            job.run(&control, 1),
            from.receive_file("files", &target, 1 << 20)
        );
        assert!(matches!(result, Err(Error::Denied)), "{result:?}");
        assert!(rejected.is_err());
        assert!(job.receipt()?.is_none());
        assert!(!target.exists());
        std::fs::write(&source, &original)?;
        let (sent, received) = tokio::try_join!(
            job.run(&control, 1),
            from.receive_file("files", &target, 1 << 20)
        )?;
        assert_eq!(sent.sha256, received.sha256);
        assert_eq!(std::fs::read(&target)?, original);
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .map_err(|_| Error::Expired)?
}

/// Two members that only paired with the owner still keep work for each other
/// across a restart: files, publications and commands.
#[tokio::test(flavor = "multi_thread")]
async fn members_keep_work_for_each_other() -> Result<()> {
    use leynet_host::{Delivery, FileStorage};
    let folder = tempfile::tempdir()?;
    let key = Identity::generate()?.storage_key();
    let open = || async {
        LeyNet::builder()
            .identity(Identity::from_secret(*key)?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(folder.path().join("left"))?)
            .build()
            .await
    };
    let (owner, left, right) = (ephemeral().await?, open().await?, ephemeral().await?);
    let (a, _) = join(&owner, &left).await?;
    let (b, _) = join(&owner, &right).await?;
    let (source, target) = (folder.path().join("in"), folder.path().join("out"));
    std::fs::write(&source, [7; 200_000])?;
    let known = |net: &LeyNet, id| {
        let net = net.clone();
        async move {
            loop {
                match net.peer(id) {
                    Ok(peer) if peer.status()?.online => return Ok::<_, Error>(peer),
                    _ => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        }
    };
    let work = async {
        known(&left, b.id()).await?;
        let book = left.recovery();
        let job = book.transfer("photo", b.id(), "archive", &source, None);
        assert!(job.await?.receipt()?.is_none());
        book.stage("note", "notes", [b.id()], b"kept").await?;
        left.shutdown().await?;
        let left = open().await?;
        let (to, from) = tokio::try_join!(known(&left, b.id()), known(&right, a.id()))?;
        let book = left.recovery();
        let mut job = book
            .transfer("photo", b.id(), "archive", &source, None)
            .await?;
        let control = Default::default();
        let (sent, received) = tokio::try_join!(
            job.run(&control, 3),
            from.receive_file("archive", &target, 1 << 20)
        )?;
        assert_eq!(sent.sha256, received.sha256);
        assert_eq!(std::fs::read(&target)?, [7; 200_000]);
        let (inbox, delivered) = tokio::try_join!(from.channel("notes").accept(), async {
            let group = left.open_group("notes", [b.id()]).await?;
            book.publication("note").await?.deliver(&group).await
        })?;
        assert_eq!(inbox.receive().await?, b"kept");
        let state = delivered.receipt().recipients[&b.id().text()];
        assert_eq!(state, Delivery::Acknowledged);
        let (client, mut server) =
            tokio::try_join!(to.service_client("tally"), from.listen_service("tally"))?;
        let (sent, applied) =
            tokio::join!(client.submit("mine", [5], Duration::from_secs(10)), async {
                let request = server.accept().await?;
                let state = folder.path().join("tally");
                request.apply(state, |_, c| Ok(c.to_vec())).await
            });
        assert_eq!(sent?, applied?);
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .map_err(|_| Error::Expired)?
}

/// The two halves of a durable command. Dropping the first leaves no trace.
#[tokio::test]
async fn a_dropped_command_applies_nothing_and_can_be_repeated() -> Result<()> {
    use leynet_host::Begin;
    let (owner, guest) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (a, b) = join(&owner, &guest).await?;
    let folder = tempfile::tempdir()?;
    let folder = folder.path().join("state");
    let (client, mut server) =
        tokio::try_join!(a.service_client("counter"), b.listen_service("counter"))?;
    for (sequence, keep) in [(1, true), (2, false), (2, true)] {
        let (reply, result) = tokio::join!(
            client.commit(sequence, [sequence as u8], Duration::from_secs(5)),
            async {
                let Begin::New(step) = server.accept().await?.begin(&folder).await? else {
                    return Err(Error::State);
                };
                assert_eq!(step.command(), [sequence as u8]);
                assert_eq!(step.state(), &[1u8][..usize::from(sequence > 1)]);
                if !keep {
                    // The store is free again as soon as this is dropped.
                    drop(step);
                    return Ok(None);
                }
                let next = step.state().iter().sum::<u8>() + sequence as u8;
                step.commit(vec![next]).await.map(Some)
            }
        );
        match result? {
            Some(receipt) => assert_eq!(reply?, receipt),
            None => assert!(matches!(reply, Err(Error::ServiceUnavailable))),
        }
    }
    let (reply, again) = tokio::join!(client.commit(2, [2], Duration::from_secs(5)), async {
        server.accept().await?.begin(&folder).await
    });
    assert!(matches!(again?, Begin::Repeated(receipt) if receipt == reply?));
    Ok(())
}

#[tokio::test]
async fn an_app_can_require_and_read_key_protection() -> Result<()> {
    use leynet_host::{KeyProtection, KeyStore, identity::StaticKey};
    struct Slot(x25519_dalek::StaticSecret);
    impl StaticKey for Slot {
        fn public_key(&self) -> [u8; 32] {
            x25519_dalek::PublicKey::from(&self.0).to_bytes()
        }
        fn agree(&self, peer: &[u8; 32]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
            let shared = self.0.diffie_hellman(&(*peer).into());
            Ok(zeroize::Zeroizing::new(shared.to_bytes()))
        }
    }
    struct Store(KeyProtection);
    impl KeyStore for Store {
        fn slot(&self, _: Option<[u8; 16]>) -> Result<std::sync::Arc<dyn StaticKey>> {
            Ok(std::sync::Arc::new(Slot([7; 32].into())))
        }
        fn protection(&self) -> KeyProtection {
            self.0
        }
    }
    let base = || {
        LeyNet::builder()
            .namespace("com.example.keys")
            .storage(MemoryStorage::default())
    };
    let key = || Identity::from_secret([7; 32]);
    use KeyProtection::*;
    for (builder, level) in [
        (base().identity(key()?), Software),
        (base().wrapped_identity(key()?), Wrapped),
        // A store cannot claim less than what LeyNet knows about it.
        (base().key_store(Store(Software)), Delegated),
        (base().key_store(Store(Hardware)), Hardware),
    ] {
        let network = builder.require_key_protection(level).build().await?;
        assert_eq!(network.health().await?.key_protection, level);
    }
    for (builder, level) in [
        (base().identity(key()?), Wrapped),
        (base().wrapped_identity(key()?), Delegated),
        (base().key_store(Store(Delegated)), Hardware),
    ] {
        let refused = builder.require_key_protection(level).build().await;
        assert!(matches!(refused, Err(Error::Denied)));
    }
    Ok(())
}

#[tokio::test]
async fn pending_enrollment_survives_failed_cleanup_and_restart() -> Result<()> {
    struct Interrupted(FileStorage, bool);
    impl Storage for Interrupted {
        fn load(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, data: &[u8]) -> Result<()> {
            if self.1 {
                return Err(Error::Capacity);
            }
            self.1 = true;
            self.0.commit(data)
        }
    }
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("guest");
    let owner = ephemeral().await?;
    let build = || {
        Ok::<_, Error>(
            LeyNet::builder()
                .identity(Identity::from_secret([81; 32])?)
                .namespace("com.example.workspace"),
        )
    };
    let guest = build()?
        .storage(Interrupted(FileStorage::open(&dir)?, false))
        .build()
        .await?;
    let code = owner.invite().await?;
    let (member, failed) = tokio::join!(owner.accept(), guest.pair(code));
    member?;
    assert!(matches!(failed, Err(Error::Capacity)));
    let pending = guest.pending_enrollments()?;
    assert_eq!(pending.len(), 1);
    guest.shutdown().await?;
    drop(guest);
    let restored = build()?.storage(FileStorage::open(&dir)?).build().await?;
    assert_eq!(restored.pending_enrollments()?, pending);
    restored
        .reconcile(pending[0], Duration::from_secs(12))
        .await?;
    assert!(restored.pending_enrollments()?.is_empty());
    Ok(())
}

// This fixture deliberately keeps the private operation behind the slot API.
// Real devices use the native adapter or an implementation of KeyStore.
mod slots {
    use super::*;
    use leynet_host::{
        KeyStore,
        identity::{KeyHandle, StaticKey},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use x25519_dalek::{PublicKey, StaticSecret};
    use zeroize::Zeroizing;

    struct Slot(StaticSecret, Arc<AtomicUsize>);
    impl StaticKey for Slot {
        fn public_key(&self) -> [u8; 32] {
            PublicKey::from(&self.0).to_bytes()
        }
        fn agree(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
            if self.1.fetch_add(1, Ordering::Relaxed) == usize::MAX {
                return Err(Error::Unavailable);
            }
            Ok(Zeroizing::new(
                self.0.diffie_hellman(&PublicKey::from(*peer)).to_bytes(),
            ))
        }
    }

    struct Device(u8, Arc<AtomicUsize>);
    impl KeyStore for Device {
        fn slot(&self, salt: Option<[u8; 16]>) -> Result<Arc<dyn StaticKey>> {
            let id = match salt {
                None => Identity::from_secret([73; 32])?,
                Some(salt) => Identity::derive_profile(&[self.0; 32], &salt)?,
            };
            Ok(Arc::new(Slot(
                StaticSecret::from(*id.storage_key()),
                self.1.clone(),
            )))
        }
    }

    #[test]
    fn integrated_key_store_checks_each_mapping_twice() -> Result<()> {
        use leynet_host::check_key_store;
        let count = Arc::new(AtomicUsize::new(0));
        let device = Device(9, count.clone());
        check_key_store(&device, &[[1; 16], [2; 16]])?;
        assert_eq!(count.load(Ordering::Relaxed), 6);
        assert!(matches!(
            check_key_store(&device, &[[1; 16]; 2]),
            Err(Error::Configuration)
        ));
        assert_eq!(count.load(Ordering::Relaxed), 6);
        struct Changing(AtomicUsize);
        impl KeyStore for Changing {
            fn slot(&self, salt: Option<[u8; 16]>) -> Result<Arc<dyn StaticKey>> {
                Device(
                    self.0.fetch_add(1, Ordering::Relaxed) as u8,
                    Arc::new(AtomicUsize::new(0)),
                )
                .slot(salt)
            }
        }
        assert!(matches!(
            check_key_store(&Changing(0.into()), &[[1; 16]]),
            Err(Error::Authentication)
        ));
        Ok(())
    }

    #[test]
    fn slot_matches_software_and_fails_closed() -> Result<()> {
        let counter = Arc::new(AtomicUsize::new(0));
        let device = Device(3, counter.clone());
        let key = KeyHandle::external(device.slot(None)?)?;
        let remote = Identity::from_secret([5; 32])?;
        assert_eq!(
            key.channel_room(&remote.contact(), [1; 8])?,
            remote.channel_room(&key.contact(), [1; 8])?
        );
        counter.store(usize::MAX, Ordering::Relaxed);
        assert!(matches!(
            key.channel_room(&remote.contact(), [1; 8]),
            Err(Error::Unavailable)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn provisional_slots_do_not_exhaust_the_profile_cache() -> Result<()> {
        let counter = Arc::new(AtomicUsize::new(0));
        let network = LeyNet::builder()
            .namespace("com.example.workspace")
            .key_store(Device(8, counter.clone()))
            .storage(MemoryStorage::default())
            .build()
            .await?;
        // A closed local endpoint fails after the profile identity is allocated.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let closer = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        for _ in 0..10 {
            let code = PairCode::parse(format!("lyn1/{addr}/12345678"))?;
            let result = network.pair(code).await;
            assert!(result.is_err() && !matches!(result, Err(Error::Capacity)));
        }
        closer.abort();
        assert!(counter.load(Ordering::Relaxed) >= 11);
        let owner = ephemeral().await?;
        join(&owner, &network).await?;
        network.shutdown().await?;
        owner.shutdown().await
    }

    #[tokio::test]
    async fn slot_backed_pair_send_and_restart() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("member");
        let counter = Arc::new(AtomicUsize::new(0));
        let restore = |seed| -> Result<leynet_host::Builder> {
            Ok(LeyNet::builder()
                .namespace("com.example.workspace")
                .key_store(Device(seed, counter.clone()))
                .storage(FileStorage::open(&path)?))
        };
        let owner = ephemeral().await?;
        let card = {
            let member = restore(19)?.build().await?;
            let (remote, local) = join(&owner, &member).await?;
            let (a, b) = tokio::try_join!(
                remote.channel("documents").reliable().ordered().open(),
                local.channel("documents").reliable().ordered().open()
            )?;
            b.send(b"slot-backed").await?;
            assert_eq!(a.receive().await?, b"slot-backed");
            assert!(counter.load(Ordering::Relaxed) > 3);
            let card = member.snapshot()?.card;
            member.shutdown().await?;
            card
        };
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.join("network.json"))?)
                .map_err(|_| Error::Configuration)?;
        assert_eq!(saved["format_version"], 1);
        assert_eq!(saved["cards"][1], card);
        assert_ne!(saved["cards"][0], card);
        let changed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(builder) = restore(20) {
                    return builder;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| Error::Unavailable)?;
        assert!(matches!(changed.build().await, Err(Error::Configuration)));
        let member = restore(19)?.build().await?;
        assert_eq!(member.snapshot()?.card, card);
        member.shutdown().await?;
        owner.shutdown().await
    }
}

#[tokio::test]
async fn durable_group_delivery_and_device_replacement() -> Result<()> {
    use leynet_host::{Delivery, GroupJob};
    let temp = tempfile::tempdir()?;
    let profile = temp.path().join("owner");
    let job = temp.path().join("job");
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([37; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(&profile)?))
    };
    let (retired, replacement) = {
        let owner = build()?.build().await?;
        let first = ephemeral().await?;
        let second = ephemeral().await?;
        let (one, left) = join(&owner, &first).await?;
        let (two, right) = join(&owner, &second).await?;
        let ids = [one.id(), two.id()];
        assert!(owner.open_group("news", [ids[0], ids[0]]).await.is_err());
        drop(
            GroupJob::stage(
                &owner,
                "news",
                ids,
                b"private draft",
                FileStorage::open_publication(&job)?,
            )
            .await?,
        );
        let (group, a, b) = tokio::try_join!(
            owner.open_group("news", ids),
            left.channel("news").accept(),
            right.channel("news").accept()
        )?;
        let publication = GroupJob::restore(FileStorage::open_publication(&job)?)
            .await?
            .deliver(&group)
            .await?;
        assert!(publication.receipt().complete());
        assert_eq!(a.receive().await?, b"private draft");
        assert_eq!(b.receive().await?, b"private draft");
        drop(publication.deliver(&group).await?);
        let guest = ephemeral().await?;
        let code = owner.invite_with_access(Access::Full).await?;
        let (new, _) = tokio::try_join!(
            async { owner.review().await?.replace(one.id()).await },
            guest.pair(code)
        )?;
        assert!(one.status().is_err());
        assert_eq!(owner.revoked()?, vec![one.id()]);
        let receipt = group.send(b"second").await?;
        assert_eq!(receipt.recipients[&one.id().text()], Delivery::Pending);
        assert_eq!(receipt.recipients[&two.id().text()], Delivery::Acknowledged);
        assert_eq!(b.receive().await?, b"second");
        owner.revoke(new.id()).await?;
        let json = serde_json::to_string(&owner.diagnostics()?).unwrap();
        assert!(json.contains("device_replaced") && json.contains("partial_group_delivery"));
        assert!(!json.contains("private draft") && !json.contains(&one.id().text()));
        owner.shutdown().await?;
        // Keep the old network and every route alive until after reacquiring
        // the writer lock. No scheduler turn or destructor should be needed.
        let writer = FileStorage::open(&profile)?;
        assert!(owner.snapshot().is_err());
        assert!(two.status().is_err());
        drop(writer);
        (one.id(), new.id())
    };
    let owner = build()?.build().await?;
    assert_eq!(owner.revoked()?.len(), 2);
    owner.allow_reenrollment(retired).await?;
    assert_eq!(owner.revoked()?, vec![replacement]);
    assert!(owner.peer(retired).is_err());
    Ok(())
}

#[tokio::test]
async fn interrupted_publication_preserves_uncertainty_across_restart() -> Result<()> {
    use leynet_host::{Delivery, GroupJob};
    struct Interrupt(FileStorage, usize);
    impl Storage for Interrupt {
        fn load(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, bytes: &[u8]) -> Result<()> {
            self.1 += 1;
            if self.1 == 3 {
                return Err(Error::Capacity);
            }
            self.0.commit(bytes)
        }
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("delivery");
    let storage = || FileStorage::open_publication(&path);
    let owner = ephemeral().await?;
    let subscriber = ephemeral().await?;
    let (peer, publisher) = join(&owner, &subscriber).await?;
    let id = peer.id();
    let job = GroupJob::stage(&owner, "updates", [id], b"first", Interrupt(storage()?, 0)).await?;
    let (group, channel) = tokio::try_join!(
        owner.open_group("updates", [id]),
        publisher.channel("updates").accept()
    )?;
    assert!(matches!(job.deliver(&group).await, Err(Error::Capacity)));
    assert_eq!(channel.receive().await?, b"first");
    let job = GroupJob::restore(storage()?).await?.deliver(&group).await?;
    assert_eq!(job.receipt().recipients[&id.text()], Delivery::Uncertain);
    assert!(job.reconcile(id, true).await?.receipt().complete());
    assert!(group.send(b"second").await?.complete());
    assert_eq!(channel.receive().await?, b"second");
    assert!(matches!(
        GroupJob::stage(&owner, "updates", [id], b"overwrite", storage()?).await,
        Err(Error::State)
    ));
    let mut store = storage()?;
    let mut record: serde_json::Value = serde_json::from_slice(&store.load()?.unwrap()).unwrap();
    record["version"] = serde_json::json!(2);
    store.commit(&serde_json::to_vec(&record).unwrap())?;
    drop(store);
    assert!(matches!(
        GroupJob::restore(storage()?).await,
        Err(Error::Configuration)
    ));
    Ok(())
}

#[tokio::test]
async fn one_sided_interest_wakes_a_directory_peer() -> Result<()> {
    let owner = ephemeral().await?;
    let left = ephemeral().await?;
    let right = ephemeral().await?;
    left.set_on_demand(true)?;
    right.set_on_demand(true)?;
    let (a, _) = join(&owner, &left).await?;
    let (b, _) = join(&owner, &right).await?;
    let reached = async {
        loop {
            if left.snapshot()?.peers.len() == 2 && right.snapshot()?.peers.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let online = || -> Result<bool> {
            Ok(right
                .snapshot()?
                .peers
                .iter()
                .any(|p| p.id == a.id().text() && p.online))
        };
        assert!(!online()?);
        let outbound = left.peer(b.id())?;
        while !online()? {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (tx, rx) = tokio::try_join!(
            outbound.channel("documents").open(),
            right.peer(a.id())?.channel("documents").accept()
        )?;
        tx.send(b"awake").await?;
        assert_eq!(rx.receive().await?, b"awake");
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(30), reached)
        .await
        .map_err(|_| Error::Unavailable)?
}

#[tokio::test]
async fn replacing_a_device_cannot_amplify_its_grant() -> Result<()> {
    let owner = ephemeral().await?;
    let old = ephemeral().await?;
    let new = ephemeral().await?;
    let code = owner.invite_with_access(Access::Services).await?;
    let (approved, _) = tokio::try_join!(owner.accept(), old.pair(code))?;
    let invitation = owner.invite_with_access(Access::Full).await?;
    let (decision, joined) = tokio::join!(
        async { owner.review().await?.replace(approved.id()).await },
        new.pair(invitation)
    );
    assert!(matches!(decision, Err(Error::Denied)));
    assert!(joined.is_err());
    assert_eq!(approved.status()?.access, Access::Services);
    assert_eq!(owner.snapshot()?.peers.len(), 1);
    assert!(owner.revoked()?.is_empty());
    assert!(owner.pending_enrollments()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn quorum_recovery_requires_independent_approvals_and_persists_the_block() -> Result<()> {
    use leynet_host::{IdentityProvider, Recovery, Trustees};
    let ns = "com.example.workspace";
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("owner");
    let key = Identity::generate()?;
    let (secret, backup) = Recovery::protect(&key, ns)?;
    let mut corrupt = backup.clone();
    corrupt[60] ^= 1;
    assert!(Recovery::open(secret.clone(), corrupt)?.load(ns).is_err());
    assert!(
        Recovery::open(secret.clone(), backup.clone())?
            .load("other")
            .is_err()
    );
    let lost = {
        let owner = LeyNet::builder()
            .identity(key)
            .namespace(ns)
            .storage(FileStorage::open(&path)?)
            .build()
            .await?;
        let (alice, bob, old) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
        let (a, first) = join(&owner, &alice).await?;
        let (b, second) = join(&owner, &bob).await?;
        let (device, _) = join(&owner, &old).await?;
        let lost = device.id();
        drop(old);
        assert!(Trustees::new([a.id(), a.id()], 2).is_err());
        let quorum = Trustees::new([a.id(), b.id()], 2)?;
        for approved in [false, true] {
            let new = ephemeral().await?;
            let code = owner.invite_with_access(Access::Full).await?;
            let (x, y, decision, paired) = tokio::join!(
                first.review_trust(|req| async move {
                    req.replacement_for == Some(lost) && req.candidate.access == Access::Full
                }),
                second.review_trust(
                    |req| async move { approved && req.replacement_for == Some(lost) }
                ),
                async { owner.review().await?.authorize(&quorum, Some(lost)).await },
                new.pair(code)
            );
            if approved {
                x?;
                y?;
                decision?;
                paired?;
                assert!(owner.peer(lost).is_err());
            } else {
                assert!(decision.is_err() && paired.is_err());
                assert!(owner.revoked()?.is_empty());
                assert!(owner.peer(lost).is_ok());
            }
        }
        owner.shutdown().await?;
        lost
    };
    let restored = LeyNet::builder()
        .identity_provider(Recovery::open(secret, backup)?)
        .namespace(ns)
        .storage(FileStorage::open(&path)?)
        .build()
        .await?;
    assert_eq!(restored.revoked()?, vec![lost]);
    assert_eq!(restored.snapshot()?.peers.len(), 3);
    Ok(())
}

#[tokio::test]
async fn broadcast_orders_concurrent_writers_and_resumes_independent_cursors() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("broadcast");
    let owner = ephemeral().await?;
    let a = ephemeral().await?;
    let b = ephemeral().await?;
    let (left, alice) = join(&owner, &a).await?;
    let (right, bob) = join(&owner, &b).await?;
    let ids = [left.id(), right.id()];
    let open = || FileStorage::open_broadcast(&dir);
    let start = |log: leynet_host::Broadcast| {
        ids.map(|id| {
            let log = log.clone();
            tokio::spawn(async move { log.serve(id).await })
        })
    };
    let log = owner.broadcast("changes", ids, open()?).await?;
    assert!(
        owner
            .broadcast("changes", ids, MemoryStorage::default())
            .await
            .is_err()
    );
    let tasks = start(log);
    let (la, lb) = tokio::try_join!(
        alice.broadcast_client("changes"),
        bob.broadcast_client("changes")
    )?;
    let (pa, pb) = tokio::try_join!(la.publish(1, b"first"), lb.publish(1, b"second"))?;
    assert!(matches!((pa, pb), (1, 2) | (2, 1)));
    let one = la.next().await?.ok_or(Error::State)?;
    assert_eq!(one.position, 1);
    assert_eq!(one.author, if pa == 1 { ids[0] } else { ids[1] });
    assert!(lb.next().await?.as_ref() == Some(&one));
    assert!(matches!(la.acknowledge(2).await, Err(Error::Denied)));
    assert!(matches!(
        la.publish(1, b"conflict").await,
        Err(Error::Denied)
    ));
    assert!(matches!(lb.publish(3, b"gap").await, Err(Error::Denied)));
    la.acknowledge(1).await?;
    drop((la, lb));
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert!(matches!(
        owner.broadcast("other", ids, open()?).await,
        Err(Error::State)
    ));
    assert!(matches!(
        owner.broadcast("changes", [ids[0]], open()?).await,
        Err(Error::State)
    ));
    let tasks = start(owner.broadcast("changes", ids, open()?).await?);
    let (la, lb) = tokio::try_join!(
        alice.broadcast_client("changes"),
        bob.broadcast_client("changes")
    )?;
    assert!(lb.next().await?.as_ref() == Some(&one));
    lb.acknowledge(1).await?;
    let two = la.next().await?.ok_or(Error::State)?;
    assert_eq!(two.position, 2);
    assert!(lb.next().await?.as_ref() == Some(&two));
    la.acknowledge(2).await?;
    lb.acknowledge(2).await?;
    assert!(lb.next().await?.is_none());
    assert_eq!(la.publish(1, b"first").await?, pa);
    assert_eq!(lb.publish(2, b"third").await?, 3);
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn asymmetric_long_delay_link_preserves_order_after_a_partition() -> Result<()> {
    use leynet_host::simulation::{Lab, Link};
    let mut lab = Lab::new(
        vec![
            Identity::from_secret([51; 32])?,
            Identity::from_secret([52; 32])?,
        ],
        3021,
    )?;
    let a = lab.peer(0, 1)?;
    let b = lab.peer(1, 0)?;
    let pair = tokio::spawn(async move {
        tokio::try_join!(a.channel("edits").open(), b.channel("edits").accept())
    });
    lab.advance(Duration::from_secs(3)).await?;
    assert!(pair.is_finished());
    let (tx, rx) = pair.await.unwrap()?;
    lab.partition(&[0], &[1])?;
    let transfer = tokio::spawn(async move {
        let write = async {
            for i in 0..4 {
                tx.send(vec![i; 16384]).await?;
            }
            Ok::<_, Error>(())
        };
        let read = async {
            for i in 0..4 {
                assert_eq!(rx.receive().await?, vec![i; 16384]);
            }
            Ok::<_, Error>(())
        };
        tokio::try_join!(write, read)?;
        Ok::<_, Error>(())
    });
    lab.advance(Duration::from_secs(1)).await?;
    assert!(!transfer.is_finished());
    lab.heal()?;
    for (from, to, delay, rate) in [(0, 1, 115, 256000), (1, 0, 65, 64000)] {
        lab.link(
            from,
            to,
            Link {
                delay: Duration::from_millis(delay),
                jitter_ms: 20,
                loss_per_mille: 25,
                duplicate_per_mille: 15,
            },
        )?;
        lab.bandwidth(from, to, rate, 32768)?;
    }
    lab.advance(Duration::from_secs(55)).await?;
    assert!(transfer.is_finished());
    transfer.await.unwrap()?;
    let trace = lab.trace()?;
    assert_eq!(trace.replay()?, lab.stats()?);
    assert!(lab.stats()?.dropped > 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn immediate_shutdown_flushes_the_last_relay_ack() -> Result<()> {
    final_receipt(true).await
}

#[tokio::test]
async fn dropping_last_peer_handle_flushes_the_final_receipt() -> Result<()> {
    final_receipt(false).await
}

async fn final_receipt(explicit: bool) -> Result<()> {
    struct NoLan;
    impl leynet_host::LocalIpProvider for NoLan {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            None
        }
    }
    let owner = ephemeral().await?;
    let guest = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .config(leynet_host::HostConfig {
            local_ip_provider: std::sync::Arc::new(NoLan),
            relay_bytes_per_second: 16384,
            ..Default::default()
        })
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let (a, b) = join(&owner, &guest).await?;
    let (tx, rx) = tokio::try_join!(a.channel("final").open(), b.channel("final").open())?;
    assert!(b.status()?.relayed);
    drop(b);
    tokio::try_join!(tx.send(b"final receipt"), async move {
        assert_eq!(rx.receive().await?, b"final receipt");
        if explicit {
            guest.shutdown().await?;
        }
        drop(rx);
        drop(guest);
        Ok::<_, Error>(())
    })?;
    Ok(())
}

/// Forwards connections to a meeting point with a delay. While `stalled`, nothing
/// that the devices send gets there, and then all of it at once. Returns the
/// address and the number of connections so far.
async fn slow_network(
    to: std::net::SocketAddr,
    stalled: tokio::sync::watch::Receiver<bool>,
) -> Result<(String, std::sync::Arc<std::sync::atomic::AtomicUsize>)> {
    use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering::Relaxed};
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::{io::AsyncReadExt, io::AsyncWriteExt, time::Instant};

    fn carry(
        mut from: OwnedReadHalf,
        mut to: OwnedWriteHalf,
        mut stalled: Option<tokio::sync::watch::Receiver<bool>>,
    ) {
        // The network holds up to 1 MiB.
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let mut buffer = vec![0; 16384];
            while let Ok(n @ 1..) = from.read(&mut buffer).await {
                let due = Instant::now() + Duration::from_millis(20);
                if tx.send((due, buffer[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some((due, data)) = rx.recv().await {
                tokio::time::sleep_until(due).await;
                if let Some(stalled) = &mut stalled {
                    let _ = stalled.wait_for(|stalled| !*stalled).await;
                }
                if to.write_all(&data).await.is_err() {
                    break;
                }
            }
        });
    }

    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = front.local_addr()?.to_string();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        while let Ok((device, _)) = front.accept().await {
            let Ok(meeting) = tokio::net::TcpStream::connect(to).await else {
                break;
            };
            count.fetch_add(1, Relaxed);
            let ((from_device, to_device), (from_meeting, to_meeting)) =
                (device.into_split(), meeting.into_split());
            carry(from_device, to_meeting, Some(stalled.clone()));
            carry(from_meeting, to_device, None);
        }
    });
    Ok((address, connections))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_piles_up_while_the_network_stands_still_does_not_overload_the_relay() -> Result<()> {
    use leynet_host::meeting::{Limits, Switch};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    struct NoLan;
    impl leynet_host::LocalIpProvider for NoLan {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            None
        }
    }
    // So little that this test fills it on any computer.
    let limit = 256 * 1024;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let meeting = listener.local_addr()?;
    let switch = Switch::new(Limits {
        bytes_per_second: limit,
        ..Limits::default()
    })?;
    tokio::spawn(async move { switch.serve(listener, None, Default::default()).await });
    let (stall, stalled) = tokio::sync::watch::channel(false);
    let (endpoint, connections) = slow_network(meeting, stalled).await?;
    let device = || {
        let identity = Identity::generate()?;
        Ok::<_, Error>(
            LeyNet::builder()
                .identity(identity)
                .namespace("com.example.workspace")
                .storage(MemoryStorage::default())
                .config(leynet_host::HostConfig {
                    stun: Some(String::new()),
                    local_ip_provider: std::sync::Arc::new(NoLan),
                    relay_bytes_per_second: limit,
                    ..Default::default()
                })
                .meeting(&endpoint)
                .build(),
        )
    };
    let (owner, member) = tokio::try_join!(device()?, device()?)?;
    let (a, b) = join(&owner, &member).await?;
    let open = |peer: &Peer| peer.channel("frames").unreliable().open();
    let (tx, rx) = tokio::try_join!(open(&a), open(&b))?;
    assert!(a.status()?.relayed && b.status()?.relayed);
    let connected = connections.load(Relaxed);

    // More updates than may go at any time. Those without room get lost.
    let flood = tokio::spawn(async move {
        loop {
            for _ in 0..8 {
                let _ = tx.send([7; 1200]).await;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let received = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = received.clone();
    let reading = tokio::spawn(async move {
        loop {
            match rx.receive().await {
                Ok(update) => seen.fetch_add(update.len(), Relaxed),
                // Late ones, from before the path changed.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
        }
    });
    let more = async |bytes: usize| {
        let goal = received.load(Relaxed) + bytes;
        let arriving = async {
            while received.load(Relaxed) < goal {
                let new = connections.load(Relaxed) - connected;
                assert_eq!(new, 0, "the meeting point ended the connection");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let arrived = tokio::time::timeout(Duration::from_secs(30), arriving).await;
        arrived.map_err(|_| Error::Expired)
    };
    more(256 * 1024).await?;
    for milliseconds in [300, 1200] {
        stall.send_replace(true);
        tokio::time::sleep(Duration::from_millis(milliseconds)).await;
        stall.send_replace(false);
        more(384 * 1024).await?;
    }
    flood.abort();
    reading.abort();
    Ok(())
}

#[tokio::test]
async fn integrated_transport_recovers_with_the_same_channel() -> Result<()> {
    use leynet_host::{DatagramCarrier, Multipath, PathPolicy, PathQuality};
    use std::net::SocketAddr;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    type Queue = Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>;
    struct Link {
        tx: Queue,
        rx: Queue,
        refuse: AtomicBool,
        carried: AtomicUsize,
    }
    impl DatagramCarrier for Link {
        fn try_send(&self, to: SocketAddr, packet: Vec<u8>) -> Result<()> {
            assert_eq!(
                to,
                leynet_host::mesh::carrier_address(leynet_host::mesh::packet_destination(&packet)?)
            );
            if self.refuse.load(Ordering::Acquire) {
                return Err(Error::NoRoute);
            }
            if ![96, 1280, 1344, 1500, 1690].contains(&packet.len()) {
                self.carried.fetch_add(1, Ordering::Relaxed);
            }
            self.tx.lock().unwrap().push_back(packet);
            Ok(())
        }
        fn try_receive(&self) -> Option<Vec<u8>> {
            self.rx.lock().unwrap().pop_front()
        }
    }
    struct Local;
    impl PathPolicy for Local {
        fn score(&self, i: usize, _: SocketAddr, _: PathQuality) -> Option<u64> {
            Some(if i == 1 { 0 } else { 100_000 })
        }
    }
    let (tx, rx) = (Queue::default(), Queue::default());
    let link = |tx, rx| {
        Arc::new(Link {
            tx,
            rx,
            refuse: false.into(),
            carried: 0.into(),
        })
    };
    let left = link(tx.clone(), rx.clone());
    let right = link(rx, tx);
    let node = |p: Arc<Link>| -> Result<_> {
        Ok(LeyNet::builder()
            .namespace("com.example.workspace")
            .identity(Identity::generate()?)
            .storage(MemoryStorage::default())
            .transport(Arc::new(Multipath::new(vec![p])?))
            .path_policy(Local)
            .build())
    };
    let (owner, member) = tokio::try_join!(node(left.clone())?, node(right.clone())?)?;
    let (a, b) = join(&owner, &member).await?;
    let (send, recv) = tokio::try_join!(
        a.channel("documents").background().open(),
        b.channel("documents").accept()
    )?;
    tokio::time::timeout(Duration::from_secs(12), async {
        for n in 0u64.. {
            send.send(n.to_be_bytes()).await?;
            assert_eq!(recv.receive().await?, n.to_be_bytes());
            if left.carried.load(Ordering::Acquire) > 0 {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(Error::State)
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    left.refuse.store(true, Ordering::Release);
    send.send(b"fallback").await?;
    assert_eq!(recv.receive().await?, b"fallback");
    let (voice, play) = tokio::try_join!(
        a.channel("voice").realtime().open(),
        b.channel("voice").realtime().accept()
    )?;
    // Realtime data expires after 150 ms, which a busy machine can exceed.
    let heard = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            voice.send(b"live").await?;
            let wait = Duration::from_millis(200);
            if let Ok(packet) = tokio::time::timeout(wait, play.receive()).await {
                return packet;
            }
        }
    });
    assert_eq!(heard.await.map_err(|_| Error::Expired)??, b"live");
    Ok(())
}

#[tokio::test]
async fn integrated_sparse_directory_and_device_bindings() -> Result<()> {
    use leynet_host::mesh::Interests;
    let owner = ephemeral().await?;
    let (a, b, c) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (one, _) = join(&owner, &a).await?;
    owner.set_interests(Interests::default()).await?;
    let (two, _) = join(&owner, &b).await?;
    let (other, _) = join(&owner, &c).await?;
    owner.bind_device("alex", one.id(), true).await?;
    owner.bind_device("alex", two.id(), true).await?;
    assert_eq!(owner.devices("alex")?.len(), 2);
    let mut graph = Interests::default();
    graph.connect(one.id(), two.id())?;
    owner.set_interests(graph).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if a.peer(two.id()).is_ok() && b.peer(one.id()).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| Error::Unavailable)?;
    assert!(a.peer(other.id()).is_err());
    assert_eq!(c.snapshot()?.peers.len(), 1);
    owner.revoke(one.id()).await?;
    assert_eq!(owner.devices("alex")?, vec![two.id()]);
    Ok(())
}

#[tokio::test]
async fn integrated_recovery_after_restart() -> Result<()> {
    use leynet_host::{Operation, Problem, Retry};
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("network");
    let owner = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([29; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(&home)?)
            .build())
    };
    let net = owner()?.await?;
    let client = ephemeral().await?;
    let (p, remote) = join(&net, &client).await?;
    net.recovery()
        .stage("job", "documents", [p.id()], b"persisted")
        .await?;
    net.recovery()
        .transfer("upload", p.id(), "files", tmp.path().join("source"), None)
        .await?;
    net.shutdown().await?;
    let net = owner()?.await?;
    let book = net.recovery();
    let jobs = book.unresolved().await?;
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].operation, Operation::Publication);
    assert_eq!(jobs[1].operation, Operation::Transfer);
    assert_eq!(jobs[0].retry, Retry::Resume);
    assert!(book.retire("job").await.is_err());
    let job = book.publication("job").await?;
    assert!(book.publication("job").await.is_err());
    let (group, receiver) = tokio::try_join!(
        net.open_group("documents", [p.id()]),
        remote.channel("documents").accept()
    )?;
    assert!(job.deliver(&group).await?.receipt().complete());
    assert_eq!(receiver.receive().await?, b"persisted");
    book.retire("job").await?;
    assert_eq!(book.unresolved().await?.len(), 1);
    assert_eq!(
        Problem::explain(Operation::Command, "edit", &Error::DeliveryUncertain).retry,
        Retry::SameRequest
    );
    let restored_peer = net.peer(p.id())?;
    let (writer, mut service) = tokio::try_join!(
        restored_peer.service_client("edit"),
        remote.listen_service("edit")
    )?;
    for n in 1..=2 {
        let (reply, applied) = tokio::try_join!(
            writer.submit("edit", b"append", Duration::from_secs(5)),
            async {
                service
                    .accept()
                    .await?
                    .apply(tmp.path().join("state"), |s, c| Ok([s, c].concat()))
                    .await
            }
        )?;
        assert_eq!(reply, applied);
        assert_eq!(reply.sequence, n);
    }
    Ok(())
}

#[tokio::test]
async fn integrated_broadcast_journal_epoch_and_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("topic");
    let (owner, a, b) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (pa, peer) = join(&owner, &a).await?;
    let (pb, _) = join(&owner, &b).await?;
    let topic = owner
        .broadcast("docs", [pa.id()], FileStorage::open_broadcast(&path)?)
        .await?;
    let serving = topic.clone();
    let task = tokio::spawn(async move { serving.run().await });
    let client = peer.broadcast_client("docs").await?;
    for n in 1..=3 {
        assert_eq!(client.send("writes", [n as u8]).await?, n);
        assert_eq!(topic.lag()?.1[&pa.id()], 1);
        let resources = owner.resources().await?;
        assert!(resources.iter().any(|r| matches!(
            r.resource,
            leynet_host::ResourceKind::ReaderLag
        ) && r.topic.as_deref() == Some("docs")
            && r.peer == Some(pa.id().text())
            && r.used == 1));
        let before = std::fs::metadata(path.join("broadcast.bin"))?.len();
        client.acknowledge(n).await?;
        assert_eq!(
            std::fs::metadata(path.join("broadcast.bin"))?.len() - before,
            53
        );
    }
    drop(client);
    task.abort();
    let _ = task.await;
    drop(topic);
    let topic = owner
        .broadcast("docs", [pa.id()], FileStorage::open_broadcast(&path)?)
        .await?;
    assert_eq!(topic.lag()?.0, 3);
    let next = topic.next_epoch([pa.id(), pb.id()]).await?;
    assert_eq!(next.epoch(), 1);
    drop(next);
    assert!(
        owner
            .broadcast("docs", [pa.id()], FileStorage::open_broadcast(&path)?)
            .await
            .is_err()
    );
    let restored = owner
        .broadcast_at(
            "docs",
            1,
            [pa.id(), pb.id()],
            FileStorage::open_broadcast(&path)?,
        )
        .await?;
    assert_eq!(restored.lag()?.0, 0);
    Ok(())
}

#[tokio::test]
async fn integrated_delegation_counts_people_and_survives_rotation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("authority");
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([85; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(&dir)?)
            .build())
    };
    let owner = build()?.await?;
    let (a, b, c) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (pa, va) = join(&owner, &a).await?;
    let (pb, vb) = join(&owner, &b).await?;
    let (pc, _) = join(&owner, &c).await?;
    owner.bind_device("user", pc.id(), false).await?;
    owner.bind_device("alice", pa.id(), true).await?;
    for independent in [false, true] {
        owner
            .bind_device(if independent { "bob" } else { "alice" }, pb.id(), true)
            .await?;
        let replacement = ephemeral().await?;
        let code = owner.invite_with_access(Access::Full).await?;
        let old = pc.id();
        let (vote1, vote2, decision, pair) = tokio::join!(
            va.review_trust(|request| async move { request.replacement_for == Some(old) }),
            vb.review_trust(|request| async move { request.replacement_for == Some(old) }),
            async { owner.review().await?.delegated(2, Some(old)).await },
            replacement.pair(code)
        );
        vote1?;
        vote2?;
        if !independent {
            assert!(matches!(decision, Err(Error::Denied)));
            assert!(pair.is_err());
            assert_eq!(owner.devices("user")?, [old]);
        } else {
            pair?;
            let new = decision?.id();
            owner
                .set_interests(leynet_host::Interests::default())
                .await?;
            owner.shutdown().await?;
            let reopened = build()?.await?;
            assert_eq!(reopened.devices("user")?, [new]);
            assert_eq!(reopened.revoked()?, [old]);
            let mut changed = leynet_host::Interests::default();
            changed.connect(new, pa.id())?;
            reopened.shutdown().await?;
            assert!(
                LeyNet::builder()
                    .identity(Identity::from_secret([85; 32])?)
                    .namespace("com.example.workspace")
                    .storage(FileStorage::open(&dir)?)
                    .interests(changed)
                    .config(leynet_host::HostConfig::default())
                    .build()
                    .await
                    .is_err()
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn integrated_unconfirmed_writer_requires_exact_replay() -> Result<()> {
    use leynet_host::{Operation, Retry};
    let sender = ephemeral().await?;
    let receiver = ephemeral().await?;
    let (outbound, inbound) = join(&sender, &receiver).await?;
    let (client, mut listener) = tokio::try_join!(
        outbound.service_client("edit"),
        inbound.listen_service("edit")
    )?;
    let timeout = Duration::from_secs(10);
    // An invalid length is rejected before the end marker, so the
    // responder can observe cancellation. A plausible length with an
    // invalid receipt digest is rejected after consuming the end marker.
    for invalid in [&b"short"[..], &[0; 76][..]] {
        let (response, reply) = tokio::join!(client.submit("writer", b"edit", timeout), async {
            listener.accept().await?.respond(invalid).await
        });
        if invalid.len() == 76 || !matches!(reply, Err(Error::Cancelled)) {
            reply?;
        }
        assert!(matches!(response, Err(Error::ServiceReply)));
        let diagnostics = sender.diagnostics()?;
        let problem = diagnostics.problems.last().unwrap();
        assert_eq!(problem.operation, Operation::Command);
        assert_eq!(problem.retry, Retry::SameRequest);
        assert_eq!(problem.cause, "unconfirmed");
    }
    let jobs = sender.recovery().unresolved().await?;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].operation, Operation::Command);
    assert_eq!(jobs[0].retry, Retry::SameRequest);
    assert!(matches!(
        client.submit("writer", b"different", timeout).await,
        Err(Error::DeliveryUncertain)
    ));
    assert!(matches!(
        client.submit("other", b"different", timeout).await,
        Err(Error::Denied)
    ));
    let tmp = tempfile::tempdir()?;
    let (receipt, applied) = tokio::try_join!(client.submit("writer", b"edit", timeout), async {
        listener
            .accept()
            .await?
            .apply(tmp.path().join("state"), |_, input| Ok(input.to_vec()))
            .await
    })?;
    assert_eq!(receipt, applied);
    assert_eq!(receipt.sequence, 1);
    assert!(sender.recovery().unresolved().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn lifecycle_topic_survives_bad_membership_lost_reader_and_restart() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("authority");
    let log = temp.path().join("topic");
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([89; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(&dir)?)
            .build())
    };
    let owner = build()?.await?;
    let (a, b) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (first, peer) = join(&owner, &a).await?;
    let (lost, _) = join(&owner, &b).await?;
    let ids = [first.id(), lost.id()];
    let topic = owner
        .broadcast("edits", ids, FileStorage::open_broadcast(&log)?)
        .await?;
    let serve = topic.clone();
    let service = tokio::spawn(async move { serve.run().await });
    let client = peer.broadcast_client("edits").await?;
    assert!(topic.advance([Identity::generate()?.id]).await.is_err());
    assert_eq!(client.send("editor", b"one").await?, 1);
    assert!(topic.advance([first.id()]).await.is_err());
    b.shutdown().await?;
    owner.revoke(lost.id()).await?;
    assert_eq!(topic.lag()?.1.len(), 1);
    assert!(topic.advance([first.id()]).await.is_err());
    assert_eq!(client.next().await?.unwrap().payload, b"one");
    client.acknowledge(1).await?;
    assert_eq!(client.send("editor", b"two").await?, 2);
    client.acknowledge(2).await?;
    drop(client);
    service.abort();
    let _ = service.await;
    drop(topic);
    owner.shutdown().await?;
    let owner = build()?.await?;
    let old = owner
        .broadcast("edits", ids, FileStorage::open_broadcast(&log)?)
        .await?;
    assert_eq!(old.lag()?.1.len(), 1);
    let next = old.advance([first.id()]).await?;
    assert_eq!(next.epoch(), 1);
    assert!(old.lag().is_err());
    assert_eq!(next.lag()?.0, 0);
    Ok(())
}

#[tokio::test]
async fn lifecycle_administrative_succession_preserves_accounts_and_fences_old_owner() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let build = |seed, folder: &str| -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([seed; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(dir.path().join(folder))?)
            .build())
    };
    let old = build(90, "old")?.await?;
    let new = build(91, "new")?.await?;
    let member = ephemeral().await?;
    let (successor, previous) = join(&old, &new).await?;
    let (device, _) = join(&old, &member).await?;
    old.bind_device("design", device.id(), true).await?;
    assert!(old.retire_owner(Identity::generate()?.id).await.is_err());
    let card = new.contact_card()?;
    let source = || FileStorage::open(dir.path().join("old"));
    old.retire_owner(successor.id()).await?;
    assert!(old.invite().await.is_err());
    assert!(matches!(build(90, "old")?.await, Err(Error::Denied)));
    assert!(member.assume_ownership(source()?).await.is_err());
    new.assume_ownership(source()?).await?;
    assert_eq!(new.contact_card()?, card);
    assert_eq!(new.devices("design")?, [device.id()]);
    assert!(new.revoked()?.contains(&previous.id()));
    assert!(member.follow_owner(device.id(), &card).await.is_err());
    member.follow_owner(previous.id(), &card).await?;
    new.shutdown().await?;
    let new = build(91, "new")?.await?;
    let a = new.account_peer("design")?;
    let b = member.peer(successor.id())?;
    let (tx, rx) = tokio::try_join!(
        a.channel("documents").reliable().ordered().open(),
        b.channel("documents").reliable().ordered().open()
    )?;
    tx.send(b"after").await?;
    assert_eq!(rx.receive().await?, b"after");
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn lifecycle_partition_reader_loss_resource_exhaustion_and_epoch_crash() -> Result<()> {
    use leynet_host::simulation::{Lab, StorageFaults, WriteFault};
    let mut lab = Lab::new(
        (91..=93)
            .map(|n| Identity::from_secret([n; 32]))
            .collect::<Result<_>>()?,
        187,
    )?;
    let owner = lab.host(0)?;
    let live = lab.peer(0, 1)?.id();
    let lost = lab.peer(0, 2)?.id();
    let publisher = lab.peer(1, 0)?;
    let temp = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    let open = || FileStorage::open_broadcast(temp.path().join("replica"));
    let topic = owner
        .broadcast("replica", [live, lost], faults.wrap(open()?))
        .await?;
    let t = topic.clone();
    let service = tokio::spawn(async move { t.run().await });
    let limit = Duration::from_secs(12);
    let client = lab
        .run_until(limit, publisher.broadcast_client("replica"))
        .await?;
    lab.partition(&[2], &[0, 1])?;
    lab.run_until(limit, async {
        assert_eq!(client.publish(1, b"only once").await?, 1);
        assert_eq!(client.next().await?.ok_or(Error::State)?.position, 1);
        client.acknowledge(1).await
    })
    .await?;
    assert_eq!(topic.lag()?.1[&lost], 1);
    assert!(matches!(topic.advance([live]).await, Err(Error::State)));
    topic.evict(lost).await?;
    lab.reset(2)?;
    lab.heal()?;
    faults.capacity(Some(32))?;
    assert!(matches!(topic.advance([live]).await, Err(Error::Capacity)));
    assert_eq!(topic.lag()?.0, 1);
    faults.capacity(None)?;
    assert_eq!(
        lab.run_until(limit, client.publish(1, b"only once"))
            .await?,
        1
    );
    assert!(lab.run_until(limit, client.next()).await?.is_none());
    faults.interrupt(0, WriteFault::AfterCommit)?;
    assert!(matches!(
        topic.advance([live]).await,
        Err(Error::DeliveryUncertain)
    ));
    assert!(matches!(topic.lag(), Err(Error::DeliveryUncertain)));
    service.abort();
    let _ = service.await;
    drop(topic);
    drop(client);
    let resumed = owner.broadcast_at("replica", 1, [live], open()?).await?;
    assert_eq!(resumed.lag()?.0, 0);
    lab.rebind(1)?;
    let t = resumed.clone();
    let service = tokio::spawn(async move { t.run().await });
    lab.run_until(limit, async {
        let client = publisher.broadcast_client_at("replica", 1).await?;
        assert_eq!(client.publish(1, b"after restart").await?, 1);
        assert_eq!(
            client.next().await?.ok_or(Error::State)?.payload,
            b"after restart"
        );
        client.acknowledge(1).await
    })
    .await?;
    assert_eq!(resumed.lag()?.1[&live], 0);
    assert_eq!(lab.trace()?.replay()?, lab.stats()?);
    service.abort();
    Ok(())
}

#[tokio::test]
async fn lifecycle_revoke_persists_receipts_and_retires_blocked_jobs() -> Result<()> {
    use leynet_host::{Delivery, Retry};
    let dir = tempfile::tempdir()?;
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([88; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(dir.path().join("profile"))?)
            .build())
    };
    let owner = build()?.await?;
    let member = ephemeral().await?;
    let (peer, _) = join(&owner, &member).await?;
    let id = peer.id();
    owner.bind_device("red", id, true).await?;
    let book = owner.recovery();
    drop(book.stage("out", "updates", [id], b"queued").await?);
    drop(
        book.transfer("in", id, "payload", dir.path().join("incoming"), Some(1024))
            .await?,
    );
    owner.revoke(id).await?;
    owner.shutdown().await?;
    let owner = build()?.await?;
    let book = owner.recovery();
    assert!(owner.devices("red")?.is_empty());
    assert_eq!(owner.pressure()?.blocked, 1);
    let pending = book.unresolved().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].retry, Retry::Never);
    assert_eq!(pending[0].key, "in");
    let receipt = book.publication("out").await?.receipt();
    assert_eq!(receipt.recipients[&id.text()], Delivery::Revoked);
    assert!(!receipt.complete());
    book.retire("in").await?;
    book.retire("out").await?;
    assert!(book.unresolved().await?.is_empty());
    assert_eq!(owner.pressure()?.jobs, 0);
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test]
async fn continuity_succession_while_offline_is_atomic_and_preserves_pins() -> Result<()> {
    use leynet_host::{
        Delivery,
        simulation::{StorageFaults, WriteFault},
    };
    let dir = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    let member_dir = dir.path().join("member");
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([56; 32])?)
            .namespace("com.example.workspace")
            .storage(faults.wrap(FileStorage::open(&member_dir)?))
            .build())
    };
    let source = || FileStorage::open(dir.path().join("source"));
    let owner = LeyNet::builder()
        .identity(Identity::from_secret([55; 32])?)
        .namespace("com.example.workspace")
        .storage(source()?)
        .build()
        .await?;
    let new = LeyNet::builder()
        .identity(Identity::from_secret([54; 32])?)
        .namespace("com.example.workspace")
        .storage(FileStorage::open(dir.path().join("next"))?)
        .build()
        .await?;
    let member = build()?.await?;
    let (successor, previous) = join(&owner, &new).await?;
    join(&owner, &member).await?;
    member.shutdown().await?;
    owner.retire_owner(successor.id()).await?;
    new.assume_ownership(source()?).await?;
    let card = new.contact_card()?;
    let old = previous.id();
    let member = build()?.await?;
    let book = member.recovery();
    let job = book.stage("queued", "offline", [old], &[37; 32768]).await?;
    assert!(member.follow_owner(old, &card).await.is_err());
    assert!(book.abandon("queued").await.is_err());
    drop(job);
    let manifest = member_dir.join("network.json");
    let objects = || -> std::io::Result<Vec<_>> {
        Ok(std::fs::read_dir(&member_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("network.payload.")
            })
            .collect())
    };
    assert!(std::fs::metadata(&manifest)?.len() < 4096);
    assert_eq!(objects()?.len(), 1);
    {
        faults.interrupt(0, WriteFault::BeforeCommit)?;
        assert!(member.follow_owner(old, &card).await.is_err());
        member.shutdown().await?;
    }
    let member = build()?.await?;
    assert_eq!(
        member
            .recovery()
            .publication("queued")
            .await?
            .receipt()
            .recipients[&old.text()],
        Delivery::Pending
    );
    faults.interrupt(0, WriteFault::AfterCommit)?;
    assert!(member.follow_owner(old, &card).await.is_err());
    member.shutdown().await?;
    let member = build()?.await?;
    member.peer(successor.id())?;
    assert!(member.peer(old).is_err());
    let receipt = member.recovery().publication("queued").await?.receipt();
    assert_eq!(receipt.recipients.len(), 1);
    assert_eq!(receipt.recipients[&old.text()], Delivery::Revoked);
    assert!(member.recovery().unresolved().await?.is_empty());
    member.recovery().retire("queued").await?;
    assert!(objects()?.is_empty());
    member
        .recovery()
        .stage("new", "offline", [successor.id()], &[88; 32768])
        .await?;
    member.shutdown().await?;
    std::fs::write(objects()?[0].path(), b"LNP1damaged")?;
    assert!(build()?.await.is_err());
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test]
async fn continuity_receipt_across_crashed_confirmation_and_epoch_restart() -> Result<()> {
    use leynet_host::{
        Retry,
        simulation::{StorageFaults, WriteFault},
    };
    let dir = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    let open = || FileStorage::open_broadcast(dir.path().join("log"));
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([51; 32])?)
            .namespace("com.example.workspace")
            .storage(faults.wrap(FileStorage::open(dir.path().join("member"))?))
            .build())
    };
    let owner = ephemeral().await?;
    let member = build()?.await?;
    let (pa, peer) = join(&owner, &member).await?;
    let log = owner.broadcast("docs", [pa.id()], open()?).await?;
    let t = log.clone();
    let task = tokio::spawn(async move { t.run().await });
    let client = peer.broadcast_client("docs").await?;
    faults.interrupt(1, WriteFault::BeforeCommit)?;
    assert!(matches!(
        client.send("writes", b"once").await,
        Err(Error::DeliveryUncertain)
    ));
    drop(client);
    member.shutdown().await?;
    let member = build()?.await?;
    let peer = member.peer(peer.id())?;
    let client = peer.broadcast_client("docs").await?;
    assert_eq!(client.next().await?.ok_or(Error::State)?.payload, b"once");
    client.acknowledge(1).await?;
    drop(client);
    task.abort();
    let _ = task.await;
    let mut current = log;
    for _ in 0..8 {
        current = current.next_epoch([pa.id()]).await?;
    }
    drop(current);
    let log = owner.broadcast_at("docs", 8, [pa.id()], open()?).await?;
    let task = tokio::spawn(async move { log.run().await });
    let client = peer.broadcast_client_at("docs", 8).await?;
    for key in ["writes", "fresh"] {
        assert!(matches!(
            client.send(key, b"next").await,
            Err(Error::Superseded)
        ));
    }
    let pending = member.recovery().unresolved().await?;
    assert_eq!(pending[0].epoch, Some(0));
    assert!(pending[0].can_abandon && !pending[0].can_retire);
    let problem = member.diagnostics()?.problems.pop().ok_or(Error::State)?;
    assert_eq!(problem.retry, Retry::SameRequest);
    assert_eq!(problem.action, pending[0].action);
    assert_eq!(client.reconcile_epoch("writes", 0).await?, Some(1));
    assert!(member.recovery().unresolved().await?.is_empty());
    assert_eq!(client.send("fresh", b"next").await?, 1);
    task.abort();
    Ok(())
}

#[tokio::test]
async fn continuity_cancel_at_receipt_barrier_then_advance_or_abandon() -> Result<()> {
    // Stop exactly after the sequencer has accepted the RPC but before
    // entering its append transaction. No sleeps or timeout races.
    for (age, depth) in [(1, 1), (2, 1), (3, 3), (4, 3)] {
        let (owner, member) = tokio::try_join!(ephemeral(), ephemeral())?;
        let (inbound, peer) = join(&owner, &member).await?;
        let log = owner
            .broadcast("draft", [inbound.id()], MemoryStorage::default())
            .await?;
        let (mut listener, client) = tokio::try_join!(
            inbound.listen_service("leynet.broadcast.v1.draft"),
            peer.broadcast_client("draft")
        )?;
        let send = tokio::spawn(async move { client.send("key", b"not committed").await });
        let request = listener.accept().await?;
        send.abort();
        assert!(send.await.is_err_and(|e| e.is_cancelled()));
        drop(request);
        drop(listener);
        assert!(member.recovery().retire("key").await.is_err());
        assert!(log.advance_with_history([inbound.id()], 33).await.is_err());
        let mut next = log;
        for _ in 0..age {
            next = next.advance_with_history([inbound.id()], depth).await?;
        }
        let service = tokio::spawn(async move { next.run().await });
        let client = peer.broadcast_client_at("draft", age as u64).await?;
        if age > depth {
            assert!(matches!(
                client.reconcile_epoch("key", 0).await,
                Err(Error::DeliveryUncertain)
            ));
            assert_eq!(member.recovery().unresolved().await?.len(), 1);
            member.recovery().abandon("key").await?;
        } else if age == 1 {
            assert_eq!(client.reconcile_previous("key").await?, None);
        } else {
            assert_eq!(client.reconcile_epoch("key", 0).await?, None);
        }
        assert_eq!(client.send("key", b"explicit retry").await?, 1);
        service.abort();
        let (mut listener, service) = tokio::try_join!(
            inbound.listen_service("command"),
            peer.service_client("command")
        )?;
        let send = tokio::spawn(async move {
            service
                .submit("cmd", b"operation", Duration::from_secs(10))
                .await
        });
        let request = listener.accept().await?;
        send.abort();
        assert!(send.await.is_err_and(|e| e.is_cancelled()));
        drop(request);
        member.recovery().abandon("cmd").await?;
        assert!(member.recovery().unresolved().await?.is_empty());
    }
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn continuity_virtual_cancel_partition_replace_reader_and_recover_lost_epoch_commit()
-> Result<()> {
    use leynet_host::simulation::{Lab, StorageFaults, WriteFault};
    let mut lab = Lab::new(
        (61..=63)
            .map(|n| Identity::from_secret([n; 32]))
            .collect::<Result<_>>()?,
        609,
    )?;
    let limit = Duration::from_secs(30);
    let owner = lab.host(0)?;
    let member = lab.host(1)?;
    let inbound = lab.peer(0, 1)?;
    let writer = lab.peer(1, 0)?;
    let lost = lab.peer(0, 2)?.id();
    let tmp = tempfile::tempdir()?;
    let open = || FileStorage::open_broadcast(tmp.path().join("topic"));
    let faults = StorageFaults::default();
    let topic = owner
        .broadcast("sync", [inbound.id(), lost], faults.wrap(open()?))
        .await?;
    let (mut listener, client) = lab
        .run_until(limit, async {
            tokio::try_join!(
                inbound.listen_service("leynet.broadcast.v1.sync"),
                writer.broadcast_client("sync")
            )
        })
        .await?;
    let send = tokio::spawn(async move { client.send("pending", b"cancel at accept").await });
    let request = lab.run_until(limit, listener.accept()).await?;
    lab.partition(&[1, 2], &[0])?;
    send.abort();
    assert!(send.await.is_err_and(|e| e.is_cancelled()));
    drop(request);
    drop(listener);
    assert_eq!(member.recovery().unresolved().await?[0].epoch, Some(0));
    topic.evict(lost).await?;
    faults.interrupt(0, WriteFault::AfterCommit)?;
    assert!(matches!(
        topic.advance([inbound.id()]).await,
        Err(Error::DeliveryUncertain)
    ));
    drop(topic);
    lab.reset(1)?;
    lab.heal()?;
    let recovered = owner
        .broadcast_at("sync", 1, [inbound.id()], open()?)
        .await?;
    let mut recovered = recovered;
    for _ in 0..3 {
        recovered = recovered.next_epoch([inbound.id()]).await?;
    }
    drop(recovered);
    let recovered = owner
        .broadcast_at("sync", 4, [inbound.id()], open()?)
        .await?;
    let handle = tokio::spawn(async move { recovered.run().await });
    lab.run_until(limit, async {
        let next = writer.broadcast_client_at("sync", 4).await?;
        assert!(next.reconcile_previous("pending").await.is_err());
        let inventory = member.recovery().inventory().await?;
        let item = &inventory.items[0];
        assert_eq!(item.details.name.as_deref(), Some("sync"));
        assert_eq!(item.details.peer, Some(writer.id().text()));
        assert_eq!(
            next.reconcile_epoch(&item.key, item.details.epoch.ok_or(Error::State)?)
                .await?,
            None
        );
        assert_eq!(next.send("fresh", b"one").await?, 1);
        assert_eq!(next.next().await?.ok_or(Error::State)?.payload, b"one");
        next.acknowledge(1).await?;
        assert!(next.next().await?.is_none());
        Ok(())
    })
    .await?;
    assert!(member.recovery().unresolved().await?.is_empty());
    assert_eq!(lab.trace()?.replay()?, lab.stats()?);
    handle.abort();
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test]
async fn continuity_inline_upgrade_preflight_and_shared_object_lifetime() -> Result<()> {
    use leynet_host::simulation::StorageFaults;
    struct Inline(FileStorage);
    impl Storage for Inline {
        fn load(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, data: &[u8]) -> Result<()> {
            self.0.commit(data)
        }
    }
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("storage");
    let open = || FileStorage::open(&path);
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .namespace("com.example.workspace")
            .identity(Identity::from_secret([96; 32])?))
    };
    let owner = build()?.storage(Inline(open()?)).build().await?;
    let member = ephemeral().await?;
    let (peer, _) = join(&owner, &member).await?;
    let id = peer.id();
    let payload = [19; 32768];
    owner.recovery().stage("a", "same", [id], &payload).await?;
    owner.shutdown().await?;
    let manifest = path.join("network.json");
    let prior = std::fs::read(&manifest)?;
    assert!(prior.len() > payload.len());
    let objects = || -> std::io::Result<usize> {
        Ok(std::fs::read_dir(&path)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("network.payload.")
            })
            .count())
    };
    let faults = StorageFaults::default();
    let owner = build()?.storage(faults.wrap(open()?)).build().await?;
    let book = owner.recovery();
    faults.capacity(Some(32))?;
    assert!(matches!(
        book.stage("b", "same", [id], &payload).await,
        Err(Error::Capacity)
    ));
    assert_eq!(std::fs::read(&manifest)?, prior);
    assert_eq!(objects()?, 0);
    faults.capacity(None)?;
    book.stage("b", "same", [id], &payload).await?;
    assert!(std::fs::metadata(&manifest)?.len() < 4096);
    assert_eq!(objects()?, 1);
    book.abandon("a").await?;
    assert_eq!(objects()?, 1);
    owner.shutdown().await?;
    assert!(build()?.storage(Inline(open()?)).build().await.is_err());
    let owner = build()?.storage(open()?).build().await?;
    assert_eq!(owner.recovery().unresolved().await?[0].key, "b");
    owner.recovery().abandon("b").await?;
    assert_eq!(objects()?, 0);
    Ok(())
}

#[tokio::test]
async fn integration_inventory_pressure_reopen_and_retire_owner() -> Result<()> {
    use leynet_host::{Delivery, WorkState};
    let tmp = tempfile::tempdir()?;
    let build = |seed, dir: &str| -> Result<_> {
        Ok(LeyNet::builder()
            .namespace("com.example.workspace")
            .identity(Identity::from_secret([seed; 32])?)
            .storage(FileStorage::open(tmp.path().join(dir))?)
            .build())
    };
    let old = build(151, "old")?.await?;
    let gone = ephemeral().await?;
    let new = build(152, "new")?.await?;
    let (first, _) = join(&old, &gone).await?;
    let (second, _) = join(&old, &new).await?;
    let book = old.recovery();
    for i in 0..128 {
        book.stage(&format!("job-{i}"), "docs", [first.id()], b"x")
            .await?;
    }
    assert!(matches!(
        book.stage("another", "docs", [second.id()], b"y").await,
        Err(Error::Capacity)
    ));
    old.revoke(first.id()).await?;
    assert!(book.unresolved().await?.is_empty());
    let inventory = book.inventory().await?;
    assert_eq!((inventory.live_jobs, inventory.reclaimable), (128, 128));
    old.shutdown().await?;
    let old = build(151, "old")?.await?;
    let book = old.recovery();
    book.set_archive_limit(0).await?;
    assert_eq!(book.inventory().await?.reclaimable, 0);
    assert!(matches!(
        book.stage("more", "docs", [second.id()], b"y").await,
        Err(Error::Capacity)
    ));
    assert!(book.abandon("job-0").await.is_err());
    assert!(old.retire_owner(second.id()).await.is_err());
    book.set_archive_limit(128).await?;
    let held = book.publication("job-0").await?;
    assert!(
        old.resources()
            .await?
            .iter()
            .any(|r| matches!(r.resource, leynet_host::ResourceKind::JobLeases) && r.used == 1)
    );
    assert!(book.archive("job-0").await.is_err());
    book.stage("another", "docs", [second.id()], b"y").await?;
    let inv = book.inventory().await?;
    assert_eq!(inv.live_jobs, 2);
    assert_eq!(
        inv.items
            .iter()
            .filter(|i| i.state == WorkState::Archived
                && i.details.recipients.get(&first.id().text()) == Some(&Delivery::Revoked))
            .count(),
        127
    );
    assert!(old.retire_owner(second.id()).await.is_err());
    drop(held);
    book.abandon("another").await?;
    old.shutdown().await?;
    let old = build(151, "old")?.await?;
    assert_eq!(old.recovery().inventory().await?.items.len(), 128);
    old.retire_owner(second.id()).await?;
    new.assume_ownership(FileStorage::open(tmp.path().join("old"))?)
        .await?;
    assert!(new.recovery().inventory().await?.items.is_empty());
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test]
async fn integration_archive_is_atomic_and_bounded() -> Result<()> {
    use leynet_host::{
        WorkState,
        simulation::{StorageFaults, WriteFault},
    };
    let tmp = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    let build = || -> Result<_> {
        Ok(LeyNet::builder()
            .namespace("com.example.workspace")
            .identity(Identity::from_secret([155; 32])?)
            .storage(faults.wrap(FileStorage::open(tmp.path().join("data"))?))
            .build())
    };
    let owner = build()?.await?;
    let member = ephemeral().await?;
    let (peer, _) = join(&owner, &member).await?;
    let book = owner.recovery();
    book.set_archive_limit(1).await?;
    for key in ["a", "b"] {
        book.stage(key, "docs", [peer.id()], &[3; 8192]).await?;
    }
    owner.revoke(peer.id()).await?;
    faults.interrupt(0, WriteFault::BeforeCommit)?;
    assert!(book.archive("a").await.is_err());
    owner.shutdown().await?;
    let owner = build()?.await?;
    let book = owner.recovery();
    assert_eq!(book.inventory().await?.live_jobs, 2);
    book.archive("a").await?;
    faults.interrupt(0, WriteFault::AfterCommit)?;
    assert!(book.archive("b").await.is_err());
    owner.shutdown().await?;
    let owner = build()?.await?;
    let book = owner.recovery();
    let inv = book.inventory().await?;
    assert_eq!(inv.items.len(), 1);
    assert_eq!(inv.items[0].key, "b");
    assert_eq!(inv.items[0].state, WorkState::Archived);
    assert!(book.publication("b").await.is_err());
    assert!(book.set_archive_limit(129).await.is_err());
    let manifest = tmp.path().join("data/network.json");
    let mut invalid: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest)?).unwrap();
    assert_eq!(invalid["format_version"], 1);
    book.retire("b").await?;
    assert!(book.inventory().await?.items.is_empty());
    owner.shutdown().await?;
    invalid["lifecycle"]["archive"][0]["details"]["recipients"][peer.id().text()] =
        "pending".into();
    std::fs::write(manifest, serde_json::to_vec(&invalid).unwrap())?;
    assert!(matches!(build()?.await, Err(Error::Configuration)));
    Ok(())
}

#[tokio::test]
async fn integration_conditions_preserve_live_channels_and_user_policy() -> Result<()> {
    use leynet_host::{NetworkConditions, PathPreferences, ResourceKind};
    let (a, b) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (left, right) = join(&a, &b).await?;
    let (tx, rx) = tokio::try_join!(left.channel("docs").open(), right.channel("docs").open())?;
    let initial = a.pressure()?.rate_limit;
    let hints = NetworkConditions {
        generation: 2,
        thermal_pressure: true,
        metered: 1,
        weights: [1, 2, 16],
        channel_kinds: 254,
        ..Default::default()
    };
    a.set_conditions(hints)?;
    let user = PathPreferences {
        metered: 2,
        history: 128,
        ..Default::default()
    };
    a.set_path_preferences(user)?;
    let pressure = a.pressure()?;
    assert!(pressure.preferences.low_power);
    assert_eq!(pressure.preferences.history, 32);
    assert_eq!(pressure.preferences.metered, 3);
    assert!(pressure.rate_limit < initial);
    assert!(matches!(
        a.set_conditions(NetworkConditions::default()),
        Err(Error::Superseded)
    ));
    assert!(
        a.set_conditions(NetworkConditions {
            weights: [17, 1, 1],
            ..hints
        })
        .is_err()
    );
    assert_eq!(a.pressure()?.conditions, hints);
    assert!(matches!(
        left.channel("other").open().await,
        Err(Error::Denied)
    ));
    tx.send(b"still connected").await?;
    assert_eq!(rx.receive().await?, b"still connected");
    assert!(
        a.resources()
            .await?
            .iter()
            .any(|r| matches!(r.resource, ResourceKind::PeerChannels)
                && r.peer == Some(left.id().text())
                && r.used == 1)
    );
    a.set_rate_limit(32768)?;
    a.set_conditions(NetworkConditions {
        generation: 3,
        ..Default::default()
    })?;
    assert_eq!(a.pressure()?.preferences, user);
    assert_eq!(a.pressure()?.rate_limit, 32768);
    a.set_rate_limit(0)?;
    assert_eq!(a.pressure()?.rate_limit, initial);
    Ok(())
}

#[tokio::test]
async fn experience_rearm_after_capacity_and_platform_pauses() -> Result<()> {
    use leynet_host::{ConnectionState, DeploymentProfile, NetworkConditions, PeerLimits};
    let a = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .profile(DeploymentProfile::Constrained)
        .build()
        .await?;
    let b = ephemeral().await?;
    let (p, q) = join(&a, &b).await?;
    let mut listener = a.listen("docs").allow([p.id()]);
    let mut pairs = Vec::new();
    for index in 0..a.resource_budget().channels_per_peer {
        let name = format!("busy-{index}");
        pairs.push(tokio::try_join!(
            p.channel(&name).open(),
            q.channel(&name).open()
        )?);
    }
    for _ in 0..2 {
        assert!(matches!(listener.accept().await, Err(Error::Capacity)));
    }
    assert_eq!(p.connectivity()?.state, ConnectionState::Busy);
    for (left, right) in pairs {
        left.close().await;
        right.close().await;
    }
    p.set_limits(PeerLimits {
        channel_kinds: 254,
        bytes_per_second: 32768,
    })?;
    assert_eq!(p.connectivity()?.state, ConnectionState::Paused);
    assert_eq!(p.connectivity()?.rate_ceiling, 32768);
    assert!(matches!(listener.accept().await, Err(Error::Denied)));
    p.set_limits(Default::default())?;
    a.set_conditions(NetworkConditions {
        channel_kinds: 254,
        ..Default::default()
    })?;
    assert!(matches!(listener.accept().await, Err(Error::Denied)));
    let mut pending = Box::pin(listener.accept_when_ready());
    assert!(futures_util::poll!(&mut pending).is_pending());
    a.set_conditions(Default::default())?;
    let (rx, tx) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::try_join!(pending, q.channel("docs").open())
    })
    .await
    .map_err(|_| Error::Expired)??;
    tx.send(b"resumed").await?;
    assert_eq!(rx.receive().await?, b"resumed");
    assert_eq!(p.connectivity()?.state, ConnectionState::Connected);
    Ok(())
}

/// People see whether a member could go on without the owner, and whether it
/// could restart, before either happens.
#[cfg(feature = "simulation")]
#[tokio::test(flavor = "multi_thread")]
async fn health_explains_offline_and_restart_readiness() -> Result<()> {
    use leynet_host::{HealthState, NoticeCode, RestartReadiness, simulation::StorageFaults};
    let folder = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    faults.refuse_directory(true)?;
    let owner = ephemeral().await?;
    let member = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(faults.wrap(leynet_host::FileStorage::open(folder.path().join("net"))?))
        .build()
        .await?;
    let codes = |h: &leynet_host::Health| h.notices.iter().map(|n| n.code).collect::<Vec<_>>();
    let health = member.health().await?;
    assert_eq!(health.state, HealthState::NotJoined);
    assert_eq!(codes(&health), [NoticeCode::NotJoined]);
    let _pair = join(&owner, &member).await?;
    let until = |net: &LeyNet, wanted: RestartReadiness| {
        let net = net.clone();
        async move {
            for _ in 0..300 {
                let health = net.health().await?;
                if health.offline.restart == wanted {
                    return Ok(health);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(Error::Expired)
        }
    };
    let health = until(&member, RestartReadiness::Failing).await?;
    assert_eq!(health.state, HealthState::Ready);
    assert!(codes(&health).contains(&NoticeCode::DirectoryUnsaved));
    assert_eq!((health.devices, health.online), (1, 1));
    assert_eq!(health.offline.saved_seconds_ago, None);
    faults.refuse_directory(false)?;
    let health = until(&member, RestartReadiness::Saved).await?;
    assert!(!codes(&health).contains(&NoticeCode::DirectoryUnsaved));
    assert!(health.offline.saved_seconds_ago.is_some_and(|s| s < 30));
    assert_eq!(health.offline.window_seconds, 24 * 3600);
    // An older, successfully written record cannot vouch for a new member.
    faults.refuse_directory(true)?;
    let another = ephemeral().await?;
    let _joined = join(&owner, &another).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let current = member.health().await?;
            if current.devices == 2 {
                assert_ne!(current.offline.restart, RestartReadiness::Saved);
                assert_eq!(current.offline.saved_seconds_ago, None);
                break Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| Error::Expired)??;
    faults.refuse_directory(false)?;
    until(&member, RestartReadiness::Saved).await?;
    // An owner needs nobody.
    let own = owner.health().await?;
    assert_eq!(own.offline.restart, RestartReadiness::NotApplicable);
    owner.shutdown().await?;
    for _ in 0..300 {
        let health = member.health().await?;
        if health.state == HealthState::WorkingOffline {
            assert_eq!(health.notices[0].code, NoticeCode::WorkingOffline);
            assert!(health.notices[0].detail.contains("after a restart"));
            member.suspend().await?;
            assert_eq!(member.health().await?.state, HealthState::Paused);
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(Error::Expired)
}

/// The smallest profile has 8 channels. It still authorizes every device, and
/// only those that are talking count.
#[tokio::test(flavor = "multi_thread")]
async fn listening_authorizes_more_devices_than_there_are_channels() -> Result<()> {
    use leynet_host::DeploymentProfile;
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .profile(DeploymentProfile::Constrained)
        .storage(MemoryStorage::default())
        .build()
        .await?;
    let limit = owner.resource_budget().channels;
    let mut devices = Vec::new();
    for _ in 0..limit + 2 {
        let device = ephemeral().await?;
        let (at_owner, to_owner) = join(&owner, &device).await?;
        devices.push((device, at_owner.id(), to_owner));
    }
    let stranger = devices.pop().ok_or(Error::State)?;
    let allowed: Vec<_> = devices.iter().map(|d| d.1).collect();
    assert!(allowed.len() > limit);
    let mut listener = owner.listen("docs").allow(allowed.clone());
    listener.validate()?;
    let work = async {
        // Nobody rings, and waiting takes nothing from the budget.
        let idle = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(idle.is_err());
        assert_eq!(owner.pressure()?.active_channels, 0);

        // Fill every channel. The last device waits for one that closes.
        let mut opens = tokio::task::JoinSet::new();
        for (_, id, peer) in &devices {
            let (id, peer) = (*id, peer.clone());
            opens.spawn(async move { Ok::<_, Error>((id, peer.channel("docs").open().await?)) });
        }
        let (mut held, mut sending) = (Vec::new(), std::collections::BTreeMap::new());
        while held.len() < limit {
            tokio::select! {
                channel = listener.accept_when_ready() => held.push(channel?),
                Some(open) = opens.join_next() => {
                    let (id, channel) = open.map_err(|_| Error::State)??;
                    sending.insert(id, channel);
                }
            }
        }
        assert_eq!(owner.pressure()?.active_channels, limit);
        assert!(matches!(listener.accept().await, Err(Error::Capacity)));
        while sending.len() < limit {
            let open = opens.join_next().await.ok_or(Error::State)?;
            let (id, channel) = open.map_err(|_| Error::State)??;
            sending.insert(id, channel);
        }
        for channel in &held {
            let id = channel.peer().id();
            sending[&id].send(id.text()).await?;
            assert_eq!(channel.receive().await?, id.text().as_bytes());
        }
        let first = held.remove(0);
        let gone = sending.remove(&first.peer().id()).ok_or(Error::State)?;
        tokio::join!(gone.close(), first.close());
        let (last, opened) = tokio::try_join!(listener.accept_when_ready(), async {
            opens
                .join_next()
                .await
                .ok_or(Error::State)?
                .map_err(|_| Error::State)?
        })?;
        assert_eq!(last.peer().id(), opened.0);

        // Someone who is not listed cannot open it or use a channel.
        let refused =
            tokio::time::timeout(Duration::from_secs(1), stranger.2.channel("docs").open());
        assert!(refused.await.is_err());
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .map_err(|_| Error::Expired)?
}

/// One service answers everyone, including a device that joins later, and
/// clients recover after the server was suspended.
#[tokio::test(flavor = "multi_thread")]
async fn listening_serves_every_member() -> Result<()> {
    let owner = ephemeral().await?;
    let mut services = owner.serve("echo").allow_members();
    services.validate()?;
    let server = tokio::spawn(async move {
        loop {
            let request = services.accept().await?;
            let answer = [request.peer().id().text().as_bytes(), &request.body].concat();
            tokio::spawn(request.respond(answer));
        }
        #[allow(unreachable_code)]
        Ok::<_, Error>(())
    });
    let work = async {
        let mut clients = Vec::new();
        for n in 0..3u8 {
            let device = ephemeral().await?;
            let (at_owner, to_owner) = join(&owner, &device).await?;
            let client = to_owner.service_client("echo").await?;
            clients.push((device, at_owner.id(), client, n));
        }
        for round in 0..2 {
            for (_, id, client, n) in &clients {
                let ask = || async {
                    let mut replies = client.call([*n], Duration::from_secs(20)).await?;
                    replies.next().await
                };
                let answer = match ask().await {
                    // Submitted before this client noticed the pause, so its
                    // outcome is unknown. Repeating an echo is harmless.
                    Err(Error::DeliveryUncertain) if round == 1 => ask().await,
                    other => other,
                };
                let expected = [id.text().as_bytes(), &[*n]].concat();
                assert_eq!(answer?, Some(expected));
            }
            if round == 0 {
                assert_eq!(owner.pressure()?.active_channels, clients.len());
                owner.suspend().await?;
                owner.resume().await?;
            }
        }
        assert!(!server.is_finished());
        server.abort();
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .map_err(|_| Error::Expired)?
}

#[tokio::test]
async fn experience_topic_pause_resume_and_withdrawal() -> Result<()> {
    use leynet_host::{ChannelKind, NetworkConditions, PeerLimits};
    let (a, b) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (p, q) = join(&a, &b).await?;
    let log = a
        .broadcast("docs", [p.id()], MemoryStorage::default())
        .await?;
    let mask = !(1u8 << ChannelKind::Rpc as u8);
    a.set_conditions(NetworkConditions {
        channel_kinds: mask,
        ..Default::default()
    })?;
    let mut server = Box::pin(log.run());
    assert!(futures_util::poll!(&mut server).is_pending());
    p.set_limits(PeerLimits {
        channel_kinds: mask,
        ..Default::default()
    })?;
    a.set_conditions(Default::default())?;
    assert!(futures_util::poll!(&mut server).is_pending());
    p.set_limits(Default::default())?;
    let serve = async {
        let client = q.broadcast_client("docs").await?;
        assert_eq!(client.send("edit", b"once").await?, 1);
        client.acknowledge(1).await?;
        log.evict(p.id()).await
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        tokio::try_join!(server, serve)
    })
    .await
    .map_err(|_| Error::Expired)??;
    Ok(())
}

#[tokio::test]
async fn experience_validate_before_applying_overlays() -> Result<()> {
    use leynet_host::{NetworkConditions, PathPreferences};
    let net = ephemeral().await?;
    let original = net.pressure()?;
    for flags in 0..8 {
        net.set_conditions(NetworkConditions {
            generation: flags,
            background: flags & 1 != 0,
            thermal_pressure: flags & 2 != 0,
            low_battery: flags & 4 != 0,
            ..Default::default()
        })?;
        for invalid in [0, 15, 4097, usize::MAX] {
            assert!(matches!(
                net.set_path_preferences(PathPreferences {
                    history: invalid,
                    ..Default::default()
                }),
                Err(Error::Configuration)
            ));
            assert_eq!(net.pressure()?.base_preferences, original.preferences);
        }
        net.set_conditions(NetworkConditions {
            generation: flags,
            ..Default::default()
        })?;
        assert_eq!(net.pressure()?.preferences, original.preferences);
        assert_eq!(net.pressure()?.rate_limit, original.rate_limit);
    }
    Ok(())
}

#[tokio::test]
async fn experience_safe_resume_handles_busy_and_completed_recipients() -> Result<()> {
    use leynet_host::{Delivery, PeerLimits, RecoveryOutcome};
    let (owner, first, second) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (a, pa) = join(&owner, &first).await?;
    let (b, pb) = join(&owner, &second).await?;
    let book = owner.recovery();
    let held = book
        .stage("draft", "edits", [a.id(), b.id()], b"once")
        .await?;
    let timeout = Duration::from_secs(8);
    assert_eq!(
        book.resume_safe(timeout).await?[0].outcome,
        RecoveryOutcome::Busy
    );
    drop(held);
    b.set_limits(PeerLimits {
        channel_kinds: 0,
        ..Default::default()
    })?;
    let (rx, report) = tokio::try_join!(pa.channel("edits").accept(), book.resume_safe(timeout))?;
    assert_eq!(rx.receive().await?, b"once");
    assert_eq!(report[0].outcome, RecoveryOutcome::Deferred);
    let inv = book.inventory().await?;
    assert_eq!(
        inv.items[0].details.recipients[&a.id().text()],
        Delivery::Acknowledged
    );
    assert_eq!(
        inv.items[0].details.recipients[&b.id().text()],
        Delivery::Pending
    );
    b.set_limits(Default::default())?;
    let (rx, report) = tokio::try_join!(pb.channel("edits").accept(), book.resume_safe(timeout))?;
    assert_eq!(rx.receive().await?, b"once");
    assert_eq!(report[0].outcome, RecoveryOutcome::Completed);
    assert!(book.resume_safe(timeout).await?.is_empty());
    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("document");
    book.transfer("upload", a.id(), "files", &file, None)
        .await?;
    assert_eq!(
        book.resume_safe(timeout).await?[0].outcome,
        RecoveryOutcome::Review
    );
    assert!(
        book.reopen_transfer("upload", tmp.path().join("different"))
            .await
            .is_err()
    );
    book.reopen_transfer("upload", &file).await?;
    assert!(!file.exists());
    Ok(())
}

#[tokio::test]
async fn experience_lifecycle_fences_and_stops_maintenance() -> Result<()> {
    let net = ephemeral().await?;
    let book = net.recovery();
    let epoch = net.discovery_generation()?;
    assert!(net.validate_discovery(epoch, vec![])?.is_empty());
    assert!(matches!(
        book.resume_safe(Duration::ZERO).await,
        Err(Error::Configuration)
    ));
    let mut worker = Box::pin(book.maintain(Duration::from_secs(60), Duration::from_secs(1)));
    let check = async {
        net.suspend().await?;
        net.resume().await?;
        assert!(matches!(
            net.validate_discovery(epoch, vec![]),
            Err(Error::State)
        ));
        net.shutdown().await
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::try_join!(&mut worker, check)
    })
    .await
    .map_err(|_| Error::Expired)??;
    Ok(())
}

#[tokio::test]
async fn experience_static_policy_refusals_are_not_pauses() -> Result<()> {
    use leynet_host::{ChannelKind, Policy, identity::Id};
    struct Refuse;
    impl Policy for Refuse {
        fn allow_channel(&self, _: Id, _: &str, _: ChannelKind) -> bool {
            false
        }
    }
    let a = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .policy(Refuse)
        .build()
        .await?;
    let b = ephemeral().await?;
    let (p, _) = join(&a, &b).await?;
    let mut listener = a.listen("docs").allow([p.id()]);
    let log = a
        .broadcast("docs", [p.id()], MemoryStorage::default())
        .await?;
    tokio::time::timeout(Duration::from_secs(3), async {
        assert!(matches!(
            listener.accept_when_ready().await,
            Err(Error::Denied)
        ));
        assert!(matches!(log.run().await, Err(Error::Denied)));
    })
    .await
    .map_err(|_| Error::Expired)?;
    Ok(())
}

#[tokio::test]
async fn experience_slow_first_destination_leaves_time_for_the_next() -> Result<()> {
    use leynet_host::{Delivery, RecoveryOutcome};
    let (owner, first, second) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (a, pa) = join(&owner, &first).await?;
    let (b, pb) = join(&owner, &second).await?;
    // Receipts are ordered by text ID. Leave the first peer online but
    // without a listener, irrespective of the generated identities.
    let (slow, fast, receiver) = if a.id().text() < b.id().text() {
        (a, b, pb)
    } else {
        (b, a, pa)
    };
    let book = owner.recovery();
    book.stage("fair", "docs", [slow.id(), fast.id()], b"update")
        .await?;
    let (rx, reports) = tokio::time::timeout(Duration::from_secs(9), async {
        tokio::try_join!(
            receiver.channel("docs").accept(),
            book.resume_safe(Duration::from_secs(6))
        )
    })
    .await
    .map_err(|_| Error::Expired)??;
    assert_eq!(rx.receive().await?, b"update");
    assert_eq!(reports[0].outcome, RecoveryOutcome::Deferred);
    let receipt = book.publication("fair").await?.receipt();
    assert_eq!(receipt.recipients[&slow.id().text()], Delivery::Pending);
    assert_eq!(
        receipt.recipients[&fast.id().text()],
        Delivery::Acknowledged
    );
    Ok(())
}

#[tokio::test]
async fn integrated_pause_during_handshake_and_cancelled_wait() -> Result<()> {
    use leynet_host::PeerLimits;
    let (a, b) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (pa, pb) = join(&a, &b).await?;
    let mut listener = a.listen("documents").allow([pa.id()]);
    listener.validate()?;
    let mut accept = Box::pin(listener.accept());
    assert!(futures_util::poll!(&mut accept).is_pending());
    assert_eq!(a.pressure()?.active_channels, 0, "waiting is free");
    pa.set_limits(PeerLimits {
        channel_kinds: 254,
        ..Default::default()
    })?;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), accept).await,
        Ok(Err(Error::Denied))
    ));
    assert_eq!(a.pressure()?.active_channels, 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), listener.accept_when_ready())
            .await
            .is_err()
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), listener.accept()).await,
        Ok(Err(Error::Denied))
    ));
    pa.set_limits(Default::default())?;
    let (rx, tx) = tokio::try_join!(listener.accept_when_ready(), pb.channel("documents").open())?;
    pa.set_limits(PeerLimits {
        channel_kinds: 0,
        ..Default::default()
    })?;
    tx.send(b"existing").await?;
    assert_eq!(rx.receive().await?, b"existing");
    Ok(())
}

#[tokio::test]
async fn integrated_recovery_commits_once_per_wave() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Count(MemoryStorage, Arc<AtomicUsize>);
    impl Storage for Count {
        fn load(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, bytes: &[u8]) -> Result<()> {
            self.0.commit(bytes)?;
            self.1.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let commits = Arc::new(AtomicUsize::new(0));
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(Count(MemoryStorage::default(), commits.clone()))
        .build()
        .await?;
    let (a, b, c) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (x, px) = join(&owner, &a).await?;
    let (y, py) = join(&owner, &b).await?;
    let (z, pz) = join(&owner, &c).await?;
    let book = owner.recovery();
    let data = vec![19; 8192];
    book.stage("wave", "docs", [x.id(), y.id(), z.id()], &data)
        .await?;
    commits.store(0, Ordering::Relaxed);
    let receive = |peer: Peer| async move { peer.channel("docs").accept().await?.receive().await };
    let (a, b, c, report) = tokio::time::timeout(Duration::from_secs(14), async {
        tokio::try_join!(
            receive(px),
            receive(py),
            receive(pz),
            book.resume_safe(Duration::from_secs(12))
        )
    })
    .await
    .map_err(|_| Error::Expired)??;
    for received in [a, b, c] {
        assert_eq!(received, data);
    }
    assert_eq!(report[0].outcome, leynet_host::RecoveryOutcome::Completed);
    assert_eq!(commits.load(Ordering::Relaxed), 2);
    assert!(book.publication("wave").await?.receipt().complete());
    Ok(())
}

#[tokio::test]
async fn integrated_recovery_survives_job_key_reuse_without_sending_replacement() -> Result<()> {
    use leynet_host::{Delivery, RecoveryOutcome};
    let (owner, guest) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (peer, _) = join(&owner, &guest).await?;
    let book = owner.recovery();
    book.stage("first", "unattended", [peer.id()], b"one")
        .await?;
    book.stage("second", "updates", [peer.id()], b"old").await?;
    let replace = async {
        while owner.pressure()?.active_channels == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        book.abandon("second").await?;
        book.stage("second", "updates", [peer.id()], b"new").await?;
        Ok::<_, Error>(())
    };
    let (_, reports) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(replace, book.resume_safe(Duration::from_secs(8)))
    })
    .await
    .map_err(|_| Error::Expired)??;
    assert_eq!(reports[1].outcome, RecoveryOutcome::Review);
    assert_eq!(
        book.publication("second").await?.receipt().recipients[&peer.id().text()],
        Delivery::Pending
    );
    Ok(())
}

#[test]
fn integrated_native_shutdown_releases_profile_and_port_before_returning() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let open = || -> Result<_> {
        Ok(LeyNet::builder()
            .identity(Identity::from_secret([169; 32])?)
            .namespace("com.example.workspace")
            .storage(FileStorage::open(dir.path().join("owner"))?)
            .build())
    };
    // The blocking FFI uses this runtime for both the server and shutdown.
    leynet_host::meeting::runtime()?.block_on(async {
        let owner = open()?.await?;
        let guest = ephemeral().await?;
        let (peer, _) = join(&owner, &guest).await?;
        guest.shutdown().await?;
        owner.shutdown().await?;
        for _ in 0..12 {
            let reopened = open()?.await?;
            reopened.peer(peer.id())?;
            reopened.shutdown().await?;
        }
        Ok(())
    })
}

#[tokio::test]
async fn recovery_watch_coalesces_release_and_gate_changes_without_feedback() -> Result<()> {
    use leynet_host::{NetworkConditions, PeerLimits, RecoveryOutcome};
    let (owner, guest) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (peer, remote) = join(&owner, &guest).await?;
    let book = owner.recovery();
    let (mut first, mut second) = (book.watch(), book.watch());
    let held = book.stage("watch", "doc", [peer.id()], b"durable").await?;
    let short = Duration::from_millis(80);
    let budget = Duration::from_secs(5);
    assert!(tokio::time::timeout(short, first.changed()).await.is_err());
    drop(held);
    assert!(matches!(
        tokio::time::timeout(short, first.changed()).await,
        Ok(true)
    ));
    peer.set_limits(PeerLimits {
        channel_kinds: 254,
        ..Default::default()
    })?;
    assert_eq!(
        book.resume_safe(budget).await?[0].outcome,
        RecoveryOutcome::Deferred
    );
    drop(book.publication("watch").await?);
    assert!(tokio::time::timeout(short, first.changed()).await.is_err());
    peer.set_limits(PeerLimits::default())?;
    peer.set_limits(PeerLimits::default())?;
    assert!(matches!(
        tokio::time::timeout(short, first.changed()).await,
        Ok(true)
    ));
    assert!(matches!(
        tokio::time::timeout(short, second.changed()).await,
        Ok(true)
    ));
    owner.set_conditions(NetworkConditions {
        channel_kinds: 254,
        ..Default::default()
    })?;
    owner.set_conditions(NetworkConditions::default())?;
    assert!(matches!(
        tokio::time::timeout(short, first.changed()).await,
        Ok(true)
    ));
    assert!(matches!(
        tokio::time::timeout(short, second.changed()).await,
        Ok(true)
    ));
    let (channel, results) =
        tokio::try_join!(remote.channel("doc").accept(), book.resume_safe(budget))?;
    assert_eq!(channel.receive().await?, b"durable");
    assert_eq!(results[0].outcome, RecoveryOutcome::Completed);
    assert!(tokio::time::timeout(short, first.changed()).await.is_err());
    owner.shutdown().await?;
    for mut cursor in [first, second, book.watch()] {
        assert!(matches!(
            tokio::time::timeout(short, cursor.changed()).await,
            Ok(false)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn recovery_maintenance_interrupts_day_long_idle_wait_for_new_work() -> Result<()> {
    let (owner, guest) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (peer, remote) = join(&owner, &guest).await?;
    let book = owner.recovery();
    let run = book.maintain(Duration::from_secs(86400), Duration::from_secs(6));
    let work = async {
        owner.suspend().await?;
        let staged = book.stage("late", "doc", [peer.id()], b"late").await?;
        // The first pass can see no work or a busy lease, never the payload.
        tokio::time::sleep(Duration::from_millis(120)).await;
        drop(staged);
        owner.resume().await?;
        let rx = remote.channel("doc").accept().await?;
        assert_eq!(rx.receive().await?, b"late");
        loop {
            let inventory = book.inventory().await?;
            if inventory.items[0].can_archive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(book.publication("late").await?.receipt().complete());
        owner.shutdown().await
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(run, work)
    })
    .await
    .map_err(|_| Error::Expired)??;
    Ok(())
}

#[tokio::test]
async fn recovery_settles_fast_recipient_even_when_another_write_times_out() -> Result<()> {
    use leynet_host::{Delivery, PeerLimits, RecoveryOutcome};
    let (owner, fast, slow) = tokio::try_join!(ephemeral(), ephemeral(), ephemeral())?;
    let (a, pa) = join(&owner, &fast).await?;
    let (b, pb) = join(&owner, &slow).await?;
    // Four seconds of paced frames cannot fit a two-second pass. The
    // other recipient still needs a durable acknowledgment before return.
    b.set_limits(PeerLimits {
        bytes_per_second: 16384,
        ..Default::default()
    })?;
    let book = owner.recovery();
    let data = vec![17; MAX_MESSAGE];
    let wait = Duration::from_secs(4);
    // Half of the pass is for opening both channels. A busy computer can need
    // longer, which proves nothing either way. Then try again with new work.
    for attempt in 0..10 {
        let key = format!("mixed-{attempt}");
        book.stage(&key, "documents", [a.id(), b.id()], &data)
            .await?;
        let (fast, slow, reports) = tokio::join!(
            tokio::time::timeout(wait, pa.channel("documents").accept()),
            tokio::time::timeout(wait, pb.channel("documents").accept()),
            book.resume_safe(Duration::from_secs(2))
        );
        let reports = reports?;
        let saved = book.publication(&key).await?.receipt();
        let settled = [&a, &b].map(|peer| saved.recipients[&peer.id().text()]);
        let (Ok(Ok(rx)), Ok(Ok(_slow)), [Delivery::Acknowledged, slow]) = (fast, slow, settled)
        else {
            println!("attempt {attempt}: {settled:?}");
            book.abandon(&key).await?;
            continue;
        };
        assert_eq!(reports[0].outcome, RecoveryOutcome::Review);
        assert_eq!(slow, Delivery::Uncertain);
        assert_eq!(rx.receive().await?, data);
        assert_eq!(
            book.resume_safe(Duration::from_secs(1)).await?[0].outcome,
            RecoveryOutcome::Review
        );
        return Ok(());
    }
    panic!("the fast recipient never settled")
}

#[tokio::test]
async fn members_meet_after_a_restart_while_the_owner_is_away() -> Result<()> {
    let meeting = leynet_host::meeting::Server::bind(([127, 0, 0, 1], 0).into())?;
    let endpoint = meeting.address().to_string();
    let backup = leynet_host::meeting::Server::bind(([127, 0, 0, 1], 0).into())?;
    let fallback = backup.address().to_string();
    let tmp = tempfile::tempdir()?;
    let build = |n: u8| -> Result<_> {
        Ok(LeyNet::builder()
            .namespace("com.example.offline")
            .identity(Identity::from_secret([n; 32])?)
            .meeting(&endpoint)
            .relay_fallback(&fallback)
            .storage(FileStorage::open(tmp.path().join(n.to_string()))?)
            .build())
    };
    let owner = build(1)?.await?;
    let (left, right) = tokio::try_join!(build(2)?, build(3)?)?;
    join(&owner, &left).await?;
    join(&owner, &right).await?;
    let (a, b) = (left.snapshot()?.id, right.snapshot()?.id);
    let (a, b) = (Id::parse(&a)?, Id::parse(&b)?);
    let exchange = |left: LeyNet, right: LeyNet| async move {
        let (to_right, to_left) = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let (Ok(x), Ok(y)) = (left.peer(b), right.peer(a)) {
                    return (x, y);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| Error::Expired)?;
        let (x, y) = tokio::try_join!(
            to_right.channel("documents").open(),
            to_left.channel("documents").open()
        )?;
        x.send(b"without the owner").await?;
        assert_eq!(y.receive().await?, b"without the owner");
        Ok::<_, Error>(())
    };
    exchange(left.clone(), right.clone())
        .await
        .inspect_err(|e| eprintln!("exchange 0: {e:?}"))?;
    owner.shutdown().await?;
    drop(owner);
    // Live members carry on, and so do members that restart in the meantime.
    exchange(left.clone(), right.clone())
        .await
        .inspect_err(|e| eprintln!("exchange 1: {e:?}"))?;
    left.shutdown().await?;
    right.shutdown().await?;
    drop((left, right));
    // Neither the original owner nor the primary switch survives the restart.
    meeting.shutdown().await?;
    let (left, right) = tokio::try_join!(build(2)?, build(3)?)?;
    assert!(matches!(
        left.snapshot()?.directory,
        leynet_host::DirectoryStatus::Offline { remaining_seconds } if remaining_seconds > 86_000
    ));
    exchange(left.clone(), right.clone())
        .await
        .inspect_err(|e| eprintln!("exchange 2: {e:?}"))?;
    // A damaged copy fails closed without breaking the member's own record.
    left.shutdown().await?;
    drop(left);
    let copy = tmp.path().join("2/directory.bin");
    let mut bytes = std::fs::read(&copy)?;
    bytes[30] ^= 1;
    std::fs::write(&copy, bytes)?;
    let left = build(2)?.await?;
    assert_eq!(
        left.snapshot()?.directory,
        leynet_host::DirectoryStatus::Missing
    );
    assert!(left.peer(b).is_err());
    Ok(())
}

/// Finds direct paths inside this computer, where no firewall filters them.
async fn nearby() -> Result<LeyNet> {
    struct Loopback;
    impl leynet_host::LocalIpProvider for Loopback {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            Some(std::net::Ipv4Addr::LOCALHOST)
        }
    }
    leynet_core::simulation::allow_loopback_paths();
    LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .config(leynet_host::HostConfig {
            local_ip_provider: std::sync::Arc::new(Loopback),
            ..Default::default()
        })
        .build()
        .await
}

#[tokio::test]
async fn direct_members_outlive_an_owner_that_hosts_the_meeting_point() -> Result<()> {
    let (owner, left, right) = tokio::try_join!(nearby(), nearby(), nearby())?;
    let (a, _) = join(&owner, &left).await?;
    let (b, _) = join(&owner, &right).await?;
    let direct = async {
        loop {
            if let (Ok(x), Ok(y)) = (left.peer(b.id()), right.peer(a.id()))
                && x.status()?.online
                && !x.status()?.relayed
                && !y.status()?.relayed
            {
                return Ok::<_, Error>((x, y));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    // An overloaded computer can hold every packet for seconds. Core simulates
    // slow links and checks how promptly a path opens.
    let Ok(found) = tokio::time::timeout(Duration::from_secs(60), direct).await else {
        let peers = [&owner, &left, &right].map(|n| n.snapshot().map(|s| s.peers));
        panic!("no direct path: {peers:#?}");
    };
    let (x, y) = found?;
    let (tx, rx) = tokio::try_join!(x.channel("documents").open(), y.channel("documents").open())?;
    tx.send(b"before").await?;
    assert_eq!(rx.receive().await?, b"before");
    owner.shutdown().await?;
    drop(owner);
    let started = std::time::Instant::now();
    let mut n = 0u32;
    while started.elapsed() < Duration::from_secs(10) {
        n += 1;
        if let Err(e) = tx.send(n.to_be_bytes()).await {
            panic!(
                "send {n} after {:?}: {e:?} {:?} {:?} {:?}",
                started.elapsed(),
                x.status(),
                left.snapshot()?.directory,
                tx.stats()
            );
        }
        assert_eq!(rx.receive().await?, n.to_be_bytes());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (tx, rx) = tokio::try_join!(x.channel("later").open(), y.channel("later").open())?;
    tx.send(b"after").await?;
    assert_eq!(rx.receive().await?, b"after");
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn replay_application_receipts_after_power_loss_and_partitions() -> Result<()> {
    use leynet_host::{
        Delivery,
        simulation::{Action::*, Outcome, Scenario, ScenarioTrace},
    };
    let stage = |job| Stage {
        job,
        from: 0,
        to: 1,
        bytes: 4097,
    };
    let scenario = Scenario {
        nodes: 2,
        seed: 71,
        actions: vec![
            Interrupt {
                after_commit: false,
            },
            stage(1),
            Restart,
            Inspect(1),
            Interrupt { after_commit: true },
            stage(2),
            Restart,
            Inspect(2),
            Suspend(1),
            Advance(500),
            Resume(1),
            Partition(0, 1),
            Deliver {
                job: 2,
                budget_ms: 250,
            },
            Heal,
            Rebind(1),
            Restart,
            Permit {
                from: 0,
                to: 1,
                allow: false,
            },
            Deliver {
                job: 2,
                budget_ms: 2000,
            },
            Permit {
                from: 0,
                to: 1,
                allow: true,
            },
            Deliver {
                job: 2,
                budget_ms: 20000,
            },
            Restart,
            Inspect(2),
        ],
    };
    let trace = scenario.run().await?;
    assert_eq!(trace.outcomes[1], Outcome::BeforeCommit);
    assert_eq!(trace.outcomes[3], Outcome::Missing);
    assert_eq!(trace.outcomes[5], Outcome::AfterCommit);
    assert_eq!(trace.outcomes[7], Outcome::Receipt(Delivery::Pending));
    assert_eq!(trace.outcomes[12], Outcome::TimedOut);
    assert_eq!(trace.outcomes[17], Outcome::Refused);
    assert_eq!(trace.outcomes[19], Outcome::Receipt(Delivery::Acknowledged));
    assert_eq!(trace.outcomes[21], Outcome::Receipt(Delivery::Acknowledged));
    let data = serde_json::to_vec(&trace).map_err(|_| Error::State)?;
    let decoded: ScenarioTrace = serde_json::from_slice(&data).map_err(|_| Error::State)?;
    decoded.replay().await
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn replay_durable_rpc_does_not_repeat_effects() -> Result<()> {
    use leynet_host::simulation::{Action::*, Outcome, Scenario};
    let command = |sequence| Command {
        from: 0,
        to: 1,
        sequence,
        increment: 7,
    };
    let trace = Scenario {
        nodes: 2,
        seed: 192,
        actions: vec![command(1), Restart, command(1), Restart, command(2)],
    }
    .run()
    .await?;
    let Outcome::Command {
        applied: true,
        state,
    } = trace.outcomes[0]
    else {
        return Err(Error::State);
    };
    assert_eq!(
        trace.outcomes[2],
        Outcome::Command {
            applied: false,
            state
        }
    );
    assert!(matches!(
        trace.outcomes[4],
        Outcome::Command { applied: true, state: s } if s != state
    ));
    trace.replay().await
}

/// With both relays up, a device that returns meets its peer on the primary,
/// whichever of the two was waiting. Without the primary they use the backup.
#[tokio::test(flavor = "multi_thread")]
async fn backup_carries_nothing_while_the_primary_works() -> Result<()> {
    use leynet_host::meeting::{Limits, Switch};
    struct NoLan;
    impl leynet_host::LocalIpProvider for NoLan {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            None
        }
    }
    let serve = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let switch = Switch::new(Limits::default())?;
        let pairs = switch.traffic();
        let task =
            tokio::spawn(async move { switch.serve(listener, None, Default::default()).await });
        Ok::<_, Error>((endpoint, pairs, task))
    };
    let trial = |waiting_side_is_lower: bool| async move {
        let (primary, _, task) = serve()?;
        let (backup, used, _backup) = serve()?;
        let matched = || used.pairs_total.load(std::sync::atomic::Ordering::Relaxed);
        let (mut low, mut high) = (Identity::generate()?, Identity::generate()?);
        if low.id > high.id {
            std::mem::swap(&mut low, &mut high);
        }
        let build = |identity| {
            LeyNet::builder()
                .identity(identity)
                .namespace("com.example.relays")
                .storage(MemoryStorage::default())
                .config(leynet_host::HostConfig {
                    stun: Some(String::new()),
                    local_ip_provider: std::sync::Arc::new(NoLan),
                    ..Default::default()
                })
                .meeting(&primary)
                .relay_fallback(&backup)
                .build()
        };
        let (stays, leaves) = match waiting_side_is_lower {
            true => (build(low).await?, build(high).await?),
            false => (build(high).await?, build(low).await?),
        };
        let (at_owner, at_member) = join(&stays, &leaves).await?;
        assert_eq!(matched(), 0);
        leaves.suspend().await?;
        // Long enough for the other side to be waiting on both.
        tokio::time::sleep(Duration::from_secs(9)).await;
        leaves.resume().await?;
        let online = || async {
            while !(at_owner.status()?.online && at_member.status()?.online) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<_, Error>(())
        };
        online().await?;
        assert_eq!(matched(), 0, "the primary works");
        task.abort();
        while matched() == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        online().await
    };
    tokio::time::timeout(Duration::from_secs(50), async {
        tokio::try_join!(trial(true), trial(false))
    })
    .await
    .map_err(|_| Error::Expired)??;
    Ok(())
}

#[tokio::test]
async fn backup_cannot_duplicate_or_downgrade_primary() -> Result<()> {
    for backup in ["MEET.example.org", "127.0.0.1:9000"] {
        let network = LeyNet::builder()
            .namespace("test.backup")
            .identity(Identity::generate()?)
            .storage(MemoryStorage::default())
            .meeting("meet.example.org")
            .relay_fallback(backup)
            .build()
            .await;
        assert!(network.is_err());
    }
    Ok(())
}

/// Devices that all know each other, on a simulated network.
#[cfg(feature = "simulation")]
fn lab(seed: u8, devices: u8) -> Result<leynet_host::simulation::Lab> {
    let keys = (0..devices).map(|n| Identity::from_secret([seed + n; 32]));
    leynet_host::simulation::Lab::new(keys.collect::<Result<_>>()?, seed.into())
}

/// Both ends of a channel from the first device to the second.
#[cfg(feature = "simulation")]
async fn lab_channel(
    lab: &mut leynet_host::simulation::Lab,
    name: &str,
    priority: leynet_host::Priority,
) -> Result<(leynet_host::MessageChannel, leynet_host::MessageChannel)> {
    let near = lab.peer(0, 1)?.channel(name).priority(priority);
    let far = lab.peer(1, 0)?.channel(name).priority(priority);
    let both = async { tokio::try_join!(near.open(), far.accept()) };
    lab.run_until(Duration::from_secs(10), both).await
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn cancelling_an_untimed_send_withdraws_its_write() -> Result<()> {
    let mut lab = lab(33, 2)?;
    let (near, far) = lab_channel(&mut lab, "withdrawal", Default::default()).await?;
    {
        // Let send put its write in the queue without giving the pump a turn.
        let mut send = std::pin::pin!(near.send(b"withdrawn"));
        assert!(futures_util::poll!(&mut send).is_pending());
        assert_eq!(near.stats()?.waiting_writes, 1);
    }
    drop(near.queue(b"queued").await?);
    let last = near.queue(b"last").await?;
    lab.run_until(Duration::from_secs(2), last.delivered())
        .await?;
    assert_eq!(far.receive().await?, b"queued");
    assert_eq!(far.receive().await?, b"last");
    assert_eq!(far.stats()?.received, 2);
    Ok(())
}

/// Eight messages, room for about four of them, and a device that is gone.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_send_that_waits_for_room_ends_with_its_channel() -> Result<()> {
    let mut lab = lab(31, 2)?;
    let (near, _far) = lab_channel(&mut lab, "documents", Default::default()).await?;
    let near = std::sync::Arc::new(near);
    lab.partition(&[0], &[1])?;
    let sends: Vec<_> = (0..8)
        .map(|n| {
            let near = near.clone();
            let message = vec![0; MAX_MESSAGE];
            tokio::spawn(async move {
                match n % 2 {
                    0 => near.send(message).await,
                    _ => near.queue(message).await?.delivered().await,
                }
            })
        })
        .collect();
    lab.advance(Duration::from_secs(60)).await?;
    assert!(sends.iter().all(|send| send.is_finished()));
    let mut uncertain = 0;
    for send in sends {
        match send.await.unwrap() {
            Err(Error::DeliveryUncertain) => uncertain += 1,
            // Nothing of these has left the device.
            Err(Error::State) => {}
            other => panic!("{other:?}"),
        }
    }
    assert!((1..8).contains(&uncertain), "{uncertain}");
    // None of them keeps room from the next channel, even if this one is kept.
    assert_eq!(lab.host(0)?.pressure()?.in_flight_bytes, 0);
    Ok(())
}

/// A channel notices the change within 50 ms. These messages come before that,
/// at that moment and after it.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn what_is_sent_right_after_a_change_of_networks_arrives_once() -> Result<()> {
    for pause in [false, true] {
        for wait in 0..6 {
            let mut lab = lab(41, 2)?;
            let (near, far) = lab_channel(&mut lab, "documents", Default::default()).await?;
            lab.advance(Duration::from_millis(10 * wait)).await?;
            let node = lab.host(0)?;
            let send = async {
                if pause {
                    node.suspend().await?;
                    node.resume().await?;
                } else {
                    node.rebind().await?;
                }
                for n in 0..3 {
                    near.send([n]).await?;
                }
                Ok(())
            };
            lab.run_until(Duration::from_secs(30), send).await?;
            for n in 0..3 {
                assert_eq!(far.receive().await?, [n]);
            }
            assert_eq!(far.stats()?.received, 3);
        }
    }
    Ok(())
}

/// The channel has taken the message, but a slow connection still sends others.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_message_that_waits_for_its_turn_takes_the_next_path() -> Result<()> {
    use leynet_host::Priority::Interactive;
    let mut lab = lab(43, 2)?;
    let (bulk, _other) = lab_channel(&mut lab, "bulk", Default::default()).await?;
    let (near, far) = lab_channel(&mut lab, "notes", Interactive).await?;
    let node = lab.host(0)?;
    node.set_rate_limit(16384)?;
    let long = bulk.queue(vec![0; MAX_MESSAGE]).await?;
    lab.advance(Duration::from_millis(500)).await?;
    let short = near.queue(b"short").await?;
    while near.stats()?.pacing_queue == 0 {
        lab.advance(Duration::from_millis(1)).await?;
    }
    lab.run_until(Duration::from_secs(1), node.rebind()).await?;
    let limit = Duration::from_secs(30);
    lab.run_until(limit, short.delivered()).await?;
    assert_eq!(far.receive().await?, b"short");
    assert_eq!(far.stats()?.received, 1);
    // A part of this one had left.
    let long = lab.run_until(limit, long.delivered()).await;
    assert!(matches!(long, Err(Error::DeliveryUncertain)), "{long:?}");
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_call_right_after_a_change_of_networks_is_answered() -> Result<()> {
    const CALLS: u8 = 12;
    let mut lab = lab(45, 2)?;
    let (client, server) = (lab.peer(0, 1)?, lab.peer(1, 0)?);
    let both =
        async { tokio::try_join!(client.service_client("echo"), server.listen_service("echo")) };
    let (client, mut server) = lab.run_until(Duration::from_secs(10), both).await?;
    let served = tokio::spawn(async move {
        let mut calls: Vec<u8> = Vec::new();
        while calls.len() < CALLS.into() {
            let Ok(request) = server.accept().await else {
                break;
            };
            let body = request.body.clone();
            calls.extend(&body);
            let _ = request.respond(body).await;
        }
        calls
    });
    let node = lab.host(0)?;
    for n in 0..CALLS {
        lab.advance(Duration::from_millis(u64::from(n % 6) * 10))
            .await?;
        let call = async {
            if n < CALLS / 2 {
                node.rebind().await?;
            } else {
                node.suspend().await?;
                node.resume().await?;
            }
            let mut reply = client.call([n], Duration::from_secs(20)).await?;
            reply.next().await
        };
        let reply = lab.run_until(Duration::from_secs(30), call).await;
        assert_eq!(reply?, Some(vec![n]), "call {n}");
    }
    // Nobody got a call twice.
    assert_eq!(served.await.unwrap(), (0..CALLS).collect::<Vec<_>>());
    Ok(())
}

/// The application keeps a call without reading its reply. The server only has to
/// wait for that until the time of the call is up.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_call_that_nobody_reads_ends_at_its_time_limit() -> Result<()> {
    let mut lab = lab(47, 2)?;
    let (client, server) = (lab.peer(0, 1)?, lab.peer(1, 0)?);
    let both =
        async { tokio::try_join!(client.service_client("log"), server.listen_service("log")) };
    let (client, mut server) = lab.run_until(Duration::from_secs(10), both).await?;
    // One beside it takes longer, and one ends before.
    let exchange = async {
        let mut long = client.call([1], Duration::from_secs(60)).await?;
        let mut request = server.accept().await?;
        drop(client.call([2], Duration::from_secs(1)).await?);
        let mut unread = client.call([3], Duration::from_secs(5)).await?;
        let mut stuck = loop {
            let next = server.accept().await?;
            if next.body == [3] {
                break next;
            }
        };
        let start = tokio::time::Instant::now();
        let error = loop {
            if let Err(error) = stuck.chunk([4]).await {
                break error;
            }
        };
        assert!(matches!(error, Error::Cancelled), "{error:?}");
        let waited = start.elapsed().as_secs_f32();
        assert!((4.0..7.0).contains(&waited), "{waited} s");
        // What has arrived can still be read. Then it is clear that the rest is missing.
        for _ in 0..16 {
            assert_eq!(unread.next().await?, Some(vec![4]));
        }
        assert!(matches!(unread.next().await, Err(Error::DeliveryUncertain)));
        request.chunk([5]).await?;
        assert_eq!(long.next().await?, Some(vec![5]));
        Ok(())
    };
    lab.run_until(Duration::from_secs(20), exchange).await
}

/// The connection carries less than the busy channel sends, so that its next
/// message always waits.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_large_message_gets_through_beside_a_busy_channel() -> Result<()> {
    use leynet_host::simulation::Link;
    use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering::Relaxed};
    const RATE: u64 = 1 << 20;
    // 16 messages may be under way, which limits the small ones to 320 KiB/s.
    for (small, least) in [(1024, RATE / 5), (16384, RATE * 7 / 10)] {
        let mut lab = lab(51, 2)?;
        let (tx, rx) = lab_channel(&mut lab, "busy", Default::default()).await?;
        let (big, far) = lab_channel(&mut lab, "large", Default::default()).await?;
        let delay = Duration::from_millis(25);
        for (from, to) in [(0, 1), (1, 0)] {
            let link = Link {
                delay,
                ..Default::default()
            };
            lab.link(from, to, link)?;
        }
        lab.bandwidth(0, 1, RATE, 256 * 1024)?;
        let received = Arc::new(AtomicUsize::new(0));
        let count = received.clone();
        let reading = tokio::spawn(async move {
            while let Ok(message) = rx.receive().await {
                count.fetch_add(message.len(), Relaxed);
            }
        });
        let writing = tokio::spawn(async move {
            while let Ok(receipt) = tx.queue(vec![1; small]).await {
                drop(receipt);
            }
        });
        lab.advance(Duration::from_secs(2)).await?;
        let before = received.load(Relaxed);
        lab.advance(Duration::from_secs(5)).await?;
        let alone = (received.load(Relaxed) - before) as u64;
        assert!(alone > 5 * least, "{small}: {alone} bytes in 5 s");
        for _ in 0..5 {
            let send = big.send(vec![2; MAX_MESSAGE]);
            lab.run_until(Duration::from_secs(5), send).await?;
            assert_eq!(far.receive().await?.len(), MAX_MESSAGE);
        }
        assert!(!writing.is_finished() && !reading.is_finished());
        writing.abort();
        reading.abort();
    }
    Ok(())
}

/// The other end of one channel is gone, and the application goes on writing.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn a_channel_that_waits_for_its_peer_leaves_room_for_others() -> Result<()> {
    let mut lab = lab(55, 2)?;
    let (left, gone) = lab_channel(&mut lab, "left", Default::default()).await?;
    let (near, far) = lab_channel(&mut lab, "right", Default::default()).await?;
    // Its goodbye does not arrive, because the network is away.
    lab.partition(&[0], &[1])?;
    drop(gone);
    lab.advance(Duration::from_secs(1)).await?;
    lab.heal()?;
    lab.reset(0)?;
    lab.advance(Duration::from_secs(3)).await?;
    assert!(!left.stats()?.ready && near.stats()?.ready);
    let waiting = tokio::spawn(async move {
        while let Ok(receipt) = left.queue(vec![0; MAX_MESSAGE]).await {
            drop(receipt);
        }
    });
    lab.advance(Duration::from_secs(1)).await?;
    let send = near.send(vec![1; MAX_MESSAGE]);
    lab.run_until(Duration::from_secs(5), send).await?;
    assert_eq!(far.receive().await?.len(), MAX_MESSAGE);
    assert!(!waiting.is_finished());
    waiting.abort();
    Ok(())
}

/// Send a file at 1 MiB/s and disturb that. Each side may try again once, and
/// both have to finish within a minute after that.
#[cfg(feature = "simulation")]
async fn transfer_in_lab(
    mebibytes: u32,
    disturb: impl AsyncFnOnce(
        &mut leynet_host::simulation::Lab,
        &[leynet_host::TransferControl; 2],
    ) -> Result<()>,
) -> Result<()> {
    use leynet_host::TransferJob;
    let mut lab = lab(61, 2)?;
    lab.advance(Duration::from_secs(3)).await?;
    lab.bandwidth(0, 1, 1 << 20, 256 * 1024)?;
    let folder = tempfile::tempdir()?;
    let path = |name| folder.path().join(name);
    let data: Vec<u8> = (0..mebibytes << 20).map(|n| (n % 251) as u8).collect();
    std::fs::write(path("source"), &data)?;
    let (a, b) = (lab.peer(0, 1)?, lab.peer(1, 0)?);
    let limit = Some(data.len() as u64);
    let controls: [leynet_host::TransferControl; 2] = Default::default();
    let send = TransferJob::open(a, "archive", path("source"), None, path("up")).await?;
    let receive = TransferJob::open(b, "archive", path("target"), limit, path("down")).await?;
    let send = send.spawn(controls[0].clone(), 2);
    let receive = receive.spawn(controls[1].clone(), 2);
    disturb(&mut lab, &controls).await?;
    let both = async { Ok(tokio::join!(send, receive)) };
    let (sent, received) = lab.run_until(Duration::from_secs(60), both).await?;
    assert_eq!(sent.unwrap()?, received.unwrap()?);
    assert_eq!(std::fs::read(path("target"))?, data);
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn durable_transfers_survive_a_change_of_the_network() -> Result<()> {
    // While both agree, while the file is on its way, and at the end of it.
    for at in [60, 90, 110, 125, 500, 1100] {
        for moved in 0..3 {
            let result = transfer_in_lab(1, async |lab, _| {
                lab.advance(Duration::from_millis(at)).await?;
                match moved {
                    // Both notice it at once.
                    2 => lab.reset(0),
                    device => lab.host(device)?.rebind().await,
                }
            });
            let result = result.await;
            assert!(result.is_ok(), "{moved} moved after {at} ms: {result:?}");
        }
    }
    Ok(())
}

/// What the receiver has confirmed but not read yet is lost with the old path.
#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn durable_transfers_repeat_what_nobody_has_read() -> Result<()> {
    for sender_waits in [false, true] {
        transfer_in_lab(4, async |lab, [sender, receiver]| {
            lab.advance(Duration::from_secs(1)).await?;
            receiver.pause();
            lab.advance(Duration::from_millis(300)).await?;
            if sender_waits {
                // Then nothing is under way, and it does not notice the change.
                sender.pause();
            }
            lab.advance(Duration::from_secs(2)).await?;
            lab.reset(0)?;
            lab.advance(Duration::from_secs(2)).await?;
            sender.resume();
            receiver.resume();
            Ok(())
        })
        .await?;
    }
    Ok(())
}

#[cfg(feature = "simulation")]
#[tokio::test(start_paused = true)]
async fn durable_transfers_wait_while_the_application_pauses() -> Result<()> {
    transfer_in_lab(4, async |lab, _| {
        lab.advance(Duration::from_secs(1)).await?;
        let nodes = [lab.host(0)?, lab.host(1)?];
        for node in &nodes {
            node.suspend().await?;
        }
        // Nothing is on its way now, so the lab need not take part in this.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        for node in &nodes {
            node.resume().await?;
        }
        Ok(())
    })
    .await
}

/// While it is paused, a member only knows the owner. The same is true for a while
/// after that if the owner allows no time without it.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_offers_its_services_again_after_a_pause() -> Result<()> {
    async fn online(net: &LeyNet, id: Id) -> Result<Peer> {
        loop {
            match net.peer(id) {
                Ok(peer) if peer.status()?.online => return Ok(peer),
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    for window in [Duration::from_secs(3600), Duration::ZERO] {
        let owner = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("com.example.workspace")
            .storage(MemoryStorage::default())
            .offline_window(window)
            .build()
            .await?;
        let (left, right) = (ephemeral().await?, ephemeral().await?);
        let (a, _) = join(&owner, &left).await?;
        let (b, _) = join(&owner, &right).await?;
        let work = async {
            let (to, from) = tokio::try_join!(online(&left, b.id()), online(&right, a.id()))?;
            let mut listener = right.listen("notes").allow([a.id()]);
            let (client, mut server) =
                tokio::try_join!(to.service_client("tally"), from.listen_service("tally"))?;
            right.suspend().await?;
            // Everything that runs notices the pause in this time.
            tokio::time::sleep(Duration::from_millis(500)).await;
            right.resume().await?;
            let answers = async {
                loop {
                    server.accept().await?.respond([2]).await.ok();
                }
                #[allow(unreachable_code)]
                Ok::<_, Error>(())
            };
            let ask = async {
                loop {
                    let call = async {
                        let mut reply = client.call([1], Duration::from_secs(20)).await?;
                        reply.next().await
                    };
                    match call.await {
                        // Sent before this device noticed the pause, or while the
                        // owner did not list the other one.
                        Err(Error::DeliveryUncertain | Error::NoRoute) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        reply => return reply,
                    }
                }
            };
            tokio::select! {
                ended = answers => panic!("the service ended: {ended:?}"),
                reply = ask => assert_eq!(reply?, Some(vec![2])),
            }
            let opening = to.channel("notes");
            let (near, far) = tokio::try_join!(opening.open(), listener.accept_when_ready())?;
            near.send(b"here").await?;
            assert_eq!(far.receive().await?, b"here");
            Ok::<_, Error>(())
        };
        tokio::time::timeout(Duration::from_secs(90), work)
            .await
            .map_err(|_| Error::Expired)??;
    }
    Ok(())
}

/// Somebody waits for the device of one invitation while another replaces it.
#[tokio::test]
async fn a_review_belongs_to_the_invitation_that_was_active() -> Result<()> {
    let (owner, guest) = tokio::try_join!(ephemeral(), ephemeral())?;
    owner.invite().await?;
    let mut first = Box::pin(owner.review());
    assert!(futures_util::poll!(&mut first).is_pending());
    owner.cancel_invite().await?;
    let code = owner.invite().await?;
    let limit = Duration::from_secs(30);
    let joining = async {
        let second = async {
            let pending = owner.review().await?;
            // The first one must not have taken this device.
            assert!(matches!((&mut first).await, Err(Error::Cancelled)));
            pending.approve().await
        };
        tokio::try_join!(second, guest.pair(code))
    };
    let (at_owner, _) = tokio::time::timeout(limit, joining)
        .await
        .map_err(|_| Error::Expired)??;
    assert_eq!(owner.snapshot()?.peers[0].id, at_owner.id().text());

    // Without another one it ends as well.
    owner.invite().await?;
    let mut waiting = Box::pin(owner.accept());
    assert!(futures_util::poll!(&mut waiting).is_pending());
    owner.cancel_invite().await?;
    let ended = tokio::time::timeout(limit, waiting).await;
    assert!(matches!(ended, Ok(Err(Error::Cancelled))));
    Ok(())
}

#[tokio::test]
async fn taking_away_access_ends_what_is_open() -> Result<()> {
    let (owner, member) = tokio::try_join!(ephemeral(), ephemeral())?;
    let (to_member, to_owner) = join(&owner, &member).await?;
    let mut services = owner.serve("files").allow_members();
    let answering = tokio::spawn(async move {
        while let Ok(request) = services.accept().await {
            let _ = request.respond(b"secret").await;
        }
    });
    let ask = async |client: &leynet_host::ServiceClient, limit| {
        let mut stream = client.call([], limit).await?;
        let reply = stream.next().await?;
        assert_eq!(stream.next().await?, None);
        Ok::<_, Error>(reply)
    };
    let limit = Duration::from_secs(30);
    let work = async {
        let client = to_owner.service_client("files").await?;
        assert_eq!(ask(&client, limit).await?.as_deref(), Some(&b"secret"[..]));
        let (near, far) = tokio::try_join!(
            to_member.channel("notes").open(),
            to_owner.channel("notes").accept()
        )?;
        near.send(b"hello").await?;
        assert_eq!(far.receive().await?, b"hello");

        let id = to_member.id();
        owner.set_member(id, "Guest", Access::Packets).await?;
        // The open channel ends, and there is no other way in.
        assert!(near.receive().await.is_err());
        assert!(near.send(b"more").await.is_err());
        assert_eq!(near.stats()?.state, leynet_host::ChannelState::Denied);
        assert!(matches!(
            to_member.channel("notes").open().await,
            Err(Error::Denied)
        ));
        for _ in 0..2 {
            assert!(ask(&client, Duration::from_secs(3)).await.is_err());
        }
        assert_eq!(owner.pressure()?.active_channels, 0);

        // The same client goes on when the owner gives the access back.
        owner.set_member(id, "Guest", Access::Full).await?;
        while !matches!(ask(&client, limit).await, Ok(Some(answer)) if answer == b"secret") {}
        let near = to_member.channel("notes").open().await?;
        near.send(b"again").await?;
        assert_eq!(far.receive().await?, b"again");
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(120), work)
        .await
        .map_err(|_| Error::Expired)??;
    answering.abort();
    Ok(())
}

/// The successor may have taken over by now. Nobody knows, because the write of the
/// handover was interrupted.
#[cfg(feature = "simulation")]
#[tokio::test]
async fn an_owner_that_may_have_retired_does_not_come_back() -> Result<()> {
    use leynet_host::simulation::{StorageFaults, WriteFault};
    let folder = tempfile::tempdir()?;
    let faults = StorageFaults::default();
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(faults.wrap(FileStorage::open(folder.path().join("owner"))?))
        .build()
        .await?;
    let guest = ephemeral().await?;
    let (successor, _) = join(&owner, &guest).await?;
    faults.interrupt(0, WriteFault::AfterCommit)?;
    let retired = owner.retire_owner(successor.id()).await;
    assert!(matches!(retired, Err(Error::DeliveryUncertain)));
    assert!(owner.rebind().await.is_err());
    owner.suspend().await?;
    assert!(owner.resume().await.is_err());
    assert!(owner.invite().await.is_err());
    assert!(!owner.snapshot()?.running);
    owner.shutdown().await
}

/// A way to a meeting point that is only open from time to time.
async fn gate(to: std::net::SocketAddr) -> Result<(String, tokio::sync::watch::Sender<bool>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?.to_string();
    let (open, opened) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            let mut opened = opened.clone();
            tokio::spawn(async move {
                let _ = opened.wait_for(|open| *open).await;
                if let Ok(mut far) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                }
            });
        }
    });
    Ok((address, open))
}

/// Fails if the network does not answer at once.
async fn answers(network: &LeyNet) -> Result<leynet_host::Snapshot> {
    let network = network.clone();
    let asked = tokio::task::spawn_blocking(move || network.snapshot());
    let answer = tokio::time::timeout(Duration::from_secs(2), asked).await;
    answer
        .map_err(|_| Error::Expired)?
        .map_err(|_| Error::State)?
}

#[tokio::test]
async fn a_slow_meeting_point_holds_up_nothing_but_the_invitation() -> Result<()> {
    let server = leynet_host::meeting::Server::bind(([127, 0, 0, 1], 0).into())?;
    let (endpoint, open) = gate(server.address()).await?;
    let owner = LeyNet::builder()
        .identity(Identity::generate()?)
        .namespace("com.example.workspace")
        .storage(MemoryStorage::default())
        .meeting(endpoint)
        .build()
        .await?;
    // The first invitation also creates the network. The next one does not.
    for round in 0..2 {
        let _ = open.send(false);
        let inviting = tokio::spawn({
            let owner = owner.clone();
            async move { owner.invite().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!inviting.is_finished());
        assert_eq!(answers(&owner).await?.running, round > 0);
        // One at a time, as always.
        assert!(matches!(owner.invite().await, Err(Error::State)));
        // Whoever withdraws it meanwhile gets no code that leads nowhere.
        owner.cancel_invite().await?;
        let _ = open.send(true);
        let result = inviting.await.map_err(|_| Error::State)?;
        assert!(matches!(result, Err(Error::Cancelled)), "{round}");

        let code = owner.invite().await?;
        let guest = ephemeral().await?;
        let limit = Duration::from_secs(30);
        let joining = async { tokio::try_join!(owner.accept(), guest.pair(code)) };
        let joined = tokio::time::timeout(limit, joining).await;
        joined.map_err(|_| Error::Expired)??;
        assert_eq!(answers(&owner).await?.peers.len(), round + 1);
    }
    Ok(())
}

/// Both devices are in front of people. One who typed the right code must not look
/// for a mistake in it because the other one said no.
#[tokio::test(flavor = "multi_thread")]
async fn a_declined_device_hears_that_its_code_was_right() -> Result<()> {
    let owner = ephemeral().await?;
    let try_with = |code| async move { ephemeral().await?.pair(code).await.map(drop) };
    // By the application, by nobody, and by a program that gives up the invitation.
    for way in 0..3 {
        let code = owner.invite().await?;
        let decide = async {
            if way == 0 {
                return owner.accept_with(|_| async { false }).await.map(drop);
            }
            let pending = owner.review().await?;
            let left = pending.remaining();
            assert!(left > Duration::from_secs(10) && left <= Duration::from_secs(20));
            if way == 2 {
                owner.cancel_invite().await?;
                return pending.approve().await.map(drop);
            }
            drop(pending);
            Err(Error::Denied)
        };
        let (decided, joined) = tokio::join!(decide, try_with(code));
        assert!(decided.is_err());
        assert!(matches!(joined, Err(Error::Declined)), "{way}: {joined:?}");
        assert!(owner.snapshot()?.peers.is_empty());
    }
    // A wrong code is still called that.
    let code = owner.invite().await?.expose().to_owned();
    let last = if code.ends_with('7') { '8' } else { '7' };
    let wrong = format!("{}{last}", &code[..code.len() - 1]);
    let joined = try_with(PairCode::parse(wrong)?).await;
    assert!(matches!(joined, Err(Error::WrongCode)), "{joined:?}");
    // And the right one works after that.
    let guest = ephemeral().await?;
    tokio::try_join!(owner.accept(), guest.pair(PairCode::parse(code)?))?;
    Ok(())
}

#[tokio::test]
async fn a_device_that_waits_for_its_approval_can_do_everything_else() -> Result<()> {
    let owner = ephemeral().await?;
    for pauses in [false, true] {
        let guest = ephemeral().await?;
        let code = owner.invite().await?;
        let again = PairCode::parse(code.expose().to_owned())?;
        let joining = tokio::spawn({
            let guest = guest.clone();
            async move { guest.pair(code).await.map(|peer| peer.id()) }
        });
        // A person looks at the request for a while.
        let pending = owner.review().await?;
        assert!(!answers(&guest).await?.running);
        assert!(matches!(guest.pair(again).await, Err(Error::State)));
        assert!(matches!(guest.invite().await, Err(Error::State)));
        if pauses {
            let paused = tokio::time::timeout(Duration::from_secs(2), guest.suspend()).await;
            paused.map_err(|_| Error::Expired)??;
        }
        let approving = tokio::spawn(async move { pending.approve().await.map(|p| p.id()) });
        if pauses {
            // It is a member now, and starts when the application goes on.
            let end = tokio::time::Instant::now() + Duration::from_secs(10);
            while answers(&guest).await?.peers.is_empty() {
                assert!(tokio::time::Instant::now() < end);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(!answers(&guest).await?.running);
            guest.resume().await?;
        }
        let at_guest = joining.await.map_err(|_| Error::State)??;
        let at_owner = approving.await.map_err(|_| Error::State)??;
        assert_eq!(at_guest.text(), owner.snapshot()?.id);
        assert_eq!(at_owner.text(), guest.snapshot()?.id);
        assert!(answers(&guest).await?.running);
    }
    Ok(())
}
