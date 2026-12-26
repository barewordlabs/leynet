//! Files that version 1 wrote. Every later version has to open them and go on
//! with the work in them. Never regenerate them for a released format: add a
//! new folder beside `v1`, and keep reading this one.
#![cfg(feature = "simulation")]
use leynet_host::{
    Delivery, Error, FileStorage, IdentityProvider, LeyNet, Profiles, Recovery, RestartReadiness,
    Result, SavedDirectory,
    identity::{Id, Identity},
};
use std::path::{Path, PathBuf};
use std::time::Duration;

const NAMESPACE: &str = "com.example.stored";
const KEYS: [u8; 3] = [41, 42, 43];
const FOLDER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stored/v1");

async fn open(folder: &Path, key: u8) -> Result<LeyNet> {
    LeyNet::builder()
        .identity(Identity::from_secret([key; 32])?)
        .namespace(NAMESPACE)
        .storage(FileStorage::open(folder)?)
        .offline_window(Duration::from_secs(30 * 24 * 3600))
        .build()
        .await
}
fn body() -> Vec<u8> {
    (0..20_000u32).map(|n| (n % 251) as u8).collect()
}
/// Running total of all commands.
fn add(state: &[u8], command: &[u8]) -> Result<Vec<u8>> {
    let total = state.first().copied().unwrap_or(0);
    Ok(vec![command.iter().fold(total, |a, b| a.wrapping_add(*b))])
}

/// Run once for a new version, with `-- --ignored` and the folder's path in
/// `LEYNET_STORED`. Uses throwaway keys.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "writes the files that the other test reads"]
async fn write() -> Result<()> {
    let folder = PathBuf::from(std::env::var_os("LEYNET_STORED").ok_or(Error::Configuration)?);
    std::fs::create_dir_all(&folder)?;
    let owner = open(&folder.join("owner"), KEYS[0]).await?;
    let member = open(&folder.join("member"), KEYS[1]).await?;
    let removed = LeyNet::builder()
        .identity(Identity::from_secret([KEYS[2]; 32])?)
        .namespace(NAMESPACE)
        .storage(leynet_host::MemoryStorage::default())
        .build()
        .await?;
    let code = owner.invite().await?;
    let (at_owner, to_owner) = tokio::try_join!(owner.accept(), member.pair(code))?;
    let code = owner.invite().await?;
    let (gone, _) = tokio::try_join!(owner.accept(), removed.pair(code))?;
    owner.revoke(gone.id()).await?;
    owner.bind_device("alice", at_owner.id(), true).await?;

    let topic = FileStorage::open_broadcast(folder.join("topic"))?;
    let log = std::sync::Arc::new(owner.broadcast("changes", [at_owner.id()], topic).await?);
    let serving = tokio::spawn({
        let log = log.clone();
        async move { log.run().await }
    });
    let client = to_owner.broadcast_client("changes").await?;
    assert_eq!(client.send("editor", b"first").await?, 1);
    assert_eq!(client.send("editor", b"second").await?, 2);
    client.acknowledge(1).await?;
    let (counter, mut server) = tokio::try_join!(
        to_owner.service_client("counter"),
        at_owner.listen_service("counter")
    )?;
    let (receipt, applied) = tokio::join!(
        counter.submit("tally", [5], Duration::from_secs(10)),
        async {
            server
                .accept()
                .await?
                .apply(folder.join("counter"), add)
                .await
        }
    );
    assert_eq!(receipt?, applied?);
    let book = owner.recovery();
    book.stage("weekly", "documents", [at_owner.id()], &body())
        .await?;
    while member.health().await?.offline.restart != RestartReadiness::Saved {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    serving.abort();
    let (key, sealed) = Recovery::protect(&Identity::from_secret([KEYS[0]; 32])?, NAMESPACE)?;
    std::fs::write(folder.join("recovery-key.bin"), *key)?;
    std::fs::write(folder.join("recovery.bin"), sealed)?;
    member.shutdown().await?;
    owner.shutdown().await
}

/// A private copy, with the owner's meeting point on a port that is free here.
fn copy(from: &Path, to: &Path, ports: &mut Vec<(String, String)>) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut folder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
    folder.create(to)?;
    let mut entries: Vec<_> = std::fs::read_dir(from)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &target, ports)?;
            continue;
        }
        let mut data = std::fs::read(entry.path())?;
        if entry.file_name() == "network.json" {
            let mut text = String::from_utf8(data).map_err(|_| Error::Configuration)?;
            let key = "\"meeting\":\"";
            let start = text.find(key).ok_or(Error::Configuration)? + key.len();
            let end = start + text[start..].find('"').ok_or(Error::Configuration)?;
            let old = text[start..end].to_owned();
            if ports.is_empty() {
                let free = std::net::TcpListener::bind("127.0.0.1:0")?;
                ports.push((old.clone(), free.local_addr()?.to_string()));
            }
            assert_eq!(ports[0].0, old, "both devices share one meeting point");
            text = text.replace(&old, &ports[0].1);
            data = text.into_bytes();
        }
        std::fs::write(target, data)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_network_opens_and_finishes_its_work() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let folder = temporary.path().join("copy");
    copy(Path::new(FOLDER), &folder, &mut Vec::new())?;
    let ids: Vec<Id> = {
        let owner = open(&folder.join("owner"), KEYS[0]).await?;
        // What the owner knew.
        let snapshot = owner.snapshot()?;
        assert_eq!((snapshot.owner, snapshot.peers.len()), (Some(true), 1));
        let member = Id::parse(&snapshot.peers[0].id)?;
        assert_eq!(owner.account_peer("alice")?.id(), member);
        let revoked = owner.revoked()?;
        assert!(revoked.len() == 1 && revoked[0] != member);
        let receipt = owner.recovery().publication("weekly").await?.receipt();
        assert_eq!(receipt.recipients[&member.text()], Delivery::Pending);
        let owner_id = Id::parse(&snapshot.id)?;
        owner.shutdown().await?;
        vec![owner_id, member]
    };
    // The key envelope gives back the same device.
    let key = std::fs::read(folder.join("recovery-key.bin"))?;
    let key: [u8; 32] = key.try_into().map_err(|_| Error::Configuration)?;
    let recovery = Recovery::open(key.into(), std::fs::read(folder.join("recovery.bin"))?)?;
    let identity = recovery.load(NAMESPACE)?;
    assert_eq!(
        identity.contact(),
        Identity::from_secret([KEYS[0]; 32])?.contact()
    );
    // The member's copy of the list, which may be older than the window here.
    let list = std::fs::read(folder.join("member/directory.bin"))?;
    let list = SavedDirectory::decode(&list)?;
    assert!(list.same_roster(&SavedDirectory::decode(&list.encode()?)?));
    let profiles = std::fs::read(folder.join("host-profiles.json"))?;
    let profiles = Profiles::decode(&profiles)?;
    assert_eq!(profiles.names(), ["Personal"]);
    assert_eq!(profiles.peers()[0].name, "Desk");

    // Both devices come back and finish what was stored.
    let (at, beside) = (folder.join("owner"), folder.join("member"));
    let (owner, member) = tokio::try_join!(open(&at, KEYS[0]), open(&beside, KEYS[1]))?;
    let work = async {
        let (at_owner, to_owner) = (owner.peer(ids[1])?, member.peer(ids[0])?);
        while !(at_owner.status()?.online && to_owner.status()?.online) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (inbox, delivered) = tokio::try_join!(to_owner.channel("documents").accept(), async {
            let group = owner.open_group("documents", [ids[1]]).await?;
            let job = owner.recovery().publication("weekly").await?;
            job.deliver(&group).await
        })?;
        assert_eq!(inbox.receive().await?, body());
        assert_eq!(
            delivered.receipt().recipients[&ids[1].text()],
            Delivery::Acknowledged
        );
        // The topic continues after its two rows, with the reader where it was.
        let topic = FileStorage::open_broadcast(folder.join("topic"))?;
        let log = owner.broadcast("changes", [ids[1]], topic).await?;
        let (position, readers) = log.lag()?;
        assert_eq!((position, readers[&ids[1]]), (2, 1));
        let session = async {
            let client = to_owner.broadcast_client("changes").await?;
            let row = client.next().await?.ok_or(Error::State)?;
            assert_eq!((row.position, row.payload.as_slice()), (2, &b"second"[..]));
            client.acknowledge(2).await?;
            client.send("editor", b"third").await
        };
        tokio::select! {
            position = session => assert_eq!(position?, 3),
            ended = log.run() => ended?,
        }
        // The counter held 5. Its writer goes on with the second command.
        let (counter, mut server) = tokio::try_join!(
            to_owner.service_client("counter"),
            at_owner.listen_service("counter")
        )?;
        let (receipt, applied) = tokio::join!(
            counter.submit("tally", [6], Duration::from_secs(10)),
            async {
                let request = server.accept().await?;
                let check = |state: &[u8], command: &[u8]| {
                    assert_eq!((state, command), (&[5u8][..], &[6u8][..]));
                    add(state, command)
                };
                request.apply(folder.join("counter"), check).await
            }
        );
        assert_eq!(receipt?.sequence, 2);
        assert_eq!(applied?.sequence, 2);
        Ok::<_, Error>(())
    };
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .map_err(|_| Error::Expired)??;
    tokio::try_join!(owner.shutdown(), member.shutdown())?;
    Ok(())
}
