use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use tempfile::{TempDir, tempdir};

use super::*;
use crate::{
    identity::{self, Vault},
    supervisor,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dir,
            fs::Permissions::from_mode(if dir.is_dir() { 0o700 } else { 0o600 }),
        )
        .unwrap();
    }
    #[cfg(windows)]
    if dir.is_dir() {
        crate::windows::tests::private(dir);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = dir;
}

fn fixture() -> (TempDir, Value) {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    private(dir);
    let key = dir.join("wrapping.key");
    fs::write(&key, [42; 32]).unwrap();
    private(&key);
    let value = json!({"cluster":"field","run_dir":dir,"health":"127.0.0.1:9402",
        "service":{"role":"owner","key_file":key}});
    (tmp, value)
}

fn config(tmp: &TempDir, value: &Value) -> Result<Config> {
    let path = tmp.path().join("owner.json");
    fs::write(&path, value.to_string())?;
    Config::read(&path)
}

async fn init(cfg: &Config) -> Result<()> {
    identity::initialize(
        cfg,
        &Store::connect(cfg).await?,
        Some("Field".into()),
        Some("127.0.0.1:4321".into()),
    )
    .await
}

#[test]
fn ambiguous_or_unavailable_backends_never_fall_back() {
    let (tmp, mut v) = fixture();
    v["state_file"] = json!(tmp.path().join("owner.sac"));
    v["database"] = json!({"host":"localhost","port":5432,"user":"owner","name":"field"});
    assert!(config(&tmp, &v).is_err());
    v["database"] = Value::Null;
    assert!(config(&tmp, &v).is_err());
    v.as_object_mut().unwrap().remove("database");
    v["raft"] = json!({"id":1,"peers":(["127.0.0.1:3211";3]),"key_file":tmp.path().join("key")});
    assert!(config(&tmp, &v).is_err());
}

#[tokio::test]
async fn standalone_reopens_sealed_state_and_excludes_other_writers() -> TestResult {
    let (tmp, v) = fixture();
    let mut cfg = config(&tmp, &v)?;
    init(&cfg).await?;
    assert!(matches!(init(&cfg).await, Err(Failure::Conflict)));
    assert!(fs::read(&cfg.state_file)?.starts_with(b"SAC1"));
    let db = Store::serving(&cfg).await?;
    assert!(matches!(Store::serving(&cfg).await, Err(Failure::Busy)));
    let first = db.load().await?;
    let vault = Vault::open(&cfg)?;
    let owner = vault.unseal(&first)?;
    let grant = db.acquire(&first).await?.unwrap();
    assert!(db.acquire(&db.load().await?).await?.is_none());
    let sealed = vault.seal(1, &owner, &owner.profiles)?;
    db.save(grant.epoch, 0, &sealed).await?;
    assert!(matches!(
        db.save(grant.epoch, 0, &sealed).await,
        Err(Failure::Fenced)
    ));
    db.renew(&grant).await?;
    drop(db);
    assert!(!grant.fence.valid());
    supervisor::check(&cfg).await?;
    let db = Store::serving(&cfg).await?;
    let saved = db.load().await?;
    assert_eq!(saved.revision, 1);
    assert!(vault.unseal(&saved)?.key == owner.key);
    let next = db.acquire(&saved).await?.unwrap();
    assert!(next.epoch > grant.epoch);
    assert!(db.save(grant.epoch, 1, &sealed).await.is_err());
    db.release(&next).await?;
    assert!(db.save(next.epoch, 1, &sealed).await.is_err());
    drop(db);
    cfg.cluster = "other".into();
    assert!(Store::connect(&cfg).await.is_err());
    cfg.cluster = "field".into();
    fs::write(&cfg.state_file, b"SAC1")?;
    assert!(init(&cfg).await.is_err());
    Ok(())
}

#[tokio::test]
async fn disabled_migration_cannot_serve_until_exact_activation() -> TestResult {
    let (tmp, v) = fixture();
    let cfg = config(&tmp, &v)?;
    let db = Store::connect(&cfg).await?;
    db.insert(&[1; 104], false).await?;
    drop(db);
    let db = Store::connect(&cfg).await?;
    let mut state = db.load().await?;
    assert!(db.acquire(&state).await?.is_none());
    state.sealed[0] = 2;
    assert!(matches!(db.activate(&state).await, Err(Failure::Conflict)));
    db.activate(&db.load().await?).await?;
    assert!(db.load().await?.enabled);
    drop(db);
    assert!(matches!(supervisor::check(&cfg).await, Err(Failure::Seal)));
    Ok(())
}

#[tokio::test]
async fn uncertain_publication_stops_the_writer() -> TestResult {
    let (tmp, v) = fixture();
    let cfg = config(&tmp, &v)?;
    init(&cfg).await?;
    let db = local::Local::open(&cfg)?;
    let state = db.load()?;
    let grant = db.acquire(&state)?.unwrap();
    db.fail_next_publish()?;
    assert!(db.save(grant.epoch, 0, &state.sealed).is_err());
    assert!(db.renew(&grant).is_err());
    assert!(db.load().is_err());
    drop(db);
    assert!(!grant.fence.valid());
    let recovered = Store::connect(&cfg).await?.load().await?;
    assert_eq!(recovered.revision, 0);
    Ok(())
}

#[cfg(feature = "raft")]
mod raft_cluster {
    use super::*;
    use std::net::TcpListener;
    use tokio::time::{Duration, sleep, timeout};
    async fn elect(nodes: &[Option<Store>]) -> (usize, Grant) {
        timeout(Duration::from_secs(35), async {
            loop {
                for (i, node) in nodes.iter().enumerate() {
                    if let Some(db) = node
                        && let Some(grant) = db.acquire(&db.load().await.unwrap()).await.unwrap()
                    {
                        return (i, grant);
                    }
                }
                sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .expect("no majority leader")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quorum_replication_snapshot_restart_and_fencing() -> TestResult {
        let (tmp, mut v) = fixture();
        let key = tmp.path().join("raft.key");
        fs::write(&key, [35; 32])?;
        private(&key);
        let ports = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let peers = ports
            .iter()
            .map(|s| s.local_addr().unwrap())
            .collect::<Vec<_>>();
        let mut configs = vec![];
        for id in 1..=3 {
            v["state_file"] = json!(tmp.path().join(format!("{id}.sac")));
            v["raft"] = json!({"id":id,"peers":peers,"key_file":key});
            configs.push(config(&tmp, &v)?);
        }
        init(&configs[0]).await?;
        for cfg in &configs[1..] {
            fs::copy(&configs[0].state_file, &cfg.state_file)?;
        }
        drop(ports);
        let mut nodes = vec![];
        for cfg in &configs {
            nodes.push(Some(Store::serving(cfg).await?));
        }
        let (leader, grant) = elect(&nodes).await;
        let late = (leader + 1) % 3;
        nodes[late] = None;
        let db = nodes[leader].as_ref().unwrap();
        let vault = Vault::open(&configs[leader])?;
        let owner = vault.unseal(&db.load().await?)?;
        // Force the absent peer past the in-memory log retention boundary.
        for rev in 0..20 {
            db.renew(&grant).await?;
            let sealed = vault.seal(rev + 1, &owner, &owner.profiles)?;
            db.save(grant.epoch, rev, &sealed).await?;
        }
        let committed = db.load().await?;
        assert_eq!(committed.revision, 20);
        let backup = tmp.path().join("owner.bin");
        let Store::Raft(client) = db else {
            panic!("missing Raft client")
        };
        let result = client
            .admin(consensus::Admin::Export {
                output: backup.clone(),
                learner: None,
            })
            .await?;
        assert_eq!(result["revision"], 20);
        let slow = tmp.path().join("delayed-backup.bin");
        // Longer than election and client deadlines. Heartbeats and quorum
        // reads must continue and a second export cannot pile up.
        db.renew(&grant).await?;
        assert!(matches!(
            client
                .admin(consensus::Admin::Export {
                    output: slow.clone(),
                    learner: None
                })
                .await,
            Err(Failure::Fenced)
        ));
        db.renew(&grant).await?;
        assert!(matches!(
            client
                .admin(consensus::Admin::Export {
                    output: tmp.path().join("busy.bin"),
                    learner: None
                })
                .await,
            Err(Failure::Busy)
        ));
        timeout(Duration::from_secs(6), async {
            while !slow.exists() {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        db.renew(&grant).await?;
        assert_eq!(db.load().await?.epoch, grant.epoch);
        nodes[late] = Some(Store::serving(&configs[late]).await?);
        timeout(Duration::from_secs(15), async {
            loop {
                let replica = nodes[late].as_ref().unwrap().load().await.unwrap();
                if replica == committed {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        nodes[leader] = None;
        assert!(!grant.fence.valid());
        let (winner, next) = elect(&nodes).await;
        assert_ne!(leader, winner);
        assert!(next.epoch > grant.epoch);
        let db = nodes[winner].as_ref().unwrap();
        let saved = db.load().await?;
        assert!(saved.sealed == committed.sealed && vault.unseal(&saved)?.key == owner.key);
        assert!(db.save(grant.epoch, 20, &saved.sealed).await.is_err());
        db.renew(&next).await?;
        for (i, node) in nodes.iter_mut().enumerate() {
            if i != winner {
                *node = None;
            }
        }
        sleep(Duration::from_millis(200)).await;
        let db = nodes[winner].as_ref().unwrap();
        assert!(db.renew(&next).await.is_err());
        let sealed = vault.seal(21, &owner, &owner.profiles)?;
        assert!(db.save(next.epoch, 20, &sealed).await.is_err());
        assert_eq!(db.load().await?.revision, 20);
        drop(nodes);
        // Wait for the actor to close its exclusive file before reopening.
        timeout(Duration::from_secs(5), async {
            loop {
                match Store::connect(&configs[winner]).await {
                    Err(Failure::Busy) => sleep(Duration::from_millis(50)).await,
                    Ok(db) => {
                        assert!(db.load().await.unwrap().sealed == committed.sealed);
                        break;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await?;

        // Recovery must retain the actual sealed owner and roster. A wrong
        // wrapping key must fail before a destination is created.
        let rotated = tmp.path().join("rotated.key");
        fs::write(&rotated, [51; 32])?;
        private(&rotated);
        v["raft"]["key_file"] = json!(rotated);
        v["state_file"] = json!(tmp.path().join("recovered.sac"));
        let recovered = config(&tmp, &v)?;
        v["service"]["key_file"] = json!(key);
        let wrong = config(&tmp, &v)?;
        assert!(consensus::install(&wrong, &backup, Some((&key, 20, true))).is_err());
        assert!(!recovered.state_file.exists());
        consensus::install(&recovered, &backup, Some((&key, 20, true)))?;
        let restored = Store::connect(&recovered).await?.load().await?;
        assert_eq!(restored.revision, 20);
        assert!(restored.sealed == committed.sealed);
        let identity = Vault::open(&recovered)?.unseal(&restored)?;
        assert!(identity.key == owner.key);
        assert!(identity.profiles.encode()? == owner.profiles.encode()?);
        Ok(())
    }
}
