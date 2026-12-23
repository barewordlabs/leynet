//! Live PostgreSQL tests run by infra/scripts/test-postgres.sh. The daemon
//! always connects as a restricted login. Only fault injection uses admin.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use leynet_core::identity::Identity;
use leynet_host::{Profiles, lock_profiles, meeting::Wire};
use serde_json::json;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use crate::config::{Config, private_file};
use crate::control::Monitor;
use crate::identity::{self, Vault};
use crate::store::Store;
use crate::{Failure, supervisor};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

fn config(name: &str, relay: Option<std::net::SocketAddr>) -> Config {
    let socket = PathBuf::from(std::env::var_os("LEYNET_TEST_PG").expect("run test-postgres.sh"));
    assert!(socket.is_absolute());
    let dir = socket.join(name);
    fs::create_dir(&dir).unwrap();
    let (cluster, user, service) = if let Some(listen) = relay {
        (
            "meet-us",
            "leynet_relay",
            json!({"role":"relay", "listen":listen}),
        )
    } else {
        let path = dir.join("wrapping.key");
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut()).unwrap();
        write_private(&path, key.as_slice()).unwrap();
        (
            "field",
            "leynet_owner",
            json!({"role":"owner", "key_file":path}),
        )
    };
    serde_json::from_value(json!({
        "cluster":cluster, "run_dir":dir, "health":"127.0.0.1:9402",
        "database":{"name":name, "user":user, "host":socket, "port":5432},
        "service":service
    }))
    .unwrap()
}

async fn inject(cfg: &Config, sql: &str) -> TestResult {
    let db = cfg.database.as_ref().unwrap();
    let (admin, connection) = tokio_postgres::Config::new()
        .host(&db.host)
        .port(db.port)
        .dbname(&db.name)
        .user("admin")
        .connect(tokio_postgres::NoTls)
        .await?;
    tokio::spawn(connection);
    admin.batch_execute(sql).await?;
    Ok(())
}

async fn wait_for(condition: impl Fn() -> bool) {
    timeout(Duration::from_secs(16), async {
        while !condition() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timed out waiting for lease transition");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires infra/scripts/test-postgres.sh"]
async fn relay_standby_takes_over_after_leader_loss() -> TestResult {
    let listen = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let cfg = Arc::new(config("failover", Some(listen)));
    let db = Store::connect(&cfg).await?;
    identity::initialize(&cfg, &db, None, None).await?;

    let (stop, rx) = watch::channel(false);
    let first = Arc::new(Monitor::default());
    let leader = tokio::spawn(supervisor::run(cfg.clone(), first.clone(), rx.clone()));
    wait_for(|| first.acquisitions.load(Relaxed) == 1).await;
    let epoch = db.load().await?.epoch;
    assert_eq!(epoch, 1);
    let register =
        move || Wire::register_data(&listen.to_string(), [1; 8], true, &[2; 32]).map(drop);
    tokio::task::spawn_blocking(register).await??;

    let second = Arc::new(Monitor::default());
    let standby = tokio::spawn(supervisor::run(cfg, second.clone(), rx));
    wait_for(|| second.epoch.load(Relaxed) == epoch).await;
    assert!(db.acquire(&db.load().await?).await?.is_none());
    assert_eq!(second.acquisitions.load(Relaxed), 0);

    // Cancel without graceful release. The standby must wait for PostgreSQL's
    // real lease deadline, then serve on the same address with a higher epoch.
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    assert!(db.acquire(&db.load().await?).await?.is_none());
    wait_for(|| second.acquisitions.load(Relaxed) == 1).await;
    assert_eq!(second.epoch.load(Relaxed), epoch + 1);
    assert_eq!(db.load().await?.epoch, epoch + 1);
    tokio::task::spawn_blocking(register).await??;
    stop.send_replace(true);
    timeout(Duration::from_secs(5), standby).await???;
    assert!(db.acquire(&db.load().await?).await?.is_some());
    Ok(())
}

#[tokio::test]
#[ignore = "requires infra/scripts/test-postgres.sh"]
async fn stale_epoch_cannot_renew_save_or_release_successor() -> TestResult {
    let cfg = config("fencing", None);
    let old = Store::connect(&cfg).await?;
    let new = Store::connect(&cfg).await?;
    identity::initialize(
        &cfg,
        &old,
        Some("Field".into()),
        Some("127.0.0.1:4321".into()),
    )
    .await?;
    let initial = old.load().await?;
    let prior = old.acquire(&initial).await?.unwrap();
    let vault = Vault::open(&cfg)?;
    let owner = vault.unseal(&initial)?;
    let sealed = vault.seal(1, &owner, &owner.profiles)?;

    // Advance only the database deadline so the old local fence and revision
    // are still valid. The epoch must independently reject stale operations.
    inject(&cfg, "UPDATE leynet.instances SET expires='-infinity'").await?;
    assert!(new.acquire(&initial).await?.is_none());
    let current = new.acquire(&new.load().await?).await?.unwrap();
    assert_eq!(current.epoch, prior.epoch + 1);
    assert!(prior.fence.valid());
    assert!(matches!(old.renew(&prior).await, Err(Failure::Fenced)));
    assert!(matches!(
        old.save(prior.epoch, 0, &sealed).await,
        Err(Failure::Fenced)
    ));
    old.release(&prior).await?;
    new.renew(&current).await?;
    new.save(current.epoch, 0, &sealed).await?;
    assert!(matches!(
        new.save(current.epoch, 0, &sealed).await,
        Err(Failure::Fenced)
    ));
    let saved = new.load().await?;
    assert_eq!((saved.epoch, saved.revision), (current.epoch, 1));
    assert!(vault.unseal(&saved)?.key == owner.key);
    Ok(())
}

#[tokio::test]
#[ignore = "requires infra/scripts/test-postgres.sh"]
async fn move_owner_preserves_source_until_staged_and_resumes_after_rename() -> TestResult {
    let cfg = config("migration", None);
    let db = Store::connect(&cfg).await?;
    let dir = &cfg.run_dir;
    let root = Identity::generate()?.storage_key();
    write_private(&dir.join("identity"), root.as_slice())?;
    let peer = Identity::generate()?.contact();
    let profiles = Profiles::decode(&serde_json::to_vec(&json!({
        "format_version":1, "selected":1, "networks":[
            {"name":"Personal", "salt":null, "peers":[]},
            {"name":"Field", "salt":([7u8; 16]), "group":{"owner":true, "meeting":"127.0.0.1:4321"},
             "peers":[{"name":"Member", "card":peer, "access":"services"}]}
        ]
    }))?)?;
    let expected = profiles.identity(&root)?.contact();
    let source = dir.join("peers.json");
    let original = profiles.encode()?;
    write_private(&source, &original)?;
    let migrate = || identity::move_owner(&cfg, &db, dir, "Field".into());

    let session = lock_profiles(dir, false)?;
    assert!(matches!(migrate().await, Err(Failure::Busy)));
    drop(session);
    inject(&cfg, "REVOKE INSERT ON leynet.instances FROM leynet_owner").await?;
    assert!(matches!(migrate().await, Err(Failure::Database)));
    assert!(matches!(db.load().await, Err(Failure::Missing)));
    assert!(fs::read(&source)? == *original);

    // Lose permission at the last SQL statement, after the atomic rename.
    inject(
        &cfg,
        "GRANT INSERT ON leynet.instances TO leynet_owner;
                  REVOKE UPDATE(enabled) ON leynet.instances FROM leynet_owner",
    )
    .await?;
    assert!(matches!(migrate().await, Err(Failure::Database)));
    let staged = db.load().await?;
    assert!(!staged.enabled);
    assert!(db.acquire(&staged).await?.is_none());
    let remaining = Profiles::personal(vec![]).encode()?;
    assert!(private_file(&source, leynet_host::STORE_BYTES)? == remaining);
    assert!(private_file(&dir.join("identity"), 32)?.as_slice() == root.as_slice());

    inject(
        &cfg,
        "GRANT UPDATE(enabled) ON leynet.instances TO leynet_owner",
    )
    .await?;
    assert!(
        identity::move_owner(&cfg, &db, dir, "Other".into())
            .await
            .is_err()
    );
    assert!(!db.load().await?.enabled);
    migrate().await?;
    let active = db.load().await?;
    assert!(active.enabled && active.sealed == staged.sealed);
    let owner = Vault::open(&cfg)?.unseal(&active)?;
    assert!(owner.key != root);
    assert!(owner.profiles.dedicated());
    assert!(owner.profiles.identity(&owner.key)?.contact() == expected);
    assert!(owner.profiles.peers() == profiles.peers());
    assert!(owner.profiles.group() == profiles.group());
    assert!(db.acquire(&active).await?.is_some());
    assert!(matches!(migrate().await, Err(Failure::Conflict)));
    assert!(fs::read(source)? == *remaining);
    Ok(())
}
