//! Run the actual service binary. Test-owned processes are reaped on failure.
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

#[cfg(windows)]
#[path = "support/windows.rs"]
mod windows;

struct Replica {
    config: PathBuf,
    health: SocketAddr,
    child: Option<Child>,
}
impl Replica {
    fn command(&self, action: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_leynetd"));
        cmd.arg("--config")
            .arg(&self.config)
            .arg(action)
            .stdout(Stdio::null());
        cmd
    }

    fn start(&mut self) {
        self.child = Some(self.command("serve").spawn().unwrap());
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            child.wait().unwrap();
        }
    }

    fn ready(&mut self) -> std::io::Result<bool> {
        let child = self.child.as_mut().unwrap();
        assert!(child.try_wait()?.is_none(), "service exited unexpectedly");
        let mut stream = TcpStream::connect_timeout(&self.health, Duration::from_millis(300))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(b"GET /readyz HTTP/1.0\r\n\r\n")?;
        let mut header = [0; 12];
        stream.read_exact(&mut header)?;
        Ok(&header == b"HTTP/1.1 200")
    }
}
impl Drop for Replica {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_for(nodes: &mut [Replica], expected: usize) -> Option<usize> {
    let until = Instant::now() + Duration::from_secs(40);
    loop {
        let mut live = vec![];
        let mut reachable = true;
        for (i, node) in nodes.iter_mut().enumerate() {
            if node.child.is_none() {
                continue;
            }
            match node.ready() {
                Ok(true) => live.push(i),
                Ok(false) => (),
                Err(_) => reachable = false,
            }
        }
        assert!(live.len() <= 1, "multiple active services");
        if reachable && live.len() == expected {
            return live.first().copied();
        }
        assert!(Instant::now() < until, "readiness transition timed out");
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if path.is_dir() { 0o700 } else { 0o600 }),
        )
        .unwrap();
    }
    #[cfg(windows)]
    if path.is_dir() {
        windows::private(path);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
}

fn cluster(n: usize) {
    #[cfg(unix)]
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(not(unix))]
    let temp = tempfile::tempdir().unwrap();
    private(temp.path());
    let key = temp.path().join("raft.key");
    fs::write(&key, [45; 32]).unwrap();
    private(&key);
    let ports = (0..3 * n)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect::<Vec<_>>();
    let addrs = ports
        .iter()
        .map(|p| p.local_addr().unwrap())
        .collect::<Vec<_>>();
    let mut nodes = vec![];
    for i in 0..n {
        let dir = temp.path().join(i.to_string());
        fs::create_dir(&dir).unwrap();
        private(&dir);
        let config = dir.join("relay.json");
        let health = addrs[n + i];
        let mut value = json!({"cluster":"relay","health":health,"run_dir":dir,
            "service":{"role":"relay","listen":addrs[2*n+i]}});
        if n > 1 {
            value["raft"] = json!({"id":i+1,"peers":&addrs[..n],"key_file":key});
        }
        fs::write(&config, value.to_string()).unwrap();
        nodes.push(Replica {
            config,
            health,
            child: None,
        });
    }
    drop(ports);
    assert!(nodes[0].command("init").status().unwrap().success());
    let seed = nodes[0].config.with_extension("sac");
    for node in &nodes[1..] {
        fs::copy(&seed, node.config.with_extension("sac")).unwrap();
    }
    for node in &mut nodes {
        assert!(node.command("check").status().unwrap().success());
        node.start();
    }
    let first = wait_for(&mut nodes, 1).unwrap();
    assert!(nodes[first].command("status").status().unwrap().success());
    nodes[first].stop();
    #[cfg(windows)]
    assert!(!nodes[first].config.with_file_name("control.json").exists());
    if n == 1 {
        nodes[0].start();
        wait_for(&mut nodes, 1);
    } else {
        let next = wait_for(&mut nodes, 1).unwrap();
        assert_ne!(next, first);
        for (i, node) in nodes.iter_mut().enumerate() {
            if i != next {
                node.stop();
            }
        }
        wait_for(&mut nodes, 0);
    }
}

#[test]
fn standalone_relay_survives_abrupt_restart() {
    cluster(1);
}

fn assert_startup_rejected(node: &mut Replica) {
    node.child = Some(
        node.command("serve")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while node.child.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < until, "invalid service kept running");
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = node.child.take().unwrap().wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let events = String::from_utf8_lossy(&output.stderr);
    assert!(events.contains("leynet_service_failed"));
    assert!(!events.contains(r#"event="active""#));
}

#[test]
fn management_bind_failures_do_not_advance_the_relay_epoch() {
    #[cfg(unix)]
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(not(unix))]
    let temp = tempfile::tempdir().unwrap();
    private(temp.path());
    let health = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut node = Replica {
        config: temp.path().join("relay.json"),
        health: health.local_addr().unwrap(),
        child: None,
    };
    let config = json!({
        "cluster":"relay", "health":node.health, "run_dir":temp.path(),
        "service":{"role":"relay","listen":relay.local_addr().unwrap()}
    });
    fs::write(&node.config, config.to_string()).unwrap();
    assert!(node.command("init").status().unwrap().success());
    drop(relay);

    // Occupied health port. No control endpoint should be published.
    assert_startup_rejected(&mut node);
    drop(health);
    #[cfg(unix)]
    let endpoint = temp.path().join("control.sock");
    #[cfg(not(unix))]
    let endpoint = temp.path().join("control.json");
    assert!(!endpoint.exists());

    #[cfg(unix)]
    {
        let long = temp.path().join("x".repeat(128));
        fs::create_dir(&long).unwrap();
        private(&long);
        let mut invalid = config.clone();
        invalid["run_dir"] = json!(long);
        fs::write(&node.config, invalid.to_string()).unwrap();
        assert!(!node.command("check").status().unwrap().success());
        assert_startup_rejected(&mut node);
        fs::write(&node.config, config.to_string()).unwrap();
    }

    // Refuse to replace an unrelated file at the control path.
    fs::write(&endpoint, b"keep").unwrap();
    assert_startup_rejected(&mut node);
    assert_eq!(fs::read(&endpoint).unwrap(), b"keep");
    fs::remove_file(endpoint).unwrap();

    assert!(node.command("check").status().unwrap().success());
    node.start();
    wait_for(std::slice::from_mut(&mut node), 1);
    let output = node
        .command("status")
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success());
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["epoch"], 1);
}

#[cfg(feature = "raft")]
#[test]
fn raft_relays_fail_over_and_withdraw_readiness_without_quorum() {
    cluster(3);
}

#[cfg(windows)]
#[test]
fn windows_check_rejects_a_shared_run_directory() {
    let temp = tempfile::tempdir().unwrap();
    private(temp.path());
    let config = temp.path().join("relay.json");
    let node = Replica {
        config,
        health: "127.0.0.1:9402".parse().unwrap(),
        child: None,
    };
    fs::write(
        &node.config,
        json!({"cluster":"relay","health":node.health,
            "run_dir":temp.path(),"service":{"role":"relay","listen":"127.0.0.1:9403"}
        })
        .to_string(),
    )
    .unwrap();
    assert!(node.command("init").status().unwrap().success());
    assert!(node.command("check").status().unwrap().success());
    windows::public_read(temp.path());
    assert!(!node.command("check").status().unwrap().success());
}

#[cfg(feature = "raft")]
mod operations {
    use super::*;
    use serde_json::Value;

    fn raft(node: &Replica, args: &[&str]) -> Option<Value> {
        let out = node
            .command("raft")
            .args(args)
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        if !out.status.success() {
            return None;
        }
        Some(serde_json::from_slice(&out.stdout).unwrap())
    }

    fn progress(node: &Replica, id: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(view) = raft(node, &["status"])
                && view["members"].as_array().unwrap().iter().any(|m| {
                    m["id"] == id && m["matched"] == view["last_index"] && m["active"] == true
                })
            {
                return;
            }
            assert!(Instant::now() < deadline, "member failed to catch up");
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    #[test]
    fn replace_lost_voter_transfer_and_recover() {
        #[cfg(unix)]
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        #[cfg(not(unix))]
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        private(root);
        let key = root.join("group.key");
        let rotated = root.join("new.key");
        for (file, byte) in [(&key, 34u8), (&rotated, 28)] {
            fs::write(file, [byte; 32]).unwrap();
            private(file);
        }
        let ports = (0..14)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let addrs = ports
            .iter()
            .map(|p| p.local_addr().unwrap())
            .collect::<Vec<_>>();
        let mut nodes = vec![];
        for i in 0..5 {
            let dir = root.join(i.to_string());
            fs::create_dir(&dir).unwrap();
            private(&dir);
            let config = dir.join("node.json");
            let health = addrs[4 + i];
            let id = if i == 4 { 1 } else { i + 1 };
            let group = if i == 4 { &rotated } else { &key };
            let value = json!({"cluster":"ops","run_dir":dir,"health":health,
                "raft":{"peers":&addrs[..3],"id":id,"key_file":group},
                "service":{"role":"relay","listen":addrs[9+i]}});
            fs::write(&config, value.to_string()).unwrap();
            nodes.push(Replica {
                config,
                health,
                child: None,
            });
        }
        drop(ports);
        assert!(nodes[0].command("init").status().unwrap().success());
        for i in 1..3 {
            fs::copy(
                nodes[0].config.with_extension("sac"),
                nodes[i].config.with_extension("sac"),
            )
            .unwrap();
        }
        for node in &mut nodes[..3] {
            node.start();
        }
        let leader = wait_for(&mut nodes, 1).unwrap();
        let lost = (leader + 1) % 3;
        let dead_id = (lost + 1).to_string();
        assert!(raft(&nodes[leader], &["remove", "--id", &dead_id]).is_none());
        nodes[lost].stop();
        // Readiness confirms a lease, potentially with the voter just lost.
        // A membership proposal also needs the remaining voter to have
        // acknowledged the latest index and be active in the current term.
        progress(&nodes[leader], (leader + 2) % 3 + 1);
        let add = ["add", "--id", "4", "--address", &addrs[3].to_string()];
        assert!(raft(&nodes[leader], &add).is_some());
        assert!(raft(&nodes[leader], &["promote", "--id", "4"]).is_none());
        let image = root.join("join.bin");
        let export = [
            "export",
            "--learner",
            "4",
            "--output",
            image.to_str().unwrap(),
        ];
        assert!(raft(&nodes[leader], &export).is_some());
        assert!(raft(&nodes[leader], &export).is_none());
        let install = || {
            nodes[3]
                .command("raft-install")
                .arg("--input")
                .arg(&image)
                .status()
                .unwrap()
                .success()
        };
        assert!(install());
        assert!(!install());
        nodes[3].start();
        progress(&nodes[leader], 4);
        assert!(raft(&nodes[leader], &["promote", "--id", "4"]).is_some());
        progress(&nodes[leader], 4);
        progress(&nodes[leader], (leader + 2) % 3 + 1);
        let mut tcp = TcpStream::connect(nodes[leader].health).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").unwrap();
        let mut text = String::new();
        tcp.read_to_string(&mut text).unwrap();
        assert!(text.contains("leynet_raft_replication_lag{member=\"4\"} 0"));
        assert!(raft(&nodes[leader], &["transfer", "--id", "4"]).is_some());
        let deadline = Instant::now() + Duration::from_secs(40);
        while !nodes[3].ready().unwrap_or(false) {
            assert!(Instant::now() < deadline, "transfer did not complete");
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(wait_for(&mut nodes, 1), Some(3));
        // The offline voter has never seen ID 4 or its endpoint. It must
        // respond to this new leader and learn the committed configuration.
        nodes[lost].start();
        progress(&nodes[3], lost + 1);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(view) = raft(&nodes[lost], &["status"])
                && view["next_id"] == 5
                && view["members"].as_array().unwrap().len() == 4
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "stale voter did not learn membership"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        nodes[lost].stop();
        progress(&nodes[3], leader + 1);
        assert!(raft(&nodes[3], &["remove", "--id", &dead_id]).is_some());
        assert!(raft(&nodes[3], &add).is_none());
        progress(&nodes[3], leader + 1);
        let view = raft(&nodes[3], &["status"]).unwrap();
        assert_eq!(view["members"].as_array().unwrap().len(), 3);
        assert_eq!(view["next_id"], 5);
        let backup = root.join("backup.bin");
        assert!(raft(&nodes[3], &["export", "--output", backup.to_str().unwrap()]).is_some());
        for n in &mut nodes {
            n.stop();
        }
        assert!(nodes[3].command("check").status().unwrap().success());
        for (i, n) in nodes[..4].iter_mut().enumerate() {
            if i != lost {
                n.start();
            }
        }
        let restarted = wait_for(&mut nodes, 1).unwrap();
        assert_eq!(raft(&nodes[restarted], &["status"]).unwrap()["next_id"], 5);
        for n in &mut nodes {
            n.stop();
        }
        let recover = |input: &Path, revision: &str, confirm: bool| {
            let mut cmd = nodes[4].command("raft-recover");
            cmd.arg("--input")
                .arg(input)
                .arg("--previous-key-file")
                .arg(&key)
                .args(["--revision", revision]);
            if confirm {
                cmd.arg("--confirm-fenced");
            }
            cmd.status().unwrap().success()
        };
        assert!(!recover(&backup, "0", false));
        assert!(!recover(&backup, "1", true));
        assert!(!recover(&image, "0", true));
        let corrupt = root.join("corrupt.bin");
        let mut bytes = fs::read(&backup).unwrap();
        bytes[30] ^= 1;
        fs::write(&corrupt, bytes).unwrap();
        private(&corrupt);
        assert!(!recover(&corrupt, "0", true));
        assert!(recover(&backup, "0", true));
        assert!(!recover(&backup, "0", true));
        assert!(nodes[4].command("check").status().unwrap().success());

        let mut restored = vec![nodes.pop().unwrap()];
        for id in 2..=3 {
            let dir = root.join(format!("restored-{id}"));
            fs::create_dir(&dir).unwrap();
            private(&dir);
            let config = dir.join("node.json");
            let health = addrs[4 + id - 1];
            let mut cfg: Value =
                serde_json::from_slice(&fs::read(&restored[0].config).unwrap()).unwrap();
            cfg["run_dir"] = json!(dir);
            cfg["raft"]["id"] = json!(id);
            cfg["health"] = json!(health);
            cfg["service"]["listen"] = json!(addrs[9 + id - 1]);
            fs::write(&config, cfg.to_string()).unwrap();
            fs::copy(
                restored[0].config.with_extension("sac"),
                config.with_extension("sac"),
            )
            .unwrap();
            restored.push(Replica {
                config,
                health,
                child: None,
            });
        }
        for node in &mut restored {
            node.start();
        }
        let active = wait_for(&mut restored, 1).unwrap();
        let fresh = raft(&restored[active], &["status"]).unwrap();
        assert_eq!(fresh["members"].as_array().unwrap().len(), 3);
        assert_eq!(fresh["next_id"], 4);
        assert!(fresh["term"].as_u64().unwrap() > view["term"].as_u64().unwrap());
    }
}

/// Move a paired workspace offline, then kill its elected owner after
/// concurrent topic writes and before one writer saves its receipt.
#[cfg(all(unix, feature = "raft"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordered_topics_survive_leader_loss_independently() -> Result<(), Box<dyn std::error::Error>>
{
    use leynet_host::{Error, FileStorage, LeyNet, Storage, identity::Identity, meeting::Server};
    // The sequencer has committed the row when the writer tries to replace
    // its pending reservation with a compact checkpoint. Lose just this write.
    struct FailConfirmation(FileStorage);
    impl Storage for FailConfirmation {
        fn load(&mut self) -> leynet_host::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn commit(&mut self, bytes: &[u8]) -> leynet_host::Result<()> {
            let record: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
            if record["lifecycle"]["streams"].is_object() {
                return Err(Error::Unavailable);
            }
            self.0.commit(bytes)
        }
    }
    let temp = tempfile::tempdir_in("/tmp")?;
    private(temp.path());
    let station = Server::bind("127.0.0.1:0".parse()?)?;
    let endpoint = station.address().to_string();
    let ns = "org.example.topic";
    let root = Identity::generate()?;
    let key = root.storage_key();
    let dir = temp.path().join("workspace");
    let owner = LeyNet::builder()
        .identity(root)
        .namespace(ns)
        .meeting(&endpoint)
        .storage(FileStorage::open(&dir)?)
        .build()
        .await?;
    let writer_dir = temp.path().join("writer");
    let identity = Identity::generate()?;
    let writer_key = identity.storage_key();
    let member = LeyNet::builder()
        .identity(identity)
        .namespace(ns)
        .meeting(&endpoint)
        .storage(FailConfirmation(FileStorage::open(&writer_dir)?))
        .build()
        .await?;
    let code = owner.invite().await?;
    let (_, peer) = tokio::try_join!(owner.accept(), member.pair(code))?;
    owner.shutdown().await?;
    let record: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("network.json"))?)?;
    for (file, bytes) in [
        ("identity", key.to_vec()),
        ("peers.json", serde_json::to_vec(&record["profiles"])?),
    ] {
        let path = dir.join(file);
        fs::write(&path, bytes)?;
        private(&path);
    }
    let group = temp.path().join("raft.key");
    let wrapping = temp.path().join("owner.key");
    for (path, byte) in [(&group, 37), (&wrapping, 38)] {
        fs::write(path, [byte; 32])?;
        private(path);
    }
    let ports = (0..6)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let addrs = ports
        .iter()
        .map(TcpListener::local_addr)
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut nodes = vec![];
    for i in 0..3 {
        let home = temp.path().join(i.to_string());
        fs::create_dir(&home)?;
        private(&home);
        let config = home.join("topic.json");
        let health = addrs[3 + i];
        let settings = json!({
            "cluster": "topic",
            "health": health,
            "run_dir": home,
            "service": {
                "role": "owner",
                "key_file": wrapping,
                "offline_window_seconds": 3600,
                "app_namespace": ns,
                "topics": if i % 2 == 0 { ["changes", "events"] } else { ["events", "changes"] }
            },
            "raft": { "id": i + 1, "peers": &addrs[..3], "key_file": group }
        });
        fs::write(&config, settings.to_string())?;
        nodes.push(Replica {
            config,
            health,
            child: None,
        });
    }
    drop(ports);
    assert!(
        nodes[0]
            .command("move-owner")
            .arg("--directory")
            .arg(&dir)
            .args(["--profile", "Workspace"])
            .status()?
            .success()
    );
    for n in &nodes[1..] {
        fs::copy(
            nodes[0].config.with_extension("sac"),
            n.config.with_extension("sac"),
        )?;
    }
    for node in &mut nodes {
        node.start();
    }
    let leader = wait_for(&mut nodes, 1).unwrap();
    let first =
        tokio::time::timeout(Duration::from_secs(30), peer.broadcast_client("changes")).await??;
    let events =
        tokio::time::timeout(Duration::from_secs(30), peer.broadcast_client("events")).await??;
    assert_eq!(events.publish(1, b"already read").await?, 1);
    events.acknowledge(1).await?;
    let (pending_write, event_write) = tokio::join!(
        first.send("writer", b"committed"),
        events.publish(2, b"unread event")
    );
    assert!(matches!(pending_write, Err(Error::DeliveryUncertain)));
    assert_eq!(event_write?, 2);
    assert!(matches!(
        member.recovery().unresolved().await,
        Err(Error::DeliveryUncertain)
    ));
    let status = |node: &Replica| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let output = node.command("status").stdout(Stdio::piped()).output()?;
        assert!(output.status.success());
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let before = status(&nodes[leader])?;
    assert_eq!(
        before["topics"],
        json!({
            "changes": { "position": 1, "max_lag": 1 },
            "events": { "position": 2, "max_lag": 1 }
        })
    );
    let owner_id = peer.id();
    drop(first);
    drop(events);
    member.shutdown().await?;
    nodes[leader].stop();
    let successor = wait_for(&mut nodes, 1).unwrap();
    assert_ne!(successor, leader);
    assert_eq!(status(&nodes[successor])?["topics"], before["topics"]);
    let member = LeyNet::builder()
        .identity(Identity::from_secret(*writer_key)?)
        .namespace(ns)
        .meeting(&endpoint)
        .storage(FileStorage::open(&writer_dir)?)
        .build()
        .await?;
    let pending = member.recovery().unresolved().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].retry, leynet_host::Retry::SameRequest);
    let peer = member.peer(owner_id)?;
    let second =
        tokio::time::timeout(Duration::from_secs(30), peer.broadcast_client("changes")).await??;
    let events =
        tokio::time::timeout(Duration::from_secs(30), peer.broadcast_client("events")).await??;
    assert!(matches!(
        second.send("writer", b"conflict").await,
        Err(Error::DeliveryUncertain)
    ));
    assert_eq!(second.send("writer", b"committed").await?, 1);
    assert!(member.recovery().unresolved().await?.is_empty());
    let row = second.next().await?.unwrap();
    assert_eq!(row.position, 1);
    assert_eq!(row.payload, b"committed");
    second.acknowledge(1).await?;
    assert!(second.next().await?.is_none());
    let event = events.next().await?.unwrap();
    assert_eq!((event.position, event.sequence), (2, 2));
    assert_eq!(event.payload, b"unread event");
    assert_eq!(
        status(&nodes[successor])?["topics"],
        json!({
            "changes": { "position": 1, "max_lag": 0 },
            "events": { "position": 2, "max_lag": 1 }
        })
    );
    events.acknowledge(2).await?;
    assert!(events.next().await?.is_none());
    member.recovery().retire("writer").await?;
    assert_eq!(second.send("rotated", b"continued").await?, 2);
    assert_eq!(member.pressure()?.writer_streams, 1);
    assert_eq!(second.next().await?.unwrap().sequence, 2);
    second.acknowledge(2).await?;
    assert_eq!(events.publish(2, b"unread event").await?, 2);
    assert!(events.next().await?.is_none());
    assert_eq!(events.publish(3, b"continued event").await?, 3);

    // This voter's durable copy contains both names. A known topic plus a
    // replacement must be rejected before a new lease can start serving.
    let mut changed: serde_json::Value = serde_json::from_slice(&fs::read(&nodes[leader].config)?)?;
    changed["service"]["topics"] = json!(["changes", "replacement"]);
    fs::write(&nodes[leader].config, changed.to_string())?;
    assert!(!nodes[leader].command("check").status()?.success());
    Ok(())
}
