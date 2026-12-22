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
