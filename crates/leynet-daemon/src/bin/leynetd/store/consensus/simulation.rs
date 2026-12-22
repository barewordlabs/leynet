//! The production RawNode, journal and SAC disk with virtual transport and
//! deterministic election deadlines. No wall-clock sleeps or real sockets.
use super::*;
use leynet_core::simulation::{Link, Network as Wire};
use raft::eraftpb::Message;
use serde_json::json;

struct Lab {
    nodes: Vec<Node>,
    now: Instant,
    fault: Option<usize>,
    terms: std::collections::BTreeMap<u64, u64>,
    committed: Vec<u64>,
    wire: Wire<Message>,
}

impl Lab {
    fn run(&mut self, ticks: usize) -> Result<()> {
        for _ in 0..ticks {
            // Don't use the runtime's randomized election timer for replay.
            for (n, node) in self.nodes.iter_mut().enumerate() {
                node.raw.raft.set_randomized_election_timeout(15 + 2 * n);
                node.raw.tick();
            }
            for _ in 0..10 {
                self.now += Duration::from_millis(10);
                for (index, node) in self.nodes.iter_mut().enumerate() {
                    for msg in node.drain(self.now)? {
                        self.wire
                            .send(msg.from as usize - 1, msg.to as usize - 1, msg)?;
                    }
                    let r = &node.raw.raft;
                    if r.state == StateRole::Leader {
                        assert_eq!(
                            *self.terms.entry(r.term).or_insert(r.id),
                            r.id,
                            "two leaders in term {}",
                            r.term
                        );
                    }
                    let commit = node.disk.log()?.commit;
                    assert!(commit >= self.committed[index]);
                    self.committed[index] = commit;
                }
                self.wire
                    .advance(Duration::from_millis(10))
                    .map_err(Failure::Peer)?;
                while let Some(event) = self.wire.pop() {
                    // Membership is committed before a new learner is provisioned.
                    // Match the transport's failed connection feedback while offline.
                    if event.to >= self.nodes.len() {
                        self.nodes[event.from].sent(
                            event.payload.to,
                            event.payload.has_snapshot(),
                            false,
                        );
                        continue;
                    }
                    if event.payload.has_snapshot() && self.fault == Some(event.to) {
                        self.fault = None;
                        self.nodes[event.to].disk.interrupt_snapshot();
                    }
                    self.nodes[event.to].receive(event.payload, network::MEMBERSHIP)?;
                }
            }
        }
        Ok(())
    }
}

fn setup() -> Result<(tempfile::TempDir, Vec<Config>, Lab)> {
    let tmp = tempfile::tempdir()?;
    #[cfg(windows)]
    crate::windows::tests::private(tmp.path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let key = tmp.path().join("group.key");
    std::fs::write(&key, [42; 32])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    let mut configs = vec![];
    for id in 1..=6 {
        let config = tmp.path().join("config.json");
        std::fs::write(&config,json!({"cluster":"lab","run_dir":tmp.path(),
            "state_file":tmp.path().join(format!("{id}.sac")),
            "service":{"role":"relay","listen":"127.0.0.1:4310"},"health":"127.0.0.1:4320",
            "raft":{"id":id,"key_file":key,"peers":["127.0.0.1:4401","127.0.0.1:4402","127.0.0.1:4403"]}
        }).to_string())?;
        configs.push(Config::read(&config)?);
    }
    super::super::local::Local::open(&configs[0])?.insert(&[], true)?;
    for cfg in &configs[1..3] {
        std::fs::copy(&configs[0].state_file, &cfg.state_file)?;
    }
    let mut lab = Lab {
        nodes: vec![],
        wire: Wire::new(6, 2048, 4123)?,
        now: Instant::now(),
        terms: Default::default(),
        committed: vec![0; 6],
        fault: None,
    };
    for (i, cfg) in configs[..3].iter().enumerate() {
        let id = i as u64 + 1;
        let mut disk = Disk::open(cfg)?;
        disk.journal.as_mut().ok_or(Failure::Missing)?.id = id;
        disk.publish(disk.applied()?.clone())?;
        let network = Arc::new(Network {
            id,
            return_address: None,
            key: Zeroizing::new([42; 32]),
            domain: [0; 32],
        });
        lab.nodes.push(Node::new(disk, network)?);
    }
    lab.nodes[0].raw.campaign()?;
    lab.run(12)?;
    assert_eq!(lab.nodes[0].raw.raft.state, StateRole::Leader);
    Ok((tmp, configs, lab))
}

#[test]
fn partition_replaces_an_uncommitted_suffix_and_restarts_from_sac() -> Result<()> {
    let (_tmp, configs, mut lab) = setup()?;
    let committed = lab.nodes[0].disk.log()?.commit;
    lab.wire.partition(&[0], &[1, 2])?;
    lab.nodes[0].raw.propose(vec![1], vec![])?;
    lab.run(10)?;
    assert_eq!(lab.nodes[0].disk.log()?.commit, committed);
    assert!(!lab.nodes[0].disk.log()?.tail.is_empty());
    lab.run(75)?;
    assert_ne!(lab.nodes[0].raw.raft.state, StateRole::Leader);
    let winner = (1..3)
        .find(|&i| lab.nodes[i].raw.raft.state == StateRole::Leader)
        .ok_or(Failure::Inactive)?;
    let term = lab.nodes[winner].raw.raft.term;
    lab.wire.reset_links();
    lab.wire.link(
        winner,
        0,
        Link {
            jitter_ms: 30,
            duplicate_per_mille: 1000,
            ..Default::default()
        },
    )?;
    lab.run(40)?;
    assert!(lab.wire.stats().duplicated > 0 && lab.wire.stats().dropped > 0);
    let index = lab.nodes[winner].disk.log()?.commit;
    assert!(index > committed);
    drop(lab);
    for cfg in &configs[..3] {
        let disk = Disk::open(cfg)?;
        assert!(disk.log()?.tail.is_empty());
        assert_eq!(disk.log()?.commit, index);
        assert_eq!(disk.log()?.restore()?.term(index)?, term);
    }
    Ok(())
}

impl Lab {
    fn restart_last(&mut self, cfg: &Config) -> Result<()> {
        let node = self.nodes.pop().ok_or(Failure::Missing)?;
        self.wire.disconnect(self.nodes.len());
        let network = node.network.clone();
        drop(node);
        self.nodes.push(Node::new(Disk::open(cfg)?, network)?);
        Ok(())
    }

    fn converge(&mut self, ticks: usize) -> Result<u64> {
        self.wire.reset_links();
        self.run(ticks)?;
        let index = self.nodes[0].disk.log()?.commit;
        for node in &self.nodes {
            assert_eq!(node.disk.log()?.commit, index);
            assert!(node.disk.log()?.members() == self.nodes[0].disk.log()?.members());
            assert!(node.disk.applied()? == self.nodes[0].disk.applied()?);
            assert_eq!(
                node.raw.store().term(index)?,
                self.nodes[0].raw.store().term(index)?
            );
        }
        Ok(index)
    }
}

#[test]
fn interrupted_snapshot_reopens_and_retries() -> Result<()> {
    let (_tmp, configs, mut lab) = setup()?;
    lab.wire.partition(&[0, 1], &[2])?;
    for _ in 0..22 {
        lab.nodes[0].raw.propose(vec![], vec![])?;
        lab.run(1)?;
    }
    let commit = lab.nodes[0].disk.log()?.commit;
    assert!(lab.nodes[0].raw.store().first_index()? > lab.nodes[2].disk.log()?.commit + 1);
    lab.fault = Some(2);
    lab.wire.reset_links();
    assert!(lab.run(30).is_err());
    assert_eq!(lab.fault, None);
    lab.restart_last(&configs[2])?;
    lab.nodes[0].sent(3, true, false);
    assert_eq!(lab.converge(30)?, commit);
    Ok(())
}

#[test]
fn resize_transfer_and_replay_seeded_links() -> Result<()> {
    let (tmp, configs, mut lab) = setup()?;
    let (tx, mut rx) = oneshot::channel();
    lab.nodes[0].handle(Op::Barrier, tx, lab.now)?;
    assert!(matches!(rx.try_recv(), Ok(Err(Failure::Inactive))));
    lab.run(75)?;
    let (tx, mut rx) = oneshot::channel();
    lab.nodes[0].handle(Op::Barrier, tx, lab.now)?;
    lab.run(3)?;
    assert!(matches!(rx.try_recv(), Ok(Ok(_))));
    let through = std::env::var("LEYNET_REPLAY_SEED")
        .ok()
        .map(|x| x.parse::<u64>().unwrap());
    for size in 3..=6 {
        if size > 3 {
            let id = size as u64;
            let address = ([127, 0, 0, 1], 4400 + id as u16).into();
            lab.nodes[0].execute(Admin::Add { id, address })?;
            lab.run(6)?;
            let path = tmp.path().join(format!("join-{id}"));
            let image = recovery::capture(&lab.nodes[0].disk, Some(id))?;
            recovery::write(image, &[42; 32], &path)?;
            install(&configs[size - 1], &path, None)?;
            let net = Arc::new(Network {
                id,
                return_address: Some(address),
                key: Zeroizing::new([42; 32]),
                domain: [0; 32],
            });
            lab.nodes
                .push(Node::new(Disk::open(&configs[size - 1])?, net)?);
            lab.run(10)?;
            lab.nodes[0].execute(Admin::Promote { id })?;
            lab.converge(8)?;
        }
        // Each seed starts with an empty wire on an idle, converged cluster.
        // Use one-way loss, variable latency and duplicate traffic, then
        // require a fresh ReadIndex quorum before accepting another schedule.
        for n in 0..512 {
            let seed = (size as u64 - 3) * 512 + n;
            lab.wire = Wire::new(6, 2048, seed)?;
            let peer = 1 + n as usize % (size - 1);
            lab.wire.link(
                0,
                peer,
                Link {
                    jitter_ms: 150,
                    loss_per_mille: 400,
                    duplicate_per_mille: 700,
                    ..Default::default()
                },
            )?;
            lab.wire.link(
                peer,
                0,
                Link {
                    jitter_ms: 75,
                    loss_per_mille: 100,
                    ..Default::default()
                },
            )?;
            let (tx, mut rx) = oneshot::channel();
            lab.nodes[0].handle(Op::Barrier, tx, lab.now)?;
            lab.run(4).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            lab.converge(5)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert!(matches!(rx.try_recv(), Ok(Ok(_))), "seed {seed}");
            // Replay the prefix to preserve the exact heartbeat and election phase.
            if through == Some(seed) {
                return Ok(());
            }
        }
        lab.nodes[0].raw.transfer_leader(size as u64);
        lab.converge(12)?;
        assert_eq!(lab.nodes[size - 1].raw.raft.state, StateRole::Leader);
        lab.nodes[size - 1].raw.transfer_leader(1);
        lab.converge(12)?;
        assert_eq!(lab.nodes[0].raw.raft.state, StateRole::Leader);
        // A transfer starts a new fencing interval even on the original leader.
        let (tx, mut rx) = oneshot::channel();
        lab.nodes[0].handle(Op::Barrier, tx, lab.now)?;
        assert!(matches!(rx.try_recv(), Ok(Err(Failure::Inactive))));
        lab.converge(75)?;
    }
    assert!(through.is_none(), "replay seed must be in 0..2048");
    Ok(())
}
