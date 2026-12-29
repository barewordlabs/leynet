//! Exercise a paged managed directory through the public API on loopback.
//! This uses real sockets and disposable keys. No secrets are printed.
//!
//! `roster [members [seconds]]`
//! `roster active [members [pairs [messages_per_pair [message_bytes]]]]`
//! Run again with `LEYNET_COUNT_ALLOCS=1` to count active transfer allocations.
use leynet_core::config::AddressPlan;
use leynet_host::{
    Error, KeyStore, LeyNet, MemoryStorage, Result,
    identity::{Id, Identity, StaticKey},
    mesh::Access,
};
use std::{
    collections::HashSet,
    net::Ipv4Addr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

#[path = "roster/active.rs"]
mod active;
#[path = "support/allocations.rs"]
mod allocations;

// Ordinary software roots derive a new identity from a random profile salt.
// Select the managed slot itself so its addresses are the ones checked below.
// Each disposable device creates exactly one managed profile.
struct Slot(x25519_dalek::StaticSecret);

impl StaticKey for Slot {
    fn public_key(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.0).to_bytes()
    }
    fn agree(&self, peer: &[u8; 32]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let shared = self.0.diffie_hellman(&(*peer).into());
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        Ok(zeroize::Zeroizing::new(shared.to_bytes()))
    }
}

struct Slots {
    root: Arc<Slot>,
    managed: Arc<Slot>,
    salt: OnceLock<[u8; 16]>,
}

impl KeyStore for Slots {
    fn slot(&self, salt: Option<[u8; 16]>) -> Result<Arc<dyn StaticKey>> {
        match salt {
            None => Ok(self.root.clone()),
            Some(s) if *self.salt.get_or_init(|| s) == s => Ok(self.managed.clone()),
            Some(_) => Err(Error::Capacity),
        }
    }
}

async fn network(meeting: &str, identity: Identity) -> Result<LeyNet> {
    let slot = |key: Identity| Arc::new(Slot((*key.storage_key()).into()));
    LeyNet::builder()
        .meeting(meeting)
        .on_demand()
        .namespace("org.example.roster")
        .key_store(Slots {
            root: slot(Identity::generate()?),
            managed: slot(identity),
            salt: OnceLock::new(),
        })
        .storage(MemoryStorage::default())
        .build()
        .await
}

fn meeting_server() -> Result<leynet_host::meeting::Server> {
    // Raise only the disposable loopback switch's single-source budgets.
    leynet_host::meeting::Server::bind_with_limits(
        ([127, 0, 0, 1], 0).into(),
        leynet_host::meeting::Limits {
            per_source: 1024,
            attempts_per_minute: 8192,
            bytes_per_second: 128 * 1024 * 1024,
            ..Default::default()
        },
    )
}

#[derive(Default)]
struct Addresses {
    plan: AddressPlan,
    ips: HashSet<Ipv4Addr>,
    macs: HashSet<[u8; 6]>,
}

impl Addresses {
    // Full members need distinct packet addresses, including the owner.
    // Select disposable identities before enrollment. Never retry a rejected
    // enrollment, since that would conceal real directory failures.
    fn fresh(&mut self) -> Result<Identity> {
        for _ in 0..32 {
            let identity = Identity::generate()?;
            let ip = self.plan.ipv4_of(identity.id);
            let mac = self.plan.mac_of(identity.id);
            if !self.ips.contains(&ip) && !self.macs.contains(&mac) {
                self.ips.insert(ip);
                self.macs.insert(mac);
                return Ok(identity);
            }
        }
        Err(Error::Capacity)
    }
}

type Member = (Id, LeyNet);

struct Roster {
    meeting: String,
    addresses: Addresses,
    owner: Member,
    members: Vec<Member>,
}

impl Roster {
    async fn new(meeting: String, count: usize, started: Instant, paged: bool) -> Result<Self> {
        let mut addresses = Addresses::default();
        let identity = addresses.fresh()?;
        let owner = (identity.id, network(&meeting, identity).await?);
        let mut roster = Self {
            meeting,
            addresses,
            owner,
            members: Vec::with_capacity(count),
        };
        for n in 1..=count {
            roster.enroll().await?;
            if n.is_multiple_of(16) {
                let elapsed = started.elapsed().as_secs_f64();
                if paged {
                    println!("paired {n} in {elapsed:.2}s");
                } else {
                    eprintln!("paired {n} in {elapsed:.2}s");
                }
            }
        }
        Ok(roster)
    }

    async fn enroll(&mut self) -> Result<()> {
        let identity = self.addresses.fresh()?;
        let member_id = identity.id;
        let member = network(&self.meeting, identity).await?;
        let (owner_id, owner) = &self.owner;
        let invite = owner.invite_with_access(Access::Full).await?;
        let (approved, paired) = tokio::try_join!(owner.accept(), member.pair(invite))?;
        if approved.id() != member_id || paired.id() != *owner_id {
            return Err(Error::State);
        }
        self.members.push((member_id, member));
        Ok(())
    }

    async fn shutdown(&self) -> Result<()> {
        for (_, member) in &self.members {
            member.shutdown().await?;
        }
        self.owner.1.shutdown().await
    }
}

fn number(text: Option<String>, default: u64) -> Result<u64> {
    text.map_or(Ok(default), |s| {
        s.parse::<u64>().map_err(|_| Error::Configuration)
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let started = Instant::now();
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if first.as_deref() == Some("active") {
        let config = active::Config::parse(args)?;
        let server = meeting_server()?;
        let mut roster = Roster::new(server.address().to_string(), config.members, started, false)
            .await
            .inspect_err(|_| eprintln!("Active roster enrollment failed."))?;
        let measuring = std::env::var_os("LEYNET_COUNT_ALLOCS").is_some();
        let report = active::exercise(&mut roster, config, measuring).await?;
        roster.shutdown().await?;
        println!("{}", serde_json::json!(report));
        return Ok(());
    }
    let count = number(first, 34)?;
    let seconds = number(args.next(), 0)?;
    if !(3..=256).contains(&count) || seconds > 86400 || args.next().is_some() {
        return Err(Error::Configuration);
    }
    let server = meeting_server()?;
    let roster = Roster::new(server.address().to_string(), count as usize, started, true).await?;
    paged(&roster, seconds, started).await?;
    roster.shutdown().await
}

async fn paged(roster: &Roster, seconds: u64, started: Instant) -> Result<()> {
    let Roster { owner, members, .. } = roster;
    let (left, a) = &members[0];
    let (right, b) = members.last().ok_or(Error::State)?;
    let until = Instant::now() + Duration::from_secs(90);
    loop {
        let mut complete = true;
        for (_, node) in members {
            if node.snapshot()?.peers.len() != members.len() {
                complete = false;
                break;
            }
        }
        // Only the first member expresses interest. The last wakes from an
        // authenticated owner hint. Snapshots must never wake peers.
        if complete
            && a.peer(*right)?.status()?.online
            && b.snapshot()?
                .peers
                .iter()
                .any(|p| p.id == left.text() && p.online)
        {
            break;
        }
        if Instant::now() >= until {
            return Err(Error::Unavailable);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if members[1]
        .1
        .snapshot()?
        .peers
        .iter()
        .filter(|p| p.online)
        .count()
        != 1
    {
        return Err(Error::State);
    }
    let (first, last) = (a.peer(*right)?, b.peer(*left)?);
    let (tx, rx) = tokio::try_join!(
        first.channel("documents").reliable().ordered().open(),
        last.channel("documents").reliable().ordered().open()
    )?;
    let document = vec![73; leynet_host::MAX_MESSAGE];
    let connected = Instant::now();
    let mut rounds = 0u64;
    loop {
        let mut document = document.clone();
        document[..8].copy_from_slice(&rounds.to_be_bytes());
        tx.send(&document).await?;
        if rx.receive().await? != document {
            return Err(Error::Packet);
        }
        rounds += 1;
        if connected.elapsed() >= Duration::from_secs(seconds) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for (_, node) in members {
        if node.snapshot()?.peers.len() != members.len() {
            return Err(Error::State);
        }
    }
    println!(
        "{rounds} ordered transfers over {:.2}s",
        connected.elapsed().as_secs_f64()
    );
    owner.1.forget(*right).await?;
    let until = Instant::now() + Duration::from_secs(30);
    while a.peer(*right).is_ok() {
        if Instant::now() >= until {
            return Err(Error::State);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if tx.send(b"revoked").await.is_ok() {
        return Err(Error::Denied);
    }
    println!(
        "{} members, {} bytes and revocation verified in {:.2}s",
        members.len(),
        document.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
