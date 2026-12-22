//! Exercise a paged managed directory through the public API on loopback.
//! This uses real sockets and disposable keys. No secrets are printed.
use leynet_host::{Error, LeyNet, MemoryStorage, Result, identity::Identity, mesh::Access};
use std::time::{Duration, Instant};

async fn network(meeting: &str) -> Result<LeyNet> {
    LeyNet::builder()
        .meeting(meeting)
        .on_demand()
        .namespace("org.example.roster")
        .identity(Identity::generate()?)
        .storage(MemoryStorage::default())
        .build()
        .await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let started = Instant::now();
    let mut args = std::env::args().skip(1);
    let mut number = |default| {
        args.next().map_or(Ok(default), |s| {
            s.parse::<u64>().map_err(|_| Error::Configuration)
        })
    };
    let count = number(34)?;
    let seconds = number(0)?;
    if !(3..=256).contains(&count) || seconds > 86400 || args.next().is_some() {
        return Err(Error::Configuration);
    }
    // Raise only the disposable loopback switch's single-source budgets.
    let server = leynet_host::meeting::Server::bind_with_limits(
        ([127, 0, 0, 1], 0).into(),
        leynet_host::meeting::Limits {
            per_source: 1024,
            attempts_per_minute: 8192,
            bytes_per_second: 128 * 1024 * 1024,
            ..Default::default()
        },
    )?;
    let meeting = server.address().to_string();
    let owner = network(&meeting).await?;
    let mut members = vec![];
    for _ in 0..count {
        let member = network(&meeting).await?;
        let invite = owner.invite_with_access(Access::Full).await?;
        let (approved, _) = tokio::try_join!(owner.accept(), member.pair(invite))?;
        members.push((approved.id(), member));
        if members.len().is_multiple_of(16) {
            println!(
                "paired {} in {:.2}s",
                members.len(),
                started.elapsed().as_secs_f64()
            );
        }
    }
    let (left, a) = &members[0];
    let (right, b) = members.last().ok_or(Error::State)?;
    let until = Instant::now() + Duration::from_secs(90);
    loop {
        let mut complete = true;
        for (_, node) in &members {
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
    for (_, node) in &members {
        if node.snapshot()?.peers.len() != members.len() {
            return Err(Error::State);
        }
    }
    println!(
        "{rounds} ordered transfers over {:.2}s",
        connected.elapsed().as_secs_f64()
    );
    owner.forget(*right).await?;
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
    for (_, member) in &members {
        member.shutdown().await?;
    }
    owner.shutdown().await
}
