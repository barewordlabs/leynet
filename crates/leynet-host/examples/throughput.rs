//! Moves a fixed amount of data between two real hosts, so that two builds can
//! be compared for the same work. Measure CPU time, instructions and memory from
//! outside. `LEYNET_COUNT_ALLOCS=1` counts allocations, in a separate run.
//!
//! Arguments: MiB to move, bytes per message, number of small echoes, optional direct/warm/relay/shaped.
use leynet_host::{
    Error, IdentityProvider, LeyNet, MAX_MESSAGE, MemoryStorage, Peer, Result, identity::Identity,
};
use std::time::Duration;
use tokio::time::Instant;

#[path = "support/route.rs"]
mod route;

#[path = "support/allocations.rs"]
mod allocations;

struct Ephemeral;
impl IdentityProvider for Ephemeral {
    fn load(&self, _: &str) -> Result<Identity> {
        Identity::generate()
    }
}
async fn host(relay: bool) -> Result<LeyNet> {
    LeyNet::builder()
        .config(route::config(relay))
        .identity_provider(Ephemeral)
        .namespace("org.example.throughput")
        .storage(MemoryStorage::default())
        .build()
        .await
}
fn argument(n: usize, default: u64) -> Result<u64> {
    let text = std::env::args().nth(n);
    let value = text.map_or(Ok(default), |t| t.parse());
    value
        .ok()
        .filter(|v| (1..=1 << 20).contains(v))
        .ok_or(Error::Configuration)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (mib, size, echoes) = (argument(1, 256)?, argument(2, 65536)?, argument(3, 1000)?);
    let mode = std::env::args().nth(4).unwrap_or_else(|| "direct".into());
    if !(8..=MAX_MESSAGE as u64).contains(&size) || std::env::args_os().nth(5).is_some() {
        return Err(Error::Configuration);
    }
    let work = Work {
        mib,
        size,
        echoes,
        mode: &mode,
    };
    let relay = match mode.as_str() {
        "direct" | "warm" => false,
        "relay" => true,
        #[cfg(feature = "simulation")]
        "shaped" => return shaped(work).await,
        _ => return Err(Error::Configuration),
    };
    let (owner, guest) = tokio::try_join!(host(relay), host(relay))?;
    let code = owner.invite().await?;
    let (a, b) = tokio::try_join!(owner.accept(), guest.pair(code))?;
    let report = measure(a, b, work).await?;
    owner.shutdown().await?;
    guest.shutdown().await?;
    println!("{report}");
    Ok(())
}

struct Work<'a> {
    mib: u64,
    size: u64,
    echoes: u64,
    mode: &'a str,
}

#[cfg(feature = "simulation")]
async fn shaped(work: Work<'_>) -> Result<()> {
    use leynet_host::simulation::{Lab, Link};
    tokio::time::pause();
    let mut lab = Lab::new(vec![Identity::generate()?, Identity::generate()?], 41)?;
    for (from, to) in [(0, 1), (1, 0)] {
        lab.link(
            from,
            to,
            Link {
                delay: Duration::from_millis(20),
                jitter_ms: 5,
                loss_per_mille: 10,
                duplicate_per_mille: 2,
            },
        )?;
        lab.bandwidth(from, to, 2_000_000, 128_000)?;
    }
    let operation = measure(lab.peer(0, 1)?, lab.peer(1, 0)?, work);
    let mut report = lab.run_until(Duration::from_secs(600), operation).await?;
    report["wire"] = serde_json::json!(lab.stats()?);
    println!("{report}");
    Ok(())
}

async fn measure(a: Peer, b: Peer, work: Work<'_>) -> Result<serde_json::Value> {
    let Work {
        mib,
        size,
        echoes,
        mode,
    } = work;
    // Bind the channels to the requested path from the start. Opening on
    // the relay first includes a path migration in the direct workload.
    // A status lookup requests an on-demand peer, so query both ends.
    let relay = mode == "relay";
    if mode != "shaped" {
        let wait = Instant::now();
        loop {
            let left = a.status()?;
            let right = b.status()?;
            if left.online && right.online && left.relayed == relay && right.relayed == relay {
                break;
            }
            if wait.elapsed() > Duration::from_secs(30) {
                eprintln!(
                    "Requested {mode} route unavailable. Peer states {:?}/{:?}, direct checks {:?}/{:?}, relayed {}/{}",
                    left.state,
                    right.state,
                    left.direct_check,
                    right.direct_check,
                    left.relayed,
                    right.relayed
                );
                return Err(Error::Unavailable);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let count = (mib << 20).div_ceil(size);
    let verified_bytes = count * size;
    let mut message: Vec<u8> = (0..size).map(|i| (i ^ (i >> 7)) as u8).collect();
    let expected = message.clone();

    let (tx, rx, ping, pong) = tokio::try_join!(
        a.channel("bulk").open(),
        b.channel("bulk").accept(),
        a.channel("ping").open(),
        b.channel("ping").accept()
    )?;

    if mode != "direct" {
        for _ in 0..8 {
            let (_, received) = tokio::try_join!(tx.send(&message), rx.receive())?;
            if received != expected {
                return Err(Error::Packet);
            }
            let answer = async { pong.send(pong.receive().await?).await };
            let (_, _, heard) = tokio::try_join!(ping.send(b"warm"), answer, ping.receive())?;
            if heard != b"warm" {
                return Err(Error::Packet);
            }
        }
    }
    // Prepare measurement storage outside the counted regions.
    let mut times = Vec::with_capacity(echoes as usize);
    let measuring = std::env::var_os("LEYNET_COUNT_ALLOCS").is_some();
    allocations::set_counting(measuring);
    let started = Instant::now();
    let send = async {
        let mut last = None;
        for n in 0..count {
            message[..8].copy_from_slice(&n.to_be_bytes());
            last = Some(tx.queue(&message).await?);
        }
        match last {
            Some(receipt) => receipt.delivered().await,
            None => Ok(()),
        }
    };
    let receive = async {
        for n in 0..count {
            let got = rx.receive().await?;
            if got.get(..8) != Some(&n.to_be_bytes()) || got[8..] != expected[8..] {
                return Err(Error::Packet);
            }
        }
        Ok(())
    };
    tokio::try_join!(send, receive)?;
    let seconds = started.elapsed().as_secs_f64();
    let bulk = allocations::take_counts();

    for _ in 0..echoes {
        let started = Instant::now();
        let answer = async { pong.send(pong.receive().await?).await };
        let (_, _, heard) = tokio::try_join!(ping.send(b"ping"), answer, ping.receive())?;
        if heard != b"ping" {
            return Err(Error::Packet);
        }
        times.push(started.elapsed().as_micros() as u64);
    }
    allocations::set_counting(false);
    let echo = allocations::take_counts();
    let left = a.status()?;
    let right = b.status()?;
    if !left.online || !right.online || left.relayed != relay || right.relayed != relay {
        eprintln!("The requested {mode} route was lost during the workload.");
        return Err(Error::Unavailable);
    }
    times.sort_unstable();
    Ok(serde_json::json!({
            "mode": mode, "virtual_time": mode == "shaped",
            "messages": count, "message_bytes": size, "verified_bytes": verified_bytes,
            "verified_mib": verified_bytes as f64 / 1048576.0, "echoes": echoes,
            "mib_per_second": verified_bytes as f64 / 1048576.0 / seconds,
            "direct_afterwards": !relay,
            "echo_p50_us": times[(times.len() - 1) / 2],
            "echo_p99_us": times[(times.len() * 99).div_ceil(100) - 1],
            "bulk_allocations": measuring.then_some(bulk[0]),
            "bulk_allocated_bytes": measuring.then_some(bulk[1]),
            "echo_allocations": measuring.then_some(echo[0]),
            "echo_allocated_bytes": measuring.then_some(echo[1]),
    }))
}
