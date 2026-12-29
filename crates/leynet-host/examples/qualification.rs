//! Exercise the public API on two real local hosts and print a redacted JSON report.
//! Arguments are duration in seconds and a file to sample. Results include runtime overhead.
use leynet_host::{
    Error, IdentityProvider, LeyNet, MAX_MESSAGE, MemoryStorage, Priority, Result,
    identity::Identity,
};
use std::{
    io::Read,
    time::{Duration, Instant},
};

struct Ephemeral;
impl IdentityProvider for Ephemeral {
    fn load(&self, _: &str) -> Result<Identity> {
        Identity::generate()
    }
}
async fn host() -> Result<LeyNet> {
    LeyNet::builder()
        .identity_provider(Ephemeral)
        .namespace("org.example.qualification")
        .storage(MemoryStorage::default())
        .build()
        .await
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let seconds = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "5".into())
        .parse::<u64>()
        .map_err(|_| Error::Configuration)?;
    if !(1..=604800).contains(&seconds) {
        return Err(Error::Configuration);
    }
    let source = std::env::args_os()
        .nth(2)
        .unwrap_or(std::env::current_exe()?.into());
    let mut payload = Vec::new();
    std::fs::File::open(source)?
        .take(MAX_MESSAGE as u64)
        .read_to_end(&mut payload)?;
    if payload.is_empty() {
        return Err(Error::Configuration);
    }
    let (owner, guest) = tokio::try_join!(host(), host())?;
    let code = owner.invite().await?;
    let (a, b) = tokio::try_join!(owner.accept(), guest.pair(code))?;
    let (tx, rx, ping, pong) = tokio::try_join!(
        a.channel("bulk").priority(Priority::Background).open(),
        b.channel("bulk").accept(),
        a.channel("ping").priority(Priority::Interactive).open(),
        b.channel("ping").accept()
    )?;
    let start = Instant::now();
    let mut batches = 0u64;
    // Use microseconds through 1 ms, then milliseconds through the timeout.
    // Round up so a sample over the budget cannot fall in a passing bin.
    let mut histogram = vec![0u64; 41000];
    let mut peak = Duration::ZERO;
    let mut total = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(seconds) {
        let echo = batches.to_be_bytes();
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(40), async {
            tokio::try_join!(
                futures_util::future::try_join_all((0..4).map(|_| tx.send(&payload))),
                async {
                    for _ in 0..4 {
                        if rx.receive().await? != payload {
                            return Err(Error::Packet);
                        }
                    }
                    Ok(())
                },
                async {
                    ping.send(echo).await?;
                    if ping.receive().await? != echo {
                        return Err(Error::Packet);
                    }
                    let elapsed = started.elapsed();
                    let us = elapsed.as_nanos().div_ceil(1000);
                    let bin = if us <= 1000 {
                        us
                    } else {
                        999 + us.div_ceil(1000)
                    };
                    histogram[bin.min(40999) as usize] += 1;
                    peak = peak.max(elapsed);
                    total += elapsed;
                    Ok(())
                },
                async { pong.send(pong.receive().await?).await }
            )?;
            Ok::<_, Error>(())
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        batches += 1;
    }
    let elapsed = start.elapsed().as_secs_f64();
    let stats = tx.stats()?;
    if stats.sent != 4 * batches || rx.stats()?.received != stats.sent {
        return Err(Error::State);
    }
    let percentile = |percent: u64| {
        let mut cumulative = 0;
        let bin = histogram
            .iter()
            .position(|&n| {
                cumulative += n;
                cumulative * 100 >= batches * percent
            })
            .unwrap_or(40999);
        if bin <= 1000 {
            bin as f64 / 1000.0
        } else {
            (bin - 999) as f64
        }
    };
    println!(
        "{}",
        serde_json::json!({
            "p50_echo_ms":percentile(50),"p95_echo_ms":percentile(95),"p99_echo_ms":percentile(99),
            "samples":batches,"peer_window_bytes":stats.peer_window_bytes,
            "transport":"local managed pair","seconds":elapsed,"messages":stats.sent,
            "verified_bytes":stats.bytes_sent,"mib_per_second":stats.bytes_sent as f64/1048576.0/elapsed,
            "mean_echo_ms":total.as_secs_f64()*1000.0/batches as f64,"max_echo_ms":peak.as_secs_f64()*1000.0,
            "retransmitted_frames":stats.retransmitted_frames,
            "congestion_window":stats.congestion_window,"relayed":a.status()?.relayed
        })
    );
    Ok(())
}
