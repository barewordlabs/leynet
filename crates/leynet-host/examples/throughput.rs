//! Moves a fixed amount of data between two real hosts, so that two builds can
//! be compared for the same work. Measure CPU time, instructions and memory from
//! outside. `LEYNET_COUNT_ALLOCS=1` counts allocations, in a separate run.
//!
//! Arguments: MiB to move, bytes per message, number of small echoes.
use leynet_host::{Error, IdentityProvider, LeyNet, MemoryStorage, Result, identity::Identity};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

struct Counting;
static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

fn note(size: usize) {
    if COUNTING.load(Relaxed) {
        ALLOCATIONS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size as u64, Relaxed);
    }
}
fn counted() -> [u64; 2] {
    [ALLOCATIONS.swap(0, Relaxed), BYTES.swap(0, Relaxed)]
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, old: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        note(size);
        unsafe { System.realloc(old, layout, size) }
    }
    unsafe fn dealloc(&self, old: *mut u8, layout: Layout) {
        unsafe { System.dealloc(old, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

struct Ephemeral;
impl IdentityProvider for Ephemeral {
    fn load(&self, _: &str) -> Result<Identity> {
        Identity::generate()
    }
}
async fn host() -> Result<LeyNet> {
    LeyNet::builder()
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
    let count = (mib << 20).div_ceil(size);
    let mut message: Vec<u8> = (0..size).map(|i| (i ^ (i >> 7)) as u8).collect();
    if message.len() < 8 {
        return Err(Error::Configuration);
    }
    let expected = message.clone();

    let (owner, guest) = tokio::try_join!(host(), host())?;
    let code = owner.invite().await?;
    let (a, b) = tokio::try_join!(owner.accept(), guest.pair(code))?;
    // A relayed run and a direct one measure different things.
    let wait = Instant::now();
    while a.status()?.relayed || b.status()?.relayed {
        if wait.elapsed() > Duration::from_secs(30) {
            eprintln!("No direct path. A firewall may hold back a new program.");
            return Err(Error::Unavailable);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (tx, rx, ping, pong) = tokio::try_join!(
        a.channel("bulk").open(),
        b.channel("bulk").accept(),
        a.channel("ping").open(),
        b.channel("ping").accept()
    )?;

    COUNTING.store(std::env::var_os("LEYNET_COUNT_ALLOCS").is_some(), Relaxed);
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
    let bulk = counted();

    let mut times = Vec::with_capacity(echoes as usize);
    for _ in 0..echoes {
        let started = Instant::now();
        let answer = async { pong.send(pong.receive().await?).await };
        let (_, _, heard) = tokio::try_join!(ping.send(b"ping"), answer, ping.receive())?;
        if heard != b"ping" {
            return Err(Error::Packet);
        }
        times.push(started.elapsed().as_micros() as u64);
    }
    let echo = counted();
    COUNTING.store(false, Relaxed);
    times.sort_unstable();
    println!(
        "{}",
        serde_json::json!({
            "messages": count, "message_bytes": size, "verified_mib": mib,
            "mib_per_second": mib as f64 / seconds,
            "direct_afterwards": !a.status()?.relayed && !b.status()?.relayed,
            "echo_p50_us": times[times.len() / 2],
            "echo_p99_us": times[times.len() * 99 / 100],
            "bulk_allocations": bulk[0], "bulk_allocated_bytes": bulk[1],
            "echo_allocations": echo[0],
        })
    );
    drop((tx, rx, ping, pong, a, b));
    owner.shutdown().await?;
    guest.shutdown().await
}
