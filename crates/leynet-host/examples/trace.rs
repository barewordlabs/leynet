//! Capture or replay a bounded virtual network schedule on stdin/stdout.
use leynet_host::{
    Error, Result,
    identity::Identity,
    simulation::{Lab, Link, Trace},
};
use std::{io::Read, time::Duration};

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("capture") => {
            let mut lab = Lab::new(vec![Identity::generate()?, Identity::generate()?], 41)?;
            lab.link(
                0,
                1,
                Link {
                    delay: Duration::from_millis(20),
                    jitter_ms: 10,
                    loss_per_mille: 35,
                    duplicate_per_mille: 10,
                },
            )?;
            lab.bandwidth(0, 1, 1000000, 64000)?;
            let a = lab.peer(0, 1)?;
            let b = lab.peer(1, 0)?;
            let transfer = tokio::spawn(async move {
                let (tx, rx) =
                    tokio::try_join!(a.channel("demo").open(), b.channel("demo").accept())?;
                tx.send([7; 4096]).await?;
                if rx.receive().await? != [7; 4096] {
                    return Err(Error::Packet);
                }
                Ok(())
            });
            lab.partition(&[0], &[1])?;
            lab.advance(Duration::from_secs(1)).await?;
            lab.heal()?;
            lab.link(
                0,
                1,
                Link {
                    delay: Duration::from_millis(20),
                    jitter_ms: 10,
                    loss_per_mille: 35,
                    duplicate_per_mille: 10,
                },
            )?;
            lab.bandwidth(0, 1, 1000000, 64000)?;
            lab.advance(Duration::from_secs(20)).await?;
            if !transfer.is_finished() {
                return Err(Error::Unavailable);
            }
            transfer.await.map_err(|_| Error::State)??;
            let trace = lab.trace()?;
            trace.replay()?;
            serde_json::to_writer(std::io::stdout(), &trace).map_err(|_| Error::State)
        }
        Some("replay") => {
            const LIMIT: u64 = 8 * 1024 * 1024;
            let mut bytes = vec![];
            std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > LIMIT {
                return Err(Error::Capacity);
            }
            let trace: Trace = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
            serde_json::to_writer(std::io::stdout(), &trace.replay()?).map_err(|_| Error::State)
        }
        _ => Err(Error::Configuration),
    }
}
