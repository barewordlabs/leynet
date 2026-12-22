//! Two-process application qualification with pre-enrolled, disposable test networks.
//! Pass raw root keys over an inherited private pipe. stdout is metrics only.
use leynet_host::{
    Error, FileStorage, LeyNet, MAX_MESSAGE, Peer, Priority, Result,
    identity::{Id, Identity},
};
use std::{
    io::Read,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

struct NoLan;
impl leynet_host::LocalIpProvider for NoLan {
    fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        None
    }
}

fn relay_only() -> bool {
    std::env::var_os("LEYNET_FIELD_RELAY_ONLY").is_some()
}

async fn open(path: &Path, namespace: &str) -> Result<LeyNet> {
    let mut key = Zeroizing::new([0; 32]);
    std::io::stdin().read_exact(key.as_mut())?;
    let mut config = leynet_host::HostConfig::default();
    if relay_only() {
        config.local_ip_provider = std::sync::Arc::new(NoLan);
        config.stun = None;
    }
    LeyNet::builder()
        .config(config)
        .namespace(namespace)
        .identity(Identity::from_secret(*key)?)
        .storage(FileStorage::open(path)?)
        .build()
        .await
}
async fn endpoint(peer: Peer, seconds: u64, send: bool) -> Result<()> {
    let (bulk, ping) = tokio::try_join!(
        peer.channel("qualification.bulk")
            .priority(Priority::Background)
            .open(),
        peer.channel("qualification.echo")
            .priority(Priority::Interactive)
            .open()
    )?;
    let start = Instant::now();
    let mut count = 0u64;
    let mut histogram = vec![0u64; 40001];
    let mut bulk_data = vec![37; MAX_MESSAGE];
    loop {
        let stop = send && count > 0 && start.elapsed() >= Duration::from_secs(seconds);
        let stamp = count.to_be_bytes();
        bulk_data[..8].copy_from_slice(&stamp);
        let result = tokio::time::timeout(Duration::from_secs(40), async {
            if send {
                if stop {
                    bulk.send([]).await?;
                    if bulk.receive().await? != stamp {
                        return Err(Error::Packet);
                    }
                    // Transport ACKs precede the receiving application's
                    // dequeue. Confirm that we actually read the final count.
                    ping.send(stamp).await?;
                    return Ok(true);
                }
                let before = Instant::now();
                tokio::try_join!(bulk.send(&bulk_data), async {
                    ping.send(stamp).await?;
                    if ping.receive().await? != stamp {
                        return Err(Error::Packet);
                    }
                    histogram[before.elapsed().as_millis().min(40000) as usize] += 1;
                    Ok(())
                })?;
            } else {
                // A stop marker travels only on the bulk channel. Continue
                // servicing echo requests while a large message is in flight.
                let mut echoed = false;
                let mut verified = false;
                while !verified || !echoed {
                    tokio::select! {
                        response=ping.receive(),if !echoed=>{
                            if response?!=stamp{return Err(Error::Packet)}
                            ping.send(stamp).await?;
                            echoed=true;
                        }
                        incoming=bulk.receive(),if !verified=>{
                            let data=incoming?;
                            if data.is_empty(){
                                if echoed{return Err(Error::Packet)}
                                bulk.send(stamp).await?;
                                if ping.receive().await? != stamp {
                                    return Err(Error::Packet);
                                }
                                return Ok(true)
                            }
                            if data!=bulk_data{return Err(Error::Packet)}
                            verified=true;
                        }
                    }
                }
            }
            Ok(false)
        })
        .await
        .unwrap_or(Err(Error::Unavailable));
        if result.is_err() {
            // Output only counters, protocol state and path type.
            for (which, channel) in [("bulk", &bulk), ("echo", &ping)] {
                if let Ok(stats) = channel.stats() {
                    eprintln!(
                        "sender={send} batch={count} channel={which} state={:?} revision={} inflight={} retransmits={} reconnects={} relayed={:?}",
                        stats.state,
                        stats.path_revision,
                        stats.inflight_frames,
                        stats.retransmitted_frames,
                        stats.reconnects,
                        peer.status().ok().map(|s| s.relayed)
                    );
                }
            }
        }
        if result? {
            break;
        }
        count += 1;
    }
    let mut cumulative = 0;
    let p99 = histogram.iter().position(|n| {
        cumulative += n;
        cumulative * 100 >= count * 99
    });
    let relayed = peer.status()?.relayed;
    if relay_only() && !relayed {
        return Err(Error::State);
    }
    let stats = bulk.stats()?;
    let elapsed = start.elapsed().as_secs_f64();
    // Only start teardown after both terminal counts have been checked.
    // The receiver closes bulk first, so the sender stays online through
    // the receiver's final dequeue. Keep echo alive for the last ACK.
    tokio::time::timeout(Duration::from_secs(10), async {
        if send {
            wait_for_teardown(&bulk).await?;
            ping.close().await;
        } else {
            bulk.close().await;
            wait_for_teardown(&ping).await?;
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| Error::Expired)??;
    println!(
        "{}",
        serde_json::json!({
            "sender":send,"seconds":elapsed,"messages":count,"verified_bytes":count*MAX_MESSAGE as u64,
            "mib_per_second":count as f64/16.0/elapsed,"p99_echo_ms":p99,
            "revision":stats.channel_revision,"retransmitted_frames":stats.retransmitted_frames,
            "relayed":relayed,"reconnects":stats.reconnects,"confirmed_messages":count
        })
    );
    Ok(())
}
// No more payloads are legal after the count exchange. A closed incoming
// queue is only a teardown signal, never evidence of application delivery.
async fn wait_for_teardown(channel: &leynet_host::MessageChannel) -> Result<()> {
    match channel.receive().await {
        Err(Error::Unavailable) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(Error::Packet),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, namespace, directory, argument] = args.as_slice() else {
        return Err(Error::Configuration);
    };
    let net = open(Path::new(directory), namespace).await?;
    if role == "init-local" {
        let guest = open(Path::new(argument), namespace).await?;
        if net.snapshot()?.running || guest.snapshot()?.running {
            return Err(Error::Denied);
        }
        let code = net.invite().await?;
        tokio::try_join!(net.accept(), guest.pair(code))?;
        guest.shutdown().await?;
        return net.shutdown().await;
    }
    let send = match role.as_str() {
        "send" => true,
        "receive" => false,
        _ => return Err(Error::Configuration),
    };
    let seconds = argument.parse().map_err(|_| Error::Configuration)?;
    if !(1..=604800).contains(&seconds) {
        return Err(Error::Configuration);
    }
    let snapshot = net.snapshot()?;
    let [remote] = snapshot.peers.as_slice() else {
        return Err(Error::Configuration);
    };
    let peer = net.peer(Id::parse(&remote.id)?)?;
    tokio::time::timeout(
        Duration::from_secs(seconds + 120),
        endpoint(peer, seconds, send),
    )
    .await
    .map_err(|_| Error::Unavailable)??;
    net.shutdown().await
}
