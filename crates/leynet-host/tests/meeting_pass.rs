//! Devices at a meeting point that only serves those with a pass, or that forwards
//! only so much. No direct path is possible here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use leynet_host::identity::Identity;
use leynet_host::meeting::{Limits, PassIssuer, Passes, Server, Switch, Traffic, holder_of};
use leynet_host::mesh::Access;
use leynet_host::pass::MeetingPass;
use leynet_host::{Error, HostConfig, LeyNet, MemoryStorage, NoticeCode, PairCode, Peer, Result};

struct NoLan;
impl leynet_host::LocalIpProvider for NoLan {
    fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        None
    }
}

struct Point {
    server: Server,
    endpoint: String,
    issuer: PassIssuer,
    traffic: Arc<Traffic>,
}

impl Point {
    fn new(limits: Limits) -> Result<Self> {
        Self::at(([127, 0, 0, 1], 0).into(), &[1; 32], limits)
    }

    fn at(address: SocketAddr, secret: &[u8; 32], limits: Limits) -> Result<Self> {
        let issuer = PassIssuer::from_secret(secret)?;
        let passes = Passes::new([issuer.public_key()], [])?;
        let switch = Switch::with_passes(limits, Some(passes))?;
        let traffic = switch.traffic();
        let server = Server::bind_with(address, switch)?;
        Ok(Self {
            endpoint: server.address().to_string(),
            server,
            issuer,
            traffic,
        })
    }

    fn pass(&self) -> Result<MeetingPass> {
        self.issuer.issue(holder_of("somebody"), 1 << 40)
    }

    async fn device(&self, pass: Option<MeetingPass>) -> Result<LeyNet> {
        let builder = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("com.example.workspace")
            .storage(MemoryStorage::default())
            .config(HostConfig {
                stun: Some(String::new()),
                local_ip_provider: Arc::new(NoLan),
                ..Default::default()
            })
            .meeting(&self.endpoint);
        match pass {
            Some(pass) => builder.meeting_pass(pass).build().await,
            None => builder.build().await,
        }
    }
}

async fn join(a: &LeyNet, b: &LeyNet) -> Result<(Peer, Peer)> {
    let code = a.invite_with_access(Access::Full).await?;
    let code = PairCode::parse(code.expose().to_owned())?;
    tokio::try_join!(a.accept(), b.pair(code))
}

async fn is_told(device: &LeyNet) -> Result<bool> {
    let notices = device.health().await?.notices;
    Ok(notices.iter().any(|n| n.code == NoticeCode::MeetingRefused))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_owner_needs_a_pass_and_hears_when_it_is_over() -> Result<()> {
    let point = Point::new(Limits::default())?;
    let stranger = point.device(None).await?;
    let refused = stranger.invite_with_access(Access::Full).await;
    assert!(matches!(refused, Err(Error::PassMissing)));

    let owner = point.device(Some(point.pass()?)).await?;
    let member = point.device(None).await?;
    let (a, b) = join(&owner, &member).await?;
    let (tx, rx) = tokio::try_join!(a.channel("notes").open(), b.channel("notes").open())?;
    let (sent, received) = tokio::join!(tx.send(b"hello"), rx.receive());
    sent?;
    assert_eq!(received?, b"hello");
    assert!(b.status()?.relayed);
    assert!(!is_told(&owner).await? && !is_told(&member).await?);

    // The operator uses another key now, and the old passes are worth nothing.
    let address = point.server.address();
    point.server.shutdown().await?;
    let point = Point::at(address, &[2; 32], Limits::default())?;
    let end = Instant::now() + Duration::from_secs(60);
    while !is_told(&owner).await? {
        assert!(
            Instant::now() < end,
            "nobody said that the pass is worth nothing"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Nobody asks again and again with such a pass.
    let refused = point.traffic.unpassed_total.load(Relaxed);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(point.traffic.unpassed_total.load(Relaxed), refused);
    assert!(matches!(
        owner.invite_with_access(Access::Full).await,
        Err(Error::PassRefused)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_transfer_slows_down_to_the_allowance() -> Result<()> {
    let limits = Limits {
        relay_allowance: 256 * 1024,
        relay_allowance_per_second: 128 * 1024,
        ..Limits::default()
    };
    let point = Point::new(limits)?;
    let owner = point.device(Some(point.pass()?)).await?;
    let member = point.device(None).await?;
    let (a, b) = join(&owner, &member).await?;
    let (tx, rx) = tokio::try_join!(a.channel("backup").open(), b.channel("backup").open())?;
    let connections = point.traffic.accepted_total.load(Relaxed);

    let start = Instant::now();
    let sending = async {
        for n in 0..24 {
            tx.send(vec![n; 64 * 1024]).await?;
        }
        Ok::<_, Error>(())
    };
    let receiving = async {
        for n in 0..24 {
            assert_eq!(rx.receive().await?, vec![n; 64 * 1024]);
        }
        Ok(())
    };
    tokio::try_join!(sending, receiving)?;
    let took = start.elapsed();
    let stats = &point.traffic;
    let (dropped, bytes) = (
        stats.dropped_total.load(Relaxed),
        stats.bytes_total.load(Relaxed),
    );
    println!("{took:?}, {dropped} dropped, {bytes} bytes forwarded");
    // 1.5 MiB with 256 KiB at once and 128 KiB in each second after that.
    assert!(took > Duration::from_secs(8), "{took:?}");
    assert!(took < Duration::from_secs(60), "{took:?}");
    // The devices never lost each other over this.
    assert_eq!(stats.accepted_total.load(Relaxed), connections);
    Ok(())
}
