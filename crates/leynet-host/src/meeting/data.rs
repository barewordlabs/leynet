//! Shared reactor for all long-lived outbound meeting legs. Discovery and
//! network-bound socket creation have a separate bounded blocking budget.
use super::*;
use futures_util::{SinkExt, StreamExt};
use std::sync::OnceLock;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    runtime::Runtime,
    sync::Semaphore,
    time::timeout,
};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type Socket = WebSocketStream<Box<dyn Stream>>;

pub(crate) fn runtime() -> Result<&'static Runtime> {
    static POOL: OnceLock<Option<Runtime>> = OnceLock::new();
    POOL.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(
                std::thread::available_parallelism()
                    .map_or(2, usize::from)
                    .clamp(2, 8),
            )
            .max_blocking_threads(48)
            .thread_name("leynet-data")
            .build()
            .ok()
    })
    .as_ref()
    .ok_or(Error::Unavailable)
}

pub(crate) async fn send(ws: &mut Socket, msg: Message) -> Result<()> {
    timeout(Duration::from_secs(4), ws.send(msg))
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Meeting)
}

async fn confirmation(ws: &mut Socket, expected: u8, network: &Network) -> Result<()> {
    loop {
        network.check()?;
        match ws.next().await {
            Some(Ok(Message::Binary(b))) if b.as_ref() == [expected] => return network.check(),
            Some(Ok(Message::Ping(_))) => ws.flush().await.map_err(|_| Error::Meeting)?,
            Some(Ok(Message::Pong(_))) => {}
            _ => return Err(Error::Meeting),
        }
    }
}

pub(crate) async fn open(
    endpoint: String,
    app_domain: [u8; 8],
    offerer: bool,
    room: &[u8; 32],
    network: Network,
) -> Result<Socket> {
    static DIALS: Semaphore = Semaphore::const_new(16);
    let permit = DIALS.acquire().await.map_err(|_| Error::Unavailable)?;
    let policy = network.clone();
    let (tcp, scheme, endpoint) = tokio::task::spawn_blocking(move || {
        // A cancelled task may still be inside a platform connect call.
        let _guard = permit;
        let (tcp, scheme) = dial(&endpoint, &policy)?;
        tcp.set_nonblocking(true)?;
        Ok::<_, Error>((tcp, scheme, endpoint))
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    network.check()?;
    let tcp = tokio::net::TcpStream::from_std(tcp)?;
    let mut ws = timeout(Duration::from_secs(12), async {
        let stream: Box<dyn Stream> = if scheme == "wss" {
            let server = rustls::pki_types::ServerName::try_from(endpoint.clone())
                .map_err(|_| Error::Meeting)?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config()?));
            Box::new(
                connector
                    .connect(server, tcp)
                    .await
                    .map_err(|_| Error::Meeting)?,
            )
        } else {
            Box::new(tcp)
        };
        network.check()?;
        let (mut ws, _) = client_async_with_config(
            format!("{scheme}://{endpoint}{PATH}"),
            stream,
            Some(config()),
        )
        .await
        .map_err(|_| Error::Meeting)?;
        network.check()?;
        let frame = Registration {
            kind: KIND_DATA,
            role: if offerer { ROLE_OFFERER } else { ROLE_JOINER },
            purpose: 0,
            app_domain,
            room: *room,
        }
        .encode()?;
        send(&mut ws, Message::Binary(frame.to_vec().into())).await?;
        confirmation(&mut ws, 1, &network).await?;
        Ok::<_, Error>(ws)
    })
    .await
    .map_err(|_| Error::Meeting)??;
    timeout(Duration::from_secs(40), confirmation(&mut ws, 2, &network))
        .await
        .map_err(|_| Error::CodeExpired)??;
    Ok(ws)
}
