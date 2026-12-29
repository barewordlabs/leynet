//! Shared reactor for all long-lived outbound meeting legs. Discovery and
//! network-bound socket creation have a separate bounded blocking budget.
use super::stream::Stream;
use super::*;
use futures_util::{SinkExt, StreamExt};
use leynet_core::rendezvous::{PASS_MISSING, REFUSED};
use std::sync::OnceLock;
use tokio::{
    runtime::Runtime,
    sync::Semaphore,
    time::{error::Elapsed, timeout},
};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};
use tungstenite::error::ProtocolError;

pub(crate) type Socket = WebSocketStream<Stream>;
/// How long one write may take.
const WRITE: Duration = Duration::from_secs(4);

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

/// After a failure nothing more is sent, but what has arrived can still be read.
pub(crate) async fn send(ws: &mut Socket, msg: Message) -> Result<()> {
    let sent = timeout(WRITE, ws.send(msg)).await;
    written(ws, sent)
}

/// Sends the answer that reading a ping has prepared. Fails like [`send`].
pub(crate) async fn flush(ws: &mut Socket) -> Result<()> {
    let sent = timeout(WRITE, ws.flush()).await;
    written(ws, sent)
}

type Sent = std::result::Result<std::result::Result<(), tungstenite::Error>, Elapsed>;
fn written(ws: &mut Socket, sent: Sent) -> Result<()> {
    match sent {
        Ok(Ok(())) if !ws.get_ref().broken() => Ok(()),
        Ok(_) => Err(Error::Meeting),
        Err(_) => {
            ws.get_mut().give_up();
            Err(Error::Unavailable)
        }
    }
}

/// Whether a meeting point, or a proxy in front of it, took the call and then
/// let nobody in. It does that when it is full.
fn refused(error: &tungstenite::Error) -> bool {
    match error {
        tungstenite::Error::Io(e) => hung_up(e),
        tungstenite::Error::ConnectionClosed
        | tungstenite::Error::AlreadyClosed
        | tungstenite::Error::Protocol(ProtocolError::HandshakeIncomplete) => true,
        tungstenite::Error::Http(answer) => matches!(answer.status().as_u16(), 429 | 502 | 503),
        _ => false,
    }
}

fn hung_up(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    )
}

/// Whether the meeting point let nobody in because of a pass. It says so.
pub(crate) fn needs_pass(error: &Error) -> bool {
    matches!(error, Error::PassMissing | Error::PassRefused)
}

async fn confirmation(ws: &mut Socket, expected: u8, network: &Network) -> Result<()> {
    loop {
        network.check()?;
        match ws.next().await {
            Some(Ok(Message::Binary(b))) if b.as_ref() == [expected] => return network.check(),
            Some(Ok(Message::Binary(b))) => return Err(refusal(&b).unwrap_or(Error::Meeting)),
            Some(Ok(Message::Ping(_))) => ws.flush().await.map_err(|_| Error::Meeting)?,
            Some(Ok(Message::Pong(_))) => {}
            _ => return Err(Error::Meeting),
        }
    }
}

async fn dial_async(
    endpoint: String,
    network: &Network,
) -> Result<(tokio::net::TcpStream, &'static str, String)> {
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
    Ok((tokio::net::TcpStream::from_std(tcp)?, scheme, endpoint))
}

async fn secure_stream(endpoint: &str, tcp: tokio::net::TcpStream) -> std::io::Result<Stream> {
    let server = rustls::pki_types::ServerName::try_from(endpoint.to_owned())
        .map_err(std::io::Error::other)?;
    let tls = tls_config().map_err(std::io::Error::other)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    Ok(Stream::new(connector.connect(server, tcp).await?))
}

/// Registers in a room and returns once the meeting point has confirmed it.
/// [`Error::Capacity`] means that the meeting point refused the connection.
pub(crate) async fn register(
    endpoint: String,
    app_domain: [u8; 8],
    offerer: bool,
    room: &[u8; 32],
    entry: &Entry,
) -> Result<Socket> {
    let network = &entry.network;
    let (tcp, scheme, endpoint) = dial_async(endpoint, network).await?;
    timeout(Duration::from_secs(12), async {
        let stream = if scheme == "wss" {
            secure_stream(&endpoint, tcp)
                .await
                .map_err(|e| match hung_up(&e) {
                    true => Error::Capacity,
                    false => Error::Meeting,
                })?
        } else {
            Stream::new(tcp)
        };
        network.check()?;
        let registration = Registration {
            kind: KIND_DATA,
            role: if offerer { ROLE_OFFERER } else { ROLE_JOINER },
            purpose: 0,
            app_domain,
            room: *room,
        };
        let (mut ws, _) = client_async_with_config(
            url(scheme, &endpoint, Some(registration.door())),
            stream,
            Some(config()),
        )
        .await
        .map_err(|e| match refused(&e) {
            true => Error::Capacity,
            false => Error::Meeting,
        })?;
        network.check()?;
        let frame = registration.encode_with(entry.pass_for(&endpoint))?;
        send(&mut ws, Message::Binary(frame.to_vec().into())).await?;
        match confirmation(&mut ws, 1, network).await {
            Ok(()) => Ok(ws),
            Err(e) if needs_pass(&e) => Err(e),
            Err(_) => {
                // It keeps some connections for those that others wait for.
                network.check()?;
                Err(Error::Capacity)
            }
        }
    })
    .await
    .map_err(|_| Error::Meeting)?
}

/// Outcome of a credential-free meeting-point registration probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Probe {
    Ready,
    PassRequired,
    Busy,
    InvalidEndpoint,
    Unreachable,
    TlsFailed,
    UpgradeRejected,
    /// The WebSocket opened but closed without a registration reply. An
    /// exhausted offer limit and a dropped connection are indistinguishable.
    RegistrationClosed,
    InvalidReply,
    TimedOut,
}

/// Test whether an endpoint answers the LeyNet registration protocol in time.
/// The probe uses an isolated selector pool, sends no pass or device details,
/// and closes its reservation immediately after receiving a reply.
pub async fn probe(endpoint: &str, within: Duration) -> Probe {
    if validate_endpoint(endpoint).is_err() {
        return Probe::InvalidEndpoint;
    }
    timeout(within, probe_registration(endpoint))
        .await
        .unwrap_or(Probe::TimedOut)
}

async fn probe_registration(endpoint: &str) -> Probe {
    let network = Network::default();
    let Ok((tcp, scheme, endpoint)) = dial_async(endpoint.to_owned(), &network).await else {
        return Probe::Unreachable;
    };
    let stream = if scheme == "wss" {
        match secure_stream(&endpoint, tcp).await {
            Ok(stream) => stream,
            Err(_) => return Probe::TlsFailed,
        }
    } else {
        Stream::new(tcp)
    };
    let mut room = [0; 32];
    room[..2].copy_from_slice(b"00");
    let registration = Registration {
        kind: KIND_RENDEZVOUS,
        role: ROLE_RESERVE,
        purpose: 0,
        app_domain: *b"LNDoctor",
        room,
    };
    let Ok(record) = registration.encode() else {
        return Probe::InvalidReply;
    };
    let mut ws = match client_async_with_config(
        url(scheme, &endpoint, Some(registration.door())),
        stream,
        Some(config()),
    )
    .await
    {
        Ok((ws, _)) => ws,
        Err(tungstenite::Error::Http(response))
            if matches!(response.status().as_u16(), 429 | 502 | 503) =>
        {
            return Probe::Busy;
        }
        Err(_) => return Probe::UpgradeRejected,
    };
    if send(&mut ws, Message::binary(record.to_vec()))
        .await
        .is_err()
    {
        return Probe::RegistrationClosed;
    }
    let result = loop {
        match ws.next().await {
            Some(Ok(Message::Binary(reply))) => {
                break match reply.as_ref() {
                    [1, a, b] if SelectorPolicy::unrestricted().matches(*a, *b) => Probe::Ready,
                    [REFUSED, PASS_MISSING] => Probe::PassRequired,
                    [0, 0, 0] => Probe::Busy,
                    _ => Probe::InvalidReply,
                };
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Ping(_))) => {
                if flush(&mut ws).await.is_err() {
                    break Probe::RegistrationClosed;
                }
            }
            None
            | Some(Ok(Message::Close(_)))
            | Some(Err(tungstenite::Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake,
            ))) => break Probe::RegistrationClosed,
            Some(Err(error)) if refused(&error) => break Probe::RegistrationClosed,
            _ => break Probe::InvalidReply,
        }
    };
    let _ = timeout(Duration::from_millis(100), ws.close(None)).await;
    result
}

/// Waits until the other side has registered, too.
pub(crate) async fn matched(ws: &mut Socket, network: &Network) -> Result<()> {
    timeout(Duration::from_secs(40), confirmation(ws, 2, network))
        .await
        .map_err(|_| Error::CodeExpired)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_separates_capacity_closure_and_bad_replies() -> Result<()> {
        for (reply, expected) in [
            (Message::binary(vec![0, 0, 0]), Probe::Busy),
            (Message::Close(None), Probe::RegistrationClosed),
            (Message::binary(vec![1, b'0']), Probe::InvalidReply),
            (Message::binary(vec![1, b'0', b'x']), Probe::InvalidReply),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let endpoint = listener.local_addr()?.to_string();
            let server = async {
                let (stream, _) = listener.accept().await.expect("local connection");
                let mut ws = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("upgrade");
                assert!(matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
                ws.send(reply).await.expect("test reply");
            };
            let (outcome, ()) = tokio::join!(probe(&endpoint, Duration::from_secs(5)), server);
            assert_eq!(outcome, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_full_meeting_point_is_told_from_one_that_is_gone() -> Result<()> {
        let network = Network::default();
        let entry = Entry::default();
        let limits = Limits {
            connections: 8,
            handshakes: 8,
            per_source: 8,
            ..Limits::default()
        };
        let server = Server::bind_with_limits(([127, 0, 0, 1], 0).into(), limits)?;
        let endpoint = server.address().to_string();
        let enter = |n: u8, first| {
            let (endpoint, entry) = (endpoint.clone(), &entry);
            async move { register(endpoint, [1; 8], first, &[n; 32], entry).await }
        };
        // Two places are left for those that others wait for.
        let mut held = vec![];
        for n in 1..=6 {
            held.push(enter(n, true).await?);
        }
        assert!(matches!(enter(7, true).await, Err(Error::Capacity)));
        let mut second = enter(1, false).await?;
        matched(&mut second, &network).await?;
        matched(&mut held[0], &network).await?;
        // Now nobody gets in, not even for a moment.
        let mut last = enter(2, false).await?;
        matched(&mut last, &network).await?;
        assert!(matches!(enter(3, false).await, Err(Error::Capacity)));

        server.shutdown().await?;
        let gone = enter(3, false).await;
        assert!(gone.is_err_and(|e| !matches!(e, Error::Capacity)));
        Ok(())
    }
}
