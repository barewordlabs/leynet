//! Tells peers their public UDP address, so that two of them behind separate
//! routers can connect directly. The meeting point already sees both.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use leynet_core::{Result, stun};

const WINDOW: Duration = Duration::from_secs(10);
/// Answers for one address in each window. Many peers can share a router.
const ANSWERS: u16 = 128;
const SOURCES: usize = 16_384;

/// A STUN server that only answers Binding requests over IPv4. Answers are 12
/// bytes longer than requests and limited per source, so it is of little use
/// for reflecting traffic at someone else.
pub struct Reflector(UdpSocket);

impl Reflector {
    pub fn bind(address: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(address)?;
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.0.local_addr()?)
    }
    /// Runs until the fence is lost. Needs a Tokio runtime.
    pub async fn serve(self, fence: crate::Fence) -> Result<()> {
        let socket = tokio::net::UdpSocket::from_std(self.0)?;
        let mut quota = Quota::default();
        let mut buffer = [0; 549];
        while fence.valid() {
            let Ok(result) =
                tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buffer))
                    .await
            else {
                continue;
            };
            // An unreachable client reports its error here on some systems;
            // back off on persistent socket errors to avoid spinning CPU.
            let (n, address) = match result {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let IpAddr::V4(ip) = address.ip().to_canonical() else {
                continue;
            };
            if let Some(answer) =
                stun::binding_response(&buffer[..n], SocketAddrV4::new(ip, address.port()))
                && quota.admit(ip, Instant::now())
            {
                let _ = socket.send_to(&answer, address).await;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Quota {
    since: Option<Instant>,
    answers: HashMap<Ipv4Addr, u16>,
}
impl Quota {
    fn admit(&mut self, source: Ipv4Addr, now: Instant) -> bool {
        if self
            .since
            .is_none_or(|at| now.saturating_duration_since(at) >= WINDOW)
        {
            self.since = Some(now);
            self.answers.clear();
        }
        if self.answers.len() >= SOURCES && !self.answers.contains_key(&source) {
            return false;
        }
        let count = self.answers.entry(source).or_default();
        *count = count.saturating_add(1);
        *count <= ANSWERS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_peer_learns_its_own_address_until_the_fence_is_lost() -> Result<()> {
        let server = Reflector::bind(([127, 0, 0, 1], 0).into())?;
        let address = server.address()?;
        let fence = crate::Fence::leased(crate::LeaseStart::now(), Duration::from_secs(60));
        let task = tokio::spawn(server.serve(fence.clone()));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        client.send_to(b"not a request", address).await?;
        client
            .send_to(&stun::binding_request([3; 12]), address)
            .await?;
        let mut answer = [0; 64];
        let (n, from) = client.recv_from(&mut answer).await?;
        assert_eq!(from, address);
        let port = client.local_addr()?.port();
        assert_eq!(
            stun::parse_xor_mapped_ipv4(&answer[..n], [3; 12]),
            Some(stun::encode_ipv4_hint(Ipv4Addr::LOCALHOST, port))
        );
        fence.revoke();
        task.await.map_err(|_| crate::Error::State)?
    }

    #[test]
    fn floods_are_limited_per_source_and_in_total() {
        let now = Instant::now();
        let mut quota = Quota::default();
        let ip = |n: u32| Ipv4Addr::from(0x0a00_0000 + n);
        let admitted = (0..1000).filter(|_| quota.admit(ip(1), now)).count();
        assert_eq!(admitted, usize::from(ANSWERS));
        assert!(quota.admit(ip(2), now), "others are unaffected");
        for n in 0..2 * SOURCES as u32 {
            quota.admit(ip(n), now);
        }
        assert_eq!(quota.answers.len(), SOURCES);
        assert!(quota.admit(ip(1), now + WINDOW));
    }
}
