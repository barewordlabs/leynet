//! Socket policy for an externally managed network generation.
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use socket2::SockRef;

use crate::{Error, Result};

/// Best-effort UDP socket buffer sizing. macOS defaults `SO_SNDBUF` to 9 KiB
/// (`net.inet.udp.maxdgram`), which overflows immediately on paced bursts and
/// collapses direct-path throughput; Linux/Windows also benefit from >=1 MiB
/// receive buffers under bursty high-BDP traffic.
pub(crate) fn tune_udp_buffers(socket: &UdpSocket) {
    let sock = SockRef::from(socket);
    // Step down cleanly when the OS caps per-socket buffers (`rmem_max`,
    // `kern.ipc.maxsockbuf`, or sandboxed limits).
    const RCV_TARGETS: [usize; 5] = [4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10];
    const SND_TARGETS: [usize; 5] = [2 << 20, 1 << 20, 512 << 10, 256 << 10, 64 << 10];
    if sock.recv_buffer_size().unwrap_or(0) < RCV_TARGETS[0] {
        for size in RCV_TARGETS {
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    if sock.send_buffer_size().unwrap_or(0) < SND_TARGETS[0] {
        for size in SND_TARGETS {
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
    }
}

/// Paces a loop that reads datagrams from a socket which reports errors. Most
/// errors concern a single datagram. Windows, for example, reports an earlier one
/// that nobody took, and one that was too long. Anybody can cause those, so a
/// pause for them would lose what others send. Only a socket that fails again
/// and again needs one, or the loop would never rest.
#[derive(Default)]
pub(crate) struct Trouble {
    // Since the last datagram arrived.
    failed: bool,
}

impl Trouble {
    /// A datagram has arrived.
    pub(crate) fn over(&mut self) {
        self.failed = false;
    }

    /// Whether to wait for a moment before reading again.
    pub(crate) fn pause(&mut self, error: &io::Error) -> bool {
        // The standard library has no names for WSAEMSGSIZE and WSAENETRESET.
        let single = matches!(error.raw_os_error(), Some(10040 | 10052))
            || matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::TimedOut
            );
        !single && std::mem::replace(&mut self.failed, true)
    }
}

/// A single externally validated network generation. Implementations must
/// scope DNS and bind sockets before connect or send. Invalidation is final.
/// A failed operation is never retried using the system network.
pub trait NetworkIo: Send + Sync {
    fn valid(&self) -> bool;
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
    fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket>;
    fn connect_tcp(&self, remote: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
    fn local_ipv4(&self) -> Option<Ipv4Addr>;
    /// A global IPv6 address on this network, for direct paths over IPv6.
    fn local_ipv6(&self) -> Option<Ipv6Addr> {
        None
    }
}

#[derive(Clone, Default)]
pub(crate) struct Network(pub Option<Arc<dyn NetworkIo>>);

impl Network {
    pub fn valid(&self) -> bool {
        self.0.as_ref().is_none_or(|net| net.valid())
    }

    pub fn check(&self) -> Result<()> {
        if self.valid() {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }

    pub fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.check()?;
        let result = match &self.0 {
            Some(net) => net.resolve(host, port)?,
            None => (host, port).to_socket_addrs()?.collect(),
        };
        self.check()?;
        if result.iter().any(|addr| addr.port() != port) {
            return Err(Error::Denied);
        }
        Ok(result)
    }

    pub fn udp(&self, local: SocketAddr) -> Result<UdpSocket> {
        self.check()?;
        let socket = match &self.0 {
            Some(net) => net.bind_udp(local)?,
            None => UdpSocket::bind(local)?,
        };
        tune_udp_buffers(&socket);
        self.check()?;
        Ok(socket)
    }

    pub fn tcp(&self, remote: SocketAddr, timeout: Duration) -> Result<TcpStream> {
        self.check()?;
        let stream = match &self.0 {
            Some(net) => net.connect_tcp(remote, timeout)?,
            None => TcpStream::connect_timeout(&remote, timeout)?,
        };
        self.check()?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_single_datagram_makes_a_reader_pause() {
        let mut trouble = Trouble::default();
        // From Windows: too long, TTL expired, and an unreachable port.
        for code in [10040, 10052] {
            for _ in 0..100 {
                assert!(!trouble.pause(&io::Error::from_raw_os_error(code)));
            }
        }
        for _ in 0..100 {
            assert!(!trouble.pause(&io::ErrorKind::ConnectionReset.into()));
            assert!(!trouble.pause(&io::ErrorKind::ConnectionRefused.into()));
        }
        // A socket that no longer works must not keep the loop busy.
        let broken = || io::Error::from(io::ErrorKind::NotConnected);
        assert!(!trouble.pause(&broken()));
        assert!(trouble.pause(&broken()));
        assert!(!trouble.pause(&io::ErrorKind::ConnectionReset.into()));
        assert!(trouble.pause(&broken()));
        trouble.over();
        assert!(!trouble.pause(&broken()));
    }
}
