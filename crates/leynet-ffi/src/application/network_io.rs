//! Retained, application-owned `NetworkIo` generation bridge for C, Swift, and Kotlin.
use super::*;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;

type Lifetime = unsafe extern "C" fn(*mut c_void);
type Valid = unsafe extern "C" fn(*mut c_void) -> bool;
type Resolve = unsafe extern "C" fn(*mut c_void, *const c_char, u16, *mut c_char, usize) -> i64;
type BindUdp = unsafe extern "C" fn(*mut c_void, *const c_char) -> isize;
type ConnectTcp = unsafe extern "C" fn(*mut c_void, *const c_char, u32) -> isize;
type LocalIp = unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> i64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LeyNetNetworkIo {
    pub size: usize,
    pub context: *mut c_void,
    pub retain: Option<Lifetime>,
    pub release: Option<Lifetime>,
    pub valid: Option<Valid>,
    pub resolve: Option<Resolve>,
    pub bind_udp: Option<BindUdp>,
    pub connect_tcp: Option<ConnectTcp>,
    pub local_ipv4: Option<LocalIp>,
    pub local_ipv6: Option<LocalIp>,
}

struct RetainedIo(LeyNetNetworkIo);
// SAFETY: the FFI contract requires a thread-safe retained context and
// thread-safe, bounded, non-reentrant callbacks valid through `release`.
unsafe impl Send for RetainedIo {}
unsafe impl Sync for RetainedIo {}

impl Drop for RetainedIo {
    fn drop(&mut self) {
        if let Some(release) = self.0.release {
            unsafe { release(self.0.context) }
        }
    }
}

pub(crate) struct NativeNetworkIo {
    io: Arc<RetainedIo>,
    since: std::time::Instant,
    /// When `valid` last said yes, in milliseconds. [`GONE`] is final.
    confirmed: std::sync::atomic::AtomicU64,
}
const GONE: u64 = u64::MAX;
/// LeyNet asks for every packet, and a callback can take longer than a packet.
const FRESH_MS: u64 = 50;

impl LeyNetNetworkIo {
    pub(crate) unsafe fn acquire(ptr: *const Self) -> Call<Arc<dyn leynet_host::NetworkIo>> {
        let table = unsafe { options(ptr) }?;
        let retain = table.retain.ok_or_else(|| {
            fail(
                Status::InvalidArgument,
                "LeyNetNetworkIo.retain must be non-null.",
            )
        })?;
        if table.release.is_none()
            || table.valid.is_none()
            || table.resolve.is_none()
            || table.bind_udp.is_none()
            || table.connect_tcp.is_none()
        {
            return Err(fail(
                Status::InvalidArgument,
                "LeyNetNetworkIo requires retain, release, valid, resolve, bind_udp, and connect_tcp.",
            ));
        }
        unsafe { retain(table.context) };
        Ok(Arc::new(NativeNetworkIo {
            io: Arc::new(RetainedIo(*table)),
            since: std::time::Instant::now(),
            confirmed: Default::default(),
        }))
    }
}

#[cfg(unix)]
fn udp_from_handle(raw: isize) -> io::Result<UdpSocket> {
    use std::os::unix::io::{FromRawFd, RawFd};
    let fd = RawFd::try_from(raw)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid UDP fd"))?;
    // SAFETY: callback contract transfers ownership of a valid open UDP fd to LeyNet.
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

#[cfg(windows)]
fn udp_from_handle(raw: isize) -> io::Result<UdpSocket> {
    use std::os::windows::io::{FromRawSocket, RawSocket};
    if raw == -1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid UDP socket",
        ));
    }
    // SAFETY: callback contract transfers ownership of a valid open UDP SOCKET to LeyNet.
    Ok(unsafe { UdpSocket::from_raw_socket(raw as RawSocket) })
}

#[cfg(unix)]
fn tcp_from_handle(raw: isize) -> io::Result<TcpStream> {
    use std::os::unix::io::{FromRawFd, RawFd};
    let fd = RawFd::try_from(raw)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid TCP fd"))?;
    // SAFETY: callback contract transfers ownership of a valid open TCP fd to LeyNet.
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

#[cfg(windows)]
fn tcp_from_handle(raw: isize) -> io::Result<TcpStream> {
    use std::os::windows::io::{FromRawSocket, RawSocket};
    if raw == -1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TCP socket",
        ));
    }
    // SAFETY: callback contract transfers ownership of a valid open TCP SOCKET to LeyNet.
    Ok(unsafe { TcpStream::from_raw_socket(raw as RawSocket) })
}

impl NativeNetworkIo {
    fn read_ip(&self, func: Option<LocalIp>) -> Option<String> {
        let func = func?;
        let mut buf = [0u8; 64];
        let n = unsafe { func(self.io.0.context, buf.as_mut_ptr().cast(), buf.len()) };
        let len = usize::try_from(n)
            .ok()
            .filter(|l| *l > 0 && *l <= buf.len())?;
        std::str::from_utf8(&buf[..len])
            .ok()
            .map(|s| s.trim().to_owned())
    }
}

impl leynet_host::NetworkIo for NativeNetworkIo {
    fn valid(&self) -> bool {
        use std::sync::atomic::Ordering::{Acquire, Release};
        let now = self.since.elapsed().as_millis() as u64 + 1;
        match self.confirmed.load(Acquire) {
            GONE => return false,
            0 => {}
            at if now.saturating_sub(at) < FRESH_MS => return true,
            _ => {}
        }
        let valid = self
            .io
            .0
            .valid
            .is_some_and(|ask| unsafe { ask(self.io.0.context) });
        if valid {
            // Never bring back a generation that ended in the meantime.
            let _ = self
                .confirmed
                .fetch_update(Release, Acquire, |at| (at != GONE).then_some(now));
        } else {
            self.confirmed.store(GONE, Release);
        }
        valid
    }

    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let func = self
            .io
            .0
            .resolve
            .ok_or_else(|| io::Error::other("missing resolve callback"))?;
        let c_host = CString::new(host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in host"))?;
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            func(
                self.io.0.context,
                c_host.as_ptr(),
                port,
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let len = usize::try_from(n)
            .ok()
            .filter(|l| *l <= buf.len())
            .ok_or_else(|| io::Error::other("resolve callback failed"))?;
        let text = std::str::from_utf8(&buf[..len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "resolve output not UTF-8"))?;
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if out.len() >= 64 {
                break;
            }
            let addr: SocketAddr = trimmed.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid resolved address")
            })?;
            out.push(addr);
        }
        Ok(out)
    }

    fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        let func = self
            .io
            .0
            .bind_udp
            .ok_or_else(|| io::Error::other("missing bind_udp callback"))?;
        let addr = CString::new(local.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid address"))?;
        let raw = unsafe { func(self.io.0.context, addr.as_ptr()) };
        udp_from_handle(raw)
    }

    fn connect_tcp(&self, remote: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let func = self
            .io
            .0
            .connect_tcp
            .ok_or_else(|| io::Error::other("missing connect_tcp callback"))?;
        let addr = CString::new(remote.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid address"))?;
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let raw = unsafe { func(self.io.0.context, addr.as_ptr(), ms) };
        tcp_from_handle(raw)
    }

    fn local_ipv4(&self) -> Option<Ipv4Addr> {
        self.read_ip(self.io.0.local_ipv4)?.parse().ok()
    }

    fn local_ipv6(&self) -> Option<Ipv6Addr> {
        self.read_ip(self.io.0.local_ipv6)?.parse().ok()
    }
}

/// # Safety
/// Pass a live network and a valid `LeyNetNetworkIo` table following `leynet.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_migrate(
    n: *const LeyNetNetwork,
    io: *const LeyNetNetworkIo,
) -> Status {
    run_status(|| {
        let net = unsafe { network(n) }?;
        let provider = unsafe { LeyNetNetworkIo::acquire(io) }?;
        run(net.migrate(provider))
    })
}
