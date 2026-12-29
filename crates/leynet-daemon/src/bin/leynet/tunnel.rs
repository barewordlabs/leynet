//! One TCP connection over one stream. Bytes carry offsets, so a changed
//! network path resends what was lost instead of breaking the connection.
//!
//! Each side may have [`WINDOW`] bytes that the other has not yet written to
//! its socket, so neither side ever blocks on a slow reader.
//!
//! The two directions end on their own. If a program takes no more, what it has
//! sent still arrives before the connection ends.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::mem::ManuallyDrop;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use leynet_host::{Error, MessageChannel, Peer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, tcp::WriteHalf};
use tokio::sync::watch;
use tokio::time::Instant;

/// The channel of a shared service.
pub const SHARE: &str = "leynet.share";
const WINDOW: usize = 2 << 20;
const CHUNK: usize = 32 << 10;
/// The same for a program that sends and receives at once. See [`write()`].
const AHEAD: usize = 2 * WINDOW;
/// How long a system that held something back needs to send it.
const QUIET: Duration = Duration::from_millis(20);
/// Give up on a peer that stays unreachable this long.
const PATIENCE: Duration = Duration::from_secs(30);
/// Give up on a stream that finds no free channel to begin with.
const ROOM: Duration = Duration::from_secs(2);
/// Time for a last message to arrive.
const FAREWELL: Duration = Duration::from_secs(2);
/// Give up on a program that sends what nobody takes instead of reading.
const STUCK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// Give up on a program that takes nothing and says nothing.
const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
/// Time for a program to notice that its connection has ended.
const LEAVE: Duration = Duration::from_secs(5);

const RESUME: u8 = 1; // offset received so far, please answer with yours
const RESUMED: u8 = 2; // offset received so far
const DATA: u8 = 3; // offset, then bytes. Empty data ends the stream.
const WRITTEN: u8 = 4; // offset written to the socket
const ABORT: u8 = 5;
const BROKEN: u8 = 6; // offset of an end where the program broke off
const STOP: u8 = 7; // the program takes no more

/// Offsets count bytes. The end of a stream counts as one more.
#[derive(Default)]
struct State {
    // Outgoing: bytes from `base` that the peer may still need.
    out: VecDeque<u8>,
    base: u64,
    next: u64,
    credit: u64,
    ended: bool,
    /// The program here did not end by itself.
    broken: bool,
    /// The program at the other end takes no more.
    refused: bool,
    synced: bool,
    // Incoming: bytes that still have to reach the socket.
    inbox: VecDeque<u8>,
    received: u64,
    finished: bool,
    /// The program at the other end did not end by itself.
    cut: bool,
    /// The program here takes no more, and the peer has heard so.
    closed: bool,
    said: bool,
    /// Something was written to the program here while it had more to say. From
    /// then on this end reads further ahead.
    eager: bool,
    written: u64,
    reported: u64,
    resume: bool,
    reply: bool,
    abort: bool,
    /// The peer was told. It may close before this side hears back.
    told: bool,
}

enum Step {
    Send(Vec<u8>, bool),
    Wait,
}
fn frame(op: u8, offset: u64, data: &[u8]) -> Vec<u8> {
    [&[op][..], &offset.to_be_bytes(), data].concat()
}

impl State {
    fn total(&self) -> u64 {
        self.base + self.out.len() as u64 + u64::from(self.ended)
    }
    fn release(&mut self, offset: u64) {
        let n = offset.saturating_sub(self.base).min(self.out.len() as u64);
        self.out.drain(..n as usize);
        self.base += n;
    }
    fn done(&self) -> bool {
        let sent = self.refused || self.ended && self.credit == self.total();
        let taken = match self.closed {
            true => self.said,
            false => {
                self.finished && self.written == self.received && self.reported == self.written
            }
        };
        sent && taken
    }
    /// Whether to read more from the program here.
    fn room(&self) -> bool {
        self.out.len() + CHUNK <= if self.eager { AHEAD } else { WINDOW }
    }
    /// The program here takes no more.
    fn close(&mut self) {
        self.closed = true;
        self.inbox = VecDeque::new();
    }
    /// The program here is gone. What it has sent so far still counts.
    fn lose(&mut self) {
        self.broken |= !self.ended;
        self.ended = true;
        self.close();
    }
    fn step(&mut self) -> Step {
        if self.abort {
            return Step::Send(frame(ABORT, 0, &[]), true);
        }
        if std::mem::take(&mut self.resume) {
            return Step::Send(frame(RESUME, self.received, &[]), false);
        }
        if std::mem::take(&mut self.reply) {
            return Step::Send(frame(RESUMED, self.received, &[]), false);
        }
        if self.closed && !std::mem::replace(&mut self.said, true) {
            // It may be all that the peer waits for, so make sure of it.
            return Step::Send(frame(STOP, 0, &[]), true);
        }
        let news = self.written - self.reported;
        let news = if self.closed { 0 } else { news };
        if news >= WINDOW as u64 / 8 || news > 0 && self.inbox.is_empty() {
            self.reported = self.written;
            // The peer may leave after the last report, so make sure of it.
            let last = self.finished && self.written == self.received;
            return Step::Send(frame(WRITTEN, self.written, &[]), last);
        }
        let limit = self.total().min(self.credit + WINDOW as u64 + 1);
        if self.refused || !self.synced || self.next >= limit {
            return Step::Wait;
        }
        let skip = (self.next - self.base) as usize;
        let data: Vec<u8> = self.out.iter().skip(skip).take(CHUNK).copied().collect();
        let end = data.is_empty() && self.broken;
        let message = frame(if end { BROKEN } else { DATA }, self.next, &data);
        self.next += if data.is_empty() {
            1
        } else {
            data.len() as u64
        };
        Step::Send(message, false)
    }
    fn accept(&mut self, message: &[u8]) -> Result<(), Error> {
        let (head, data) = message.split_at_checked(9).ok_or(Error::Packet)?;
        let offset = u64::from_be_bytes(head[1..].try_into().map_err(|_| Error::Packet)?);
        if head[0] != DATA && !data.is_empty() {
            return Err(Error::Packet);
        }
        match head[0] {
            RESUME | RESUMED => {
                // Nothing is left to send to a peer that takes no more.
                if !self.refused {
                    if offset < self.base || offset > self.total() {
                        return Err(Error::Packet);
                    }
                    self.release(offset);
                    self.next = offset;
                }
                self.synced = true;
                self.reply |= head[0] == RESUME;
                // A report may have been lost with the old path.
                self.reported = self.reported.min(self.written.saturating_sub(1));
                self.said = false;
            }
            STOP => {
                self.refused = true;
                self.out = VecDeque::new();
            }
            WRITTEN if self.refused => {}
            WRITTEN => {
                if offset > self.total() {
                    return Err(Error::Packet);
                }
                self.credit = self.credit.max(offset);
                self.release(offset);
                // Frames sent before a rewind may already have arrived.
                self.next = self.next.max(offset);
            }
            DATA | BROKEN if self.closed => {}
            DATA | BROKEN if offset > self.received => self.resume = true,
            DATA | BROKEN if self.finished => {}
            DATA | BROKEN if data.is_empty() => {
                if offset == self.received {
                    self.finished = true;
                    self.cut = head[0] == BROKEN;
                    self.received += 1;
                }
            }
            DATA => {
                let known = (self.received - offset).min(data.len() as u64) as usize;
                let fresh = &data[known..];
                if self.inbox.len() + fresh.len() > WINDOW + CHUNK {
                    return Err(Error::Packet);
                }
                self.inbox.extend(fresh);
                self.received += fresh.len() as u64;
            }
            ABORT => return Err(Error::Cancelled),
            _ => return Err(Error::Packet),
        }
        Ok(())
    }
}

type Shared = watch::Sender<State>;

async fn until(state: &Shared, ready: impl FnMut(&State) -> bool) {
    // The sender is alive here, so this cannot fail.
    let _ = state.subscribe().wait_for(ready).await;
}

/// Socket to buffer. Fails if the program breaks off or the other one takes no more.
async fn read(state: &Shared, mut socket: impl AsyncRead + Unpin) -> io::Result<()> {
    let mut buf = vec![0; CHUNK];
    loop {
        until(state, |s| s.room() || s.refused).await;
        let n = socket.read(&mut buf).await?;
        let mut refused = false;
        state.send_modify(|s| {
            refused = s.refused;
            if !refused {
                s.out.extend(&buf[..n]);
                s.ended = n == 0;
            }
        });
        if refused {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if n == 0 {
            return Ok(());
        }
    }
}
/// Buffer to socket. Fails if the program takes no more or the other one broke off.
/// `unread` says whether the program has sent something that is not read yet.
async fn write(
    state: &Shared,
    mut socket: impl AsyncWrite + Unpin,
    unread: impl Fn() -> bool,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(CHUNK);
    loop {
        until(state, |s| !s.inbox.is_empty() || s.finished || s.closed).await;
        buf.clear();
        let (mut cut, mut closed, mut ended) = (false, false, false);
        state.send_if_modified(|s| {
            let n = s.inbox.len().min(CHUNK);
            buf.extend(s.inbox.drain(..n));
            (cut, closed, ended) = (s.cut, s.closed, s.ended);
            false
        });
        if closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if buf.is_empty() {
            if !cut {
                socket.shutdown().await?;
            }
            state.send_modify(|s| s.written += 1);
            return match cut {
                true => Err(ErrorKind::UnexpectedEof.into()),
                false => Ok(()),
            };
        }
        // A program that has ended makes its system refuse these bytes, and that
        // throws away what it sent last. So read that first.
        if !ended && unread() {
            let held = !state.borrow().room();
            state.send_modify(|s| s.eager = true);
            let caught_up = |s: &State| s.ended || s.refused || !s.room() || !unread();
            until(state, caught_up).await;
            // If this end had no room for it, its system may still hold back more.
            let mut more = held && state.borrow().room();
            while more {
                tokio::time::sleep(QUIET).await;
                more = !caught_up(&state.borrow());
                until(state, caught_up).await;
            }
        }
        socket.write_all(&buf).await?;
        state.send_modify(|s| s.written += buf.len() as u64);
    }
}

/// Move frames over one channel until it fails or both directions end.
async fn carry(state: &Shared, channel: &MessageChannel) -> Result<(), Error> {
    let send = async {
        loop {
            let mut changed = state.subscribe();
            let mut step = Step::Wait;
            state.send_if_modified(|s| {
                step = s.step();
                false
            });
            match step {
                Step::Wait => {
                    if state.borrow().done() {
                        return Ok(());
                    }
                    let _ = changed.changed().await;
                }
                Step::Send(data, confirm) => {
                    let abort = data[0] == ABORT;
                    let receipt = channel.queue(data).await?;
                    if abort {
                        state.send_if_modified(|s| {
                            s.told = true;
                            false
                        });
                        let _ = tokio::time::timeout(FAREWELL, receipt.delivered()).await;
                        return Err(Error::Cancelled);
                    }
                    if confirm {
                        receipt.delivered().await?;
                    }
                }
            }
        }
    };
    let receive = async {
        loop {
            let message = channel.receive().await?;
            let mut result = Ok(());
            state.send_modify(|s| result = s.accept(&message));
            result?;
        }
    };
    let result = tokio::select! {
        result = send => result,
        result = receive => result,
    };
    match state.borrow().told {
        true => Err(Error::Cancelled),
        false => result,
    }
}

/// The way to a program over TCP. The socket is set to reset its connection,
/// and only a stream that has arrived completely takes that back.
struct Complete<'a>(WriteHalf<'a>);

impl AsyncWrite for Complete<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Before the end, because macOS changes nothing on a socket that both
        // sides have ended. A reset would take away what is still on its way.
        // Tokio advises against this for the wait that it can bring to close().
        // Without a duration there is none.
        #[allow(deprecated)]
        let _ = self.0.as_ref().set_linger(None);
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A second view of a socket, which never closes it. It is of no use without the
/// first one, so nobody may keep it for longer.
fn view(socket: &TcpStream) -> ManuallyDrop<std::net::TcpStream> {
    // SAFETY: the socket is open now, and the view gives up the right to close it.
    #[cfg(unix)]
    let view = unsafe { std::net::TcpStream::from_raw_fd(socket.as_raw_fd()) };
    // SAFETY: the same.
    #[cfg(windows)]
    let view = unsafe { std::net::TcpStream::from_raw_socket(socket.as_raw_socket()) };
    ManuallyDrop::new(view)
}

/// How many bytes the system of the program has not confirmed yet. None if that
/// cannot be told here.
fn unsent(socket: &TcpStream) -> Option<u32> {
    let mut bytes: i32 = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: the socket is open, and the system writes one integer.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &mut bytes) };
    #[cfg(target_vendor = "apple")]
    let result = {
        let mut length = size_of::<i32>() as libc::socklen_t;
        let (level, name) = (libc::SOL_SOCKET, libc::SO_NWRITE);
        let place = (&raw mut bytes).cast();
        // SAFETY: the socket is open, and the integer has the length that is given.
        unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, place, &mut length) }
    };
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    let result = {
        let _ = (socket, &mut bytes);
        -1
    };
    (result == 0).then(|| bytes.try_into().ok()).flatten()
}

/// Wait until a program has what was written to it. A reset takes away the rest.
async fn arrived(socket: &TcpStream) {
    let Some(mut left) = unsent(socket) else {
        return tokio::time::sleep(FAREWELL).await;
    };
    let mut since = Instant::now();
    while left > 0 && since.elapsed() < PATIENCE {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let now = unsent(socket).unwrap_or(0);
        if now != left {
            (left, since) = (now, Instant::now());
        }
    }
}

/// Leave a program that has heard the end of its answer but may still send
/// something. Its system would take the answer away from it if the connection
/// ended before it has read that.
pub async fn leave(mut socket: TcpStream) {
    let mut left = u32::MAX;
    loop {
        match tokio::time::timeout(LEAVE, discard(&mut socket)).await {
            Ok(()) => return,
            // Slow, but not stuck.
            Err(_) => match unsent(&socket) {
                Some(now) if (1..left).contains(&now) => left = now,
                _ => return,
            },
        }
    }
}

/// Take a limited part of what a program sends for nobody. Many send everything
/// before they read, and would never get to their answer. Returns once it is gone.
async fn discard(mut socket: impl AsyncRead + Unpin) {
    let mut buf = vec![0; CHUNK];
    let mut more = WINDOW;
    while more > 0 {
        match socket.read(&mut buf).await {
            Ok(n @ 1..) => more = more.saturating_sub(n),
            _ => return,
        }
    }
    // Beyond that it has to notice that something is wrong.
    std::future::pending().await
}

/// Completes if a program that sends for nobody does not read either.
async fn stuck(state: &Shared) {
    loop {
        let before = state.borrow().written;
        tokio::time::sleep(STUCK).await;
        let s = state.borrow();
        if s.received > before && s.written == before {
            return;
        }
    }
}

/// Completes if a program that takes no more does not say anything either. Its end
/// may never come if only the way to it is broken.
async fn silent(state: &Shared) {
    until(state, |s| s.closed).await;
    let heard = || {
        let s = state.borrow();
        (s.base + s.out.len() as u64, s.room())
    };
    loop {
        let before = heard();
        tokio::time::sleep(SILENCE).await;
        if before.1 && heard() == before {
            return;
        }
    }
}

/// Join a TCP connection to the peer's half of the same stream. `head` holds
/// bytes that were already read from the socket. Once `broken` completes, the
/// stream ends on both devices and is not taken for complete.
///
/// If the stream breaks off, or this program ends, the program at the other end
/// of the socket gets a reset. An ordinary end would say that all has arrived.
pub async fn run_tcp(
    peer: Peer,
    channel_name: &str,
    stream: u32,
    mut socket: TcpStream,
    head: &[u8],
    broken: impl Future<Output = ()> + Send,
) -> Result<(), Error> {
    let _ = socket.set_zero_linger();
    let state = Shared::new(State::default());
    {
        let view = view(&socket);
        let (reader, writer) = socket.split();
        let mut reader = head.chain(reader);
        let reading = async {
            let lost = tokio::select! {
                result = read(&state, &mut reader) => result.is_err(),
                () = silent(&state) => true,
            };
            if !lost {
                return;
            }
            if state.borrow().refused {
                tokio::select! {
                    () = discard(&mut reader) => return,
                    () = stuck(&state) => {}
                }
            }
            state.send_modify(State::lose);
        };
        let writing = async {
            // This asks the system. Tokio only knows what it has heard from it so far.
            let unread = || view.peek(&mut [0]).is_ok();
            let failed = write(&state, Complete(writer), unread).await.is_err();
            state.send_if_modified(|s| {
                // It has everything up to where the other one broke off.
                let whole = s.finished && s.written == s.received;
                if failed && !whole {
                    s.close();
                }
                failed && !whole
            });
        };
        let ending = async {
            broken.await;
            state.send_modify(|s| s.abort = true);
        };
        let local = async {
            tokio::join!(reading, writing, ending);
            std::future::pending::<()>().await
        };
        tokio::select! {
            result = link(&state, peer, channel_name, stream) => result?,
            () = local => return Err(Error::State),
        }
    }
    let (complete, cut, refused) = {
        let s = state.borrow();
        (
            !s.cut && !s.broken,
            s.cut && !s.closed,
            s.refused && !s.closed,
        )
    };
    // The stream is through, but its socket is still there. The caller counts it,
    // or another device could leave behind as many as it wants.
    if cut {
        arrived(&socket).await;
    } else if refused {
        leave(socket).await;
    }
    complete.then_some(()).ok_or(Error::Cancelled)
}

/// Join a reader and a writer to the peer's half of the same stream. Once
/// `broken` completes, or either of the two fails, the stream ends on both devices
/// and is not taken for complete.
pub async fn run_until<R, W>(
    peer: Peer,
    channel_name: &str,
    stream: u32,
    reader: R,
    writer: W,
    broken: impl Future<Output = ()> + Send,
) -> Result<(), Error>
where
    R: AsyncRead + Send,
    W: AsyncWrite + Send,
{
    let state = Shared::new(State::default());
    tokio::pin!(reader, writer);
    let local = async {
        let write = write(&state, writer, || false);
        let work = async { tokio::try_join!(read(&state, reader), write) };
        let failed = tokio::select! {
            result = work => result.is_err(),
            () = broken => true,
        };
        if failed {
            state.send_modify(|s| s.abort = true);
        }
        std::future::pending::<()>().await
    };
    tokio::select! {
        result = link(&state, peer, channel_name, stream) => result,
        () = local => Err(Error::State),
    }
}

/// Keep a stream going over as many channels as it needs, until it is done.
async fn link(state: &Shared, peer: Peer, channel_name: &str, stream: u32) -> Result<(), Error> {
    let mut since = Instant::now();
    let mut met = false;
    loop {
        state.send_modify(|s| {
            s.synced = false;
            s.resume = true;
            s.reply = false;
        });
        let result = match peer.open_stream(channel_name, stream).await {
            Ok(channel) => {
                let result = carry(state, &channel).await;
                channel.close().await;
                result
            }
            Err(e) => Err(e),
        };
        let (synced, done) = {
            let s = state.borrow();
            (s.synced, s.done())
        };
        match result {
            Ok(()) => return Ok(()),
            Err(_) if done => return Ok(()),
            Err(e @ (Error::Cancelled | Error::Packet | Error::Denied | Error::NoRoute)) => {
                return Err(e);
            }
            Err(e) if !synced && since.elapsed() >= PATIENCE => return Err(e),
            Err(Error::Capacity) if !met && since.elapsed() >= ROOM => {
                return Err(Error::Capacity);
            }
            Err(_) => {}
        }
        if synced {
            since = Instant::now();
            met = true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leynet_host::{LeyNet, MemoryStorage, Result, identity::Identity};

    async fn run(
        peer: Peer,
        stream: u32,
        socket: impl AsyncRead + AsyncWrite + Send,
    ) -> Result<()> {
        let (reader, writer) = tokio::io::split(socket);
        let never = std::future::pending();
        run_until(peer, SHARE, stream, reader, writer, never).await
    }
    async fn node() -> Result<LeyNet> {
        LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("leynet.tunnel.test")
            .storage(MemoryStorage::default())
            .build()
            .await
    }
    async fn pair() -> Result<(LeyNet, LeyNet, Peer, Peer)> {
        let (a, b) = tokio::try_join!(node(), node())?;
        let code = a.invite().await?;
        let (to_b, to_a) = tokio::try_join!(a.accept(), b.pair(code))?;
        Ok((a, b, to_b, to_a))
    }
    fn bytes(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i / 7 + i % 251) as u8 ^ seed).collect()
    }

    /// Both directions stay exact while the network under them restarts.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_survives_path_changes() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let (mut left, inner_left) = tokio::io::duplex(4096);
        let (mut right, inner_right) = tokio::io::duplex(4096);
        let one = tokio::spawn(run(to_b, 7, inner_left));
        let two = tokio::spawn(run(to_a, 7, inner_right));
        let (up, down) = (bytes(24 << 20, 1), bytes(9 << 20, 2));
        let (mut left_read, mut left_write) = tokio::io::split(&mut left);
        let (mut right_read, mut right_write) = tokio::io::split(&mut right);
        let (mut got_up, mut got_down) = (Vec::new(), Vec::new());
        let work = async {
            tokio::try_join!(
                async {
                    left_write.write_all(&up).await?;
                    left_write.shutdown().await
                },
                async {
                    right_write.write_all(&down).await?;
                    right_write.shutdown().await
                },
                right_read.read_to_end(&mut got_up),
                left_read.read_to_end(&mut got_down),
            )
        };
        let mut changes = 0;
        let disturb = async {
            loop {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if changes % 2 == 0 {
                    a.rebind().await?
                } else {
                    b.rebind().await?
                }
                changes += 1;
                if changes == 4 {
                    std::future::pending::<()>().await;
                }
            }
            #[allow(unreachable_code)]
            Ok::<_, Error>(())
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::select! {
                result = work => result.map(drop).map_err(Error::from),
                result = disturb => result,
            }
        })
        .await
        .map_err(|_| Error::Expired)??;
        assert!(changes >= 2, "{changes}");
        assert!(got_up == up && got_down == down);
        for task in [one, two] {
            task.await.map_err(|_| Error::State)??;
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// A reader that stops never blocks the other direction, and a dropped
    /// socket ends the connection on both sides.
    #[tokio::test(flavor = "multi_thread")]
    async fn directions_are_independent_and_failures_propagate() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let (mut left, inner_left) = tokio::io::duplex(4096);
        let (mut right, inner_right) = tokio::io::duplex(4096);
        let one = tokio::spawn(run(to_b, 9, inner_left));
        let two = tokio::spawn(run(to_a, 9, inner_right));
        let up = bytes(5 << 20, 3);
        let (mut right_read, mut right_write) = tokio::io::split(&mut right);
        let mut got = vec![0; up.len()];
        let result = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::select! {
                // Nobody reads this side, so it fills every buffer and stops.
                r = async { loop { right_write.write_all(&[0; 65536]).await? } } => r,
                r = async {
                    tokio::try_join!(left.write_all(&up), right_read.read_exact(&mut got))?;
                    Ok::<_, std::io::Error>(())
                } => r,
            }
        })
        .await
        .map_err(|_| Error::Expired)?;
        result?;
        assert!(got == up);
        drop(left);
        for task in [one, two] {
            let ended = tokio::time::timeout(Duration::from_secs(10), task).await;
            assert!(matches!(ended, Ok(Ok(Err(Error::Cancelled)))), "{ended:?}");
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// A connection that finds no free channel fails soon instead of hanging.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stream_without_a_channel_gives_up() -> Result<()> {
        let (a, b, to_b, _) = pair().await?;
        let mut waiting = tokio::task::JoinSet::new();
        for n in 0..a.resource_budget().channels_per_peer as u32 {
            let (to_b, (program, inner)) = (to_b.clone(), tokio::io::duplex(64));
            waiting.spawn(async move {
                let _program = program;
                run(to_b, 2 * n + 1, inner).await
            });
        }
        let full = async {
            let channels = |r: &leynet_host::ResourceUse| {
                r.saturated && matches!(r.resource, leynet_host::ResourceKind::PeerChannels)
            };
            while !a.resources().await?.iter().any(channels) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok::<_, Error>(())
        };
        tokio::time::timeout(Duration::from_secs(20), full)
            .await
            .map_err(|_| Error::Expired)??;
        let (_program, inner) = tokio::io::duplex(64);
        let started = Instant::now();
        let result = run(to_b, 10_001, inner).await;
        assert!(matches!(result, Err(Error::Capacity)), "{result:?}");
        assert!(started.elapsed() < PATIENCE);
        drop(waiting);
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// A program that is connected to a stream, and the end that carries it.
    async fn program() -> std::io::Result<(TcpStream, TcpStream)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (program, inner) = tokio::try_join!(TcpStream::connect(address), listener.accept())?;
        Ok((program, inner.0))
    }

    /// Programs on both devices can tell a stream that broke off from one that
    /// has ended, also if a program is slow to read the end.
    #[tokio::test(flavor = "multi_thread")]
    async fn programs_hear_whether_a_connection_was_complete() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let limit = Duration::from_secs(60);
        for (stream, breaks) in [(11, false), (13, true)] {
            let ((mut left, inner_left), (mut right, inner_right)) =
                tokio::try_join!(program(), program())?;
            let (tell, told) = tokio::sync::oneshot::channel::<()>();
            // It is only over if somebody says so, and not once nobody can any more.
            let broken = async {
                if told.await.is_err() {
                    std::future::pending().await
                }
            };
            let (to_a, to_b) = (to_a.clone(), to_b.clone());
            let one = tokio::spawn(async move {
                run_tcp(to_b, SHARE, stream, inner_left, b"head ", broken).await
            });
            let two = tokio::spawn(async move {
                let never = std::future::pending();
                run_tcp(to_a, SHARE, stream, inner_right, &[], never).await
            });
            // Less than the window, so that all of it is under way at once.
            let data = bytes(1 << 20, 5);
            let ends = tokio::time::timeout(limit, async {
                left.write_all(b"and more").await?;
                let mut got = [0; 13];
                right.read_exact(&mut got).await?;
                assert_eq!(&got, b"head and more");
                right.write_all(&data).await?;
                let mut first = [0; 1000];
                left.read_exact(&mut first).await?;
                if breaks {
                    let _ = tell.send(());
                } else {
                    left.shutdown().await?;
                    right.shutdown().await?;
                }
                let (mut at_left, mut at_right) = (first.to_vec(), Vec::new());
                let left = left.read_to_end(&mut at_left).await;
                let right = right.read_to_end(&mut at_right).await;
                if !breaks {
                    assert!(at_left == data && at_right.is_empty());
                }
                Ok::<_, std::io::Error>((left, right))
            })
            .await
            .map_err(|_| Error::Expired)??;
            let errors = [ends.0, ends.1].map(|end| end.err().map(|e| e.kind()));
            let expected = breaks.then_some(std::io::ErrorKind::ConnectionReset);
            assert_eq!(errors, [expected; 2]);
            for task in [one, two] {
                let result = task.await.map_err(|_| Error::State)?;
                assert_eq!(result.is_err(), breaks, "{result:?}");
            }
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// A service closes its connection while the client is still sending. Its answer
    /// arrives all the same, and then the end that it really had.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_arrives_although_nobody_takes_the_rest() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        // More than the systems on the way take, and less than the two ends. A small
        // one is through long before the client looks at it.
        for (stream, size, breaks) in [
            (11, 3 << 20, false),
            // What a service still has itself when it breaks off is lost.
            (13, WINDOW - CHUNK, true),
            (15, 100_000, false),
            (17, 100_000, true),
        ] {
            let ((mut left, inner_left), (mut right, inner_right)) =
                tokio::try_join!(program(), program())?;
            let never = std::future::pending;
            let one = tokio::spawn({
                let peer = to_b.clone();
                async move { run_tcp(peer, SHARE, stream, inner_left, &[], never()).await }
            });
            let two = tokio::spawn({
                let peer = to_a.clone();
                async move { run_tcp(peer, SHARE, stream, inner_right, &[], never()).await }
            });
            let data = bytes(size, 6);
            let work = async {
                left.write_all(b"a question").await?;
                right.read_exact(&mut [0; 10]).await?;
                right.write_all(&data).await?;
                left.peek(&mut [0]).await?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                if breaks {
                    // A reset takes away what its own system still has.
                    arrived(&right).await;
                    right.set_zero_linger()?;
                }
                drop(right);
                // It hears of that only now. Until then it can send more, unless its
                // own connection is broken as well.
                // Linux says only once that it is, and that can be here.
                let mut heard = None;
                for _ in 0..20 {
                    let sent = left.write_all(&[7; 20_000]).await;
                    assert!(sent.is_ok() || breaks, "{sent:?}");
                    heard = heard.or(sent.err().map(|e| e.kind()));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                // It is so slow that its system never has everything at once.
                let (mut got, mut piece) = (Vec::<u8>::new(), vec![0; 2 * CHUNK]);
                let end = loop {
                    match left.read(&mut piece).await {
                        Ok(0) => break heard.map_or(Ok(()), Err),
                        Ok(n) => got.extend(&piece[..n]),
                        Err(e) => break Err(e.kind()),
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                };
                Ok::<_, io::Error>((got, end))
            };
            let (got, end) = tokio::time::timeout(Duration::from_secs(60), work)
                .await
                .map_err(|_| Error::Expired)??;
            // Windows throws away what a program has not read when its connection breaks.
            let whole = match cfg!(windows) && breaks {
                true => data.starts_with(&got),
                false => got == data,
            };
            assert!(whole, "{} of {size} bytes, then {end:?}", got.len());
            let reset = Err(ErrorKind::ConnectionReset);
            assert_eq!(end, if breaks { reset } else { Ok(()) });
            for task in [one, two] {
                let result = tokio::time::timeout(Duration::from_secs(60), task).await;
                let result = result.map_err(|_| Error::Expired)?;
                assert_eq!(result.map_err(|_| Error::State)?.is_err(), breaks);
            }
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// The service breaks off while nobody reads its answer. This end has no room for more
    /// of that then, and only notices because it still has something for the service.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_break_is_no_end_whoever_hears_of_it_first() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let ((mut left, inner_left), (mut right, inner_right)) =
            tokio::try_join!(program(), program())?;
        let never = std::future::pending;
        let one =
            tokio::spawn(async move { run_tcp(to_b, SHARE, 21, inner_left, &[], never()).await });
        let two =
            tokio::spawn(async move { run_tcp(to_a, SHARE, 21, inner_right, &[], never()).await });
        let work = async {
            left.write_all(b"a").await?;
            right.read_exact(&mut [0]).await?;
            // As much as the systems and both ends take.
            let answer = [1; CHUNK];
            let fill = async { while right.write_all(&answer).await.is_ok() {} };
            let _ = tokio::time::timeout(Duration::from_secs(2), fill).await;
            right.set_zero_linger()?;
            drop(right);
            let mut heard = false;
            for _ in 0..20 {
                heard |= left.write_all(&[2; 100]).await.is_err();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut piece = vec![0; CHUNK];
            let end = loop {
                match left.read(&mut piece).await {
                    Ok(0) => break heard,
                    Ok(_) => {}
                    Err(_) => break true,
                }
            };
            Ok::<_, io::Error>(end)
        };
        let heard = tokio::time::timeout(Duration::from_secs(60), work).await;
        assert!(heard.map_err(|_| Error::Expired)??, "it looks complete");
        for task in [one, two] {
            let ended = tokio::time::timeout(Duration::from_secs(60), task).await;
            let ended = ended.map_err(|_| Error::Expired)?;
            assert!(ended.map_err(|_| Error::State)?.is_err());
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// Whoever limits how many connections there are counts one until it returns. So
    /// nothing may be left of it then, although the program here stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_that_counts_no_more_is_closed() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let ((mut left, inner_left), (mut right, inner_right)) =
            tokio::try_join!(program(), program())?;
        let never = std::future::pending;
        let one =
            tokio::spawn(async move { run_tcp(to_b, SHARE, 19, inner_left, &[], never()).await });
        let two =
            tokio::spawn(async move { run_tcp(to_a, SHARE, 19, inner_right, &[], never()).await });
        let work = async {
            left.write_all(b"a").await?;
            right.read_exact(&mut [0]).await?;
            right.write_all(b"an answer").await?;
            drop(right);
            // It does not listen to the end of its answer and goes on for a while.
            for _ in 0..20 {
                left.write_all(&[7; 2_000]).await?;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let ended = one.await.map_err(io::Error::other)?;
            assert!(ended.is_ok(), "{ended:?}");
            let hears_so = async { while left.write_all(&[7]).await.is_ok() {} };
            let heard = tokio::time::timeout(LEAVE / 2, hears_so).await;
            assert!(heard.is_ok(), "the connection was still open");
            two.await.map_err(io::Error::other)
        };
        let ended = tokio::time::timeout(Duration::from_secs(60), work).await;
        assert!(ended.map_err(|_| Error::Expired)??.is_ok());
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    /// A program that sends before it reads hears the reset even when its receive
    /// buffer is full.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_program_that_does_not_read_hears_that_nobody_listens() -> Result<()> {
        let (a, b, to_b, to_a) = pair().await?;
        let listener = tokio::net::TcpSocket::new_v4()?;
        listener.set_send_buffer_size(CHUNK as u32)?;
        listener.bind(([127, 0, 0, 1], 0).into())?;
        let listener = listener.listen(1)?;
        let client = tokio::net::TcpSocket::new_v4()?;
        client.set_recv_buffer_size(CHUNK as u32)?;
        let (mut left, (inner_left, _), (mut right, inner_right)) = tokio::try_join!(
            client.connect(listener.local_addr()?),
            listener.accept(),
            program(),
        )?;
        let never = std::future::pending;
        let one =
            tokio::spawn(async move { run_tcp(to_b, SHARE, 11, inner_left, &[], never()).await });
        let two =
            tokio::spawn(async move { run_tcp(to_a, SHARE, 11, inner_right, &[], never()).await });
        let work = async {
            left.write_all(b"a").await?;
            right.read_exact(&mut [0]).await?;
            // The client socket fills long before the service's LeyNet window.
            // This lets the service tunnel read the reset without waiting for the client.
            right.write_all(&vec![1; WINDOW - CHUNK]).await?;
            assert_eq!(left.peek(&mut [0]).await?, 1);
            arrived(&right).await;
            right.set_zero_linger()?;
            drop(right);
            loop {
                if let Err(error) = left.write_all(&[2; CHUNK]).await {
                    return Ok::<_, io::Error>(error.kind());
                }
            }
        };
        let heard = tokio::time::timeout(Duration::from_secs(60), work)
            .await
            .map_err(|_| Error::Expired)??;
        assert!(
            matches!(heard, ErrorKind::ConnectionReset | ErrorKind::BrokenPipe)
                || (cfg!(windows) && heard == ErrorKind::ConnectionAborted),
            "client write ended with {heard:?}"
        );
        for task in [one, two] {
            let ended = tokio::time::timeout(Duration::from_secs(60), task).await;
            assert!(matches!(ended, Ok(Ok(Err(Error::Cancelled)))), "{ended:?}");
        }
        tokio::try_join!(a.shutdown(), b.shutdown())?;
        Ok(())
    }

    #[tokio::test]
    async fn only_a_program_that_says_nothing_is_given_up() {
        let state = Shared::new(State::default());
        let limit = 5 * SILENCE / 2;
        let quiet = tokio::time::timeout(limit, silent(&state)).await;
        assert!(quiet.is_err(), "it still takes something");
        state.send_modify(State::close);
        let speaks = async {
            loop {
                tokio::time::sleep(SILENCE / 4).await;
                state.send_modify(|s| s.out.push_back(1));
            }
        };
        tokio::select! {
            quiet = tokio::time::timeout(limit, silent(&state)) => assert!(quiet.is_err()),
            () = speaks => {}
        }
        // It may also have to wait for a slow reader at the other end.
        state.send_modify(|s| s.out.extend(vec![0; WINDOW]));
        assert!(tokio::time::timeout(limit, silent(&state)).await.is_err());
        state.send_modify(|s| s.out.clear());
        assert!(tokio::time::timeout(limit, silent(&state)).await.is_ok());
    }

    /// The same as below, with programs that stop taking anything or break off at
    /// any time. What the others have sent until then arrives, and everybody hears
    /// how it ended.
    #[test]
    fn any_interleaving_with_failures_loses_nothing_that_can_arrive() {
        let mut kinds = [0; 4];
        for seed in 1..600u64 {
            let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut roll = |n: u64| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                (random >> 8) % n
            };
            let sources = [0, 1].map(|side| bytes(roll(5 * CHUNK as u64) as usize, side));
            // When each program stops taking anything, and when it breaks off.
            let events = [(); 2].map(|()| [(); 2].map(|()| roll(1500)));
            let mut ends = [State::default(), State::default()];
            let mut wires = [VecDeque::new(), VecDeque::new()];
            let mut taken = [0, 0];
            let mut sunk = [Vec::new(), Vec::new()];
            for s in &mut ends {
                s.resume = true;
            }
            let mut steps = 0;
            while !ends.iter().all(State::done) || wires.iter().any(|w| !w.is_empty()) {
                steps += 1;
                assert!(steps < 200_000, "stuck with seed {seed}");
                for (s, [stops, breaks]) in ends.iter_mut().zip(events) {
                    match steps {
                        n if n == stops => s.close(),
                        n if n == breaks && !s.ended => s.lose(),
                        _ => {}
                    }
                }
                let side = roll(2) as usize;
                let s = &mut ends[side];
                match roll(if steps < 4000 { 40 } else { 39 }) {
                    0..10 => {
                        let left = &sources[side][taken[side]..];
                        let n = left.len().min(1 + roll(9000) as usize);
                        if !s.ended && !s.refused {
                            s.out.extend(&left[..n]);
                            taken[side] += n;
                            s.ended = n == 0;
                        }
                    }
                    10..20 => {
                        if let Step::Send(message, _) = s.step() {
                            wires[1 - side].push_back(message);
                        }
                    }
                    20..30 => {
                        if let Some(message) = wires[side].pop_front() {
                            assert!(s.accept(&message).is_ok(), "seed {seed}");
                        }
                    }
                    30..39 if s.closed => {}
                    30..39 => {
                        let n = s.inbox.len().min(1 + roll(9000) as usize);
                        sunk[side].extend(s.inbox.drain(..n));
                        s.written += n as u64;
                        if n == 0 && s.finished && s.written < s.received {
                            s.written += 1;
                        }
                    }
                    _ => {
                        for (s, wire) in ends.iter_mut().zip(&mut wires) {
                            wire.clear();
                            s.synced = false;
                            s.resume = true;
                            s.reply = false;
                        }
                    }
                }
            }
            for side in [0, 1] {
                let (here, there) = (&ends[side], &ends[1 - side]);
                let sent = &sources[1 - side][..taken[1 - side]];
                assert!(sent.starts_with(&sunk[side]), "seed {seed}");
                if here.closed {
                    // It had everything already, or the other one knows.
                    assert!(there.refused || sunk[side] == sent, "seed {seed}");
                    kinds[0] += 1;
                    continue;
                }
                assert!(sunk[side] == sent && here.finished, "seed {seed}");
                assert_eq!(here.cut, there.broken, "seed {seed}");
                assert!(here.cut || sent == sources[1 - side], "seed {seed}");
                kinds[1 + usize::from(here.cut)] += 1;
                kinds[3] += usize::from(here.refused);
            }
        }
        assert!(kinds.iter().all(|n| *n > 50), "{kinds:?}");
    }

    /// Two ends over links that keep dropping what is in flight, with every
    /// step chosen at random. Nothing may be lost, repeated or overrun.
    #[test]
    fn any_interleaving_delivers_exactly_once() {
        for seed in 1..400u64 {
            let mut random = seed;
            let mut roll = |n: u64| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random % n
            };
            let sources: [Vec<u8>; 2] = [0, 1].map(|side| {
                let n = roll(3 * CHUNK as u64) as usize;
                bytes(n, side)
            });
            let mut ends = [State::default(), State::default()];
            let mut wires = [VecDeque::new(), VecDeque::new()];
            let mut taken = [0, 0];
            let mut sunk = [Vec::new(), Vec::new()];
            for s in &mut ends {
                s.resume = true;
            }
            let mut steps = 0;
            while !ends.iter().all(State::done) || wires.iter().any(|w| !w.is_empty()) {
                steps += 1;
                assert!(steps < 200_000, "stuck with seed {seed}");
                let side = roll(2) as usize;
                let s = &mut ends[side];
                match roll(if steps < 2000 { 40 } else { 39 }) {
                    0..10 => {
                        let left = &sources[side][taken[side]..];
                        let n = left.len().min(1 + roll(9000) as usize);
                        if !s.ended {
                            s.out.extend(&left[..n]);
                            taken[side] += n;
                            s.ended = n == 0;
                        }
                    }
                    10..20 => {
                        if let Step::Send(message, _) = s.step() {
                            wires[1 - side].push_back(message);
                        }
                    }
                    20..30 => {
                        if let Some(message) = wires[side].pop_front() {
                            assert!(s.accept(&message).is_ok(), "seed {seed}");
                        }
                    }
                    30..39 => {
                        let n = s.inbox.len().min(1 + roll(9000) as usize);
                        sunk[side].extend(s.inbox.drain(..n));
                        s.written += n as u64;
                        if n == 0 && s.finished && s.written < s.received {
                            s.written += 1;
                        }
                    }
                    _ => {
                        for (s, wire) in ends.iter_mut().zip(&mut wires) {
                            wire.clear();
                            s.synced = false;
                            s.resume = true;
                            s.reply = false;
                        }
                    }
                }
            }
            assert!(
                sunk[0] == sources[1] && sunk[1] == sources[0],
                "seed {seed}"
            );
        }
    }

    #[test]
    fn invalid_offsets_are_refused() {
        let mut s = State::default();
        for bad in [
            &[][..],
            &[RESUME],
            &frame(9, 0, &[]),
            &frame(RESUME, 1, &[]),
            &frame(WRITTEN, 1, &[]),
            &frame(WRITTEN, 0, &[1]),
            &frame(BROKEN, 0, &[1]),
            &frame(STOP, 0, &[1]),
        ] {
            assert!(s.accept(bad).is_err(), "{bad:?}");
        }
        // A gap asks for a resend and an overlap is trimmed.
        assert!(s.accept(&frame(DATA, 5, b"later")).is_ok() && s.resume);
        assert!(s.accept(&frame(DATA, 0, b"abcd")).is_ok());
        assert!(s.accept(&frame(DATA, 2, b"cdef")).is_ok());
        assert_eq!(s.inbox.make_contiguous(), b"abcdef");
        let mut full = State::default();
        let mut offset = 0;
        while full.accept(&frame(DATA, offset, &[0; CHUNK])).is_ok() {
            offset += CHUNK as u64;
        }
        assert!(offset <= (WINDOW + CHUNK) as u64);
    }
}
