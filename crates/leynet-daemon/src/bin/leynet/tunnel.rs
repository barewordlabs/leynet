//! One TCP connection over one stream. Bytes carry offsets, so a changed
//! network path resends what was lost instead of breaking the connection.
//!
//! Each side may have [`WINDOW`] bytes that the other has not yet written to
//! its socket, so neither side ever blocks on a slow reader.

use std::collections::VecDeque;
use std::time::Duration;

use leynet_host::{Error, MessageChannel, Peer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

const NAME: &str = "leynet.share";
const WINDOW: usize = 2 << 20;
const CHUNK: usize = 32 << 10;
/// Give up on a peer that stays unreachable this long.
const PATIENCE: Duration = Duration::from_secs(30);
/// Time for a last message to arrive.
const FAREWELL: Duration = Duration::from_secs(2);

const RESUME: u8 = 1; // offset received so far, please answer with yours
const RESUMED: u8 = 2; // offset received so far
const DATA: u8 = 3; // offset, then bytes. Empty data ends the stream.
const WRITTEN: u8 = 4; // offset written to the socket
const ABORT: u8 = 5;

/// Offsets count bytes. The end of a stream counts as one more.
#[derive(Default)]
struct State {
    // Outgoing: bytes from `base` that the peer may still need.
    out: VecDeque<u8>,
    base: u64,
    next: u64,
    credit: u64,
    ended: bool,
    synced: bool,
    // Incoming: bytes that still have to reach the socket.
    inbox: VecDeque<u8>,
    received: u64,
    finished: bool,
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
        self.ended
            && self.credit == self.total()
            && self.finished
            && self.written == self.received
            && self.reported == self.written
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
        let news = self.written - self.reported;
        if news >= WINDOW as u64 / 8 || news > 0 && self.inbox.is_empty() {
            self.reported = self.written;
            // The peer may leave after the last report, so make sure of it.
            let last = self.finished && self.written == self.received;
            return Step::Send(frame(WRITTEN, self.written, &[]), last);
        }
        if !self.synced || self.next >= self.total().min(self.credit + WINDOW as u64 + 1) {
            return Step::Wait;
        }
        let skip = (self.next - self.base) as usize;
        let data: Vec<u8> = self.out.iter().skip(skip).take(CHUNK).copied().collect();
        let message = frame(DATA, self.next, &data);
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
        match head[0] {
            RESUME | RESUMED => {
                if offset < self.base || offset > self.total() || !data.is_empty() {
                    return Err(Error::Packet);
                }
                self.release(offset);
                self.next = offset;
                self.synced = true;
                self.reply |= head[0] == RESUME;
                // A report may have been lost with the old path.
                self.reported = self.reported.min(self.written.saturating_sub(1));
            }
            WRITTEN => {
                if offset > self.total() || !data.is_empty() {
                    return Err(Error::Packet);
                }
                self.credit = self.credit.max(offset);
                self.release(offset);
                // Frames sent before a rewind may already have arrived.
                self.next = self.next.max(offset);
            }
            DATA if offset > self.received => self.resume = true,
            DATA if self.finished => {}
            DATA if data.is_empty() => {
                if offset == self.received {
                    self.finished = true;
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

/// Socket to buffer.
async fn read(state: &Shared, mut socket: impl AsyncRead + Unpin) -> std::io::Result<()> {
    let mut buf = vec![0; CHUNK];
    loop {
        until(state, |s| s.out.len() + CHUNK <= WINDOW).await;
        let n = socket.read(&mut buf).await?;
        state.send_modify(|s| {
            s.out.extend(&buf[..n]);
            s.ended = n == 0;
        });
        if n == 0 {
            return Ok(());
        }
    }
}
/// Buffer to socket.
async fn write(state: &Shared, mut socket: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(CHUNK);
    loop {
        until(state, |s| !s.inbox.is_empty() || s.finished).await;
        buf.clear();
        state.send_if_modified(|s| {
            let n = s.inbox.len().min(CHUNK);
            buf.extend(s.inbox.drain(..n));
            false
        });
        if buf.is_empty() {
            socket.shutdown().await?;
            state.send_modify(|s| s.written += 1);
            return Ok(());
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

/// Join a local connection to the peer's half of the same stream.
pub async fn run<S>(peer: Peer, stream: u32, socket: S) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send,
{
    let (reader, writer) = tokio::io::split(socket);
    run_io(peer, NAME, stream, reader, writer).await
}

/// Join arbitrary async reader and writer halves to the peer's half of one
/// offset-resumable stream under `channel_name`.
pub async fn run_io<R, W>(
    peer: Peer,
    channel_name: &str,
    stream: u32,
    reader: R,
    writer: W,
) -> Result<(), Error>
where
    R: AsyncRead + Send,
    W: AsyncWrite + Send,
{
    let never = std::future::pending();
    run_until(peer, channel_name, stream, reader, writer, never).await
}

/// Like [`run_io`]. Once `broken` completes, the stream ends on both devices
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
        let work = async { tokio::try_join!(read(&state, reader), write(&state, writer)) };
        let failed = tokio::select! {
            result = work => result.is_err(),
            () = broken => true,
        };
        if failed {
            state.send_modify(|s| s.abort = true);
        }
        std::future::pending::<()>().await
    };
    let link = async {
        let mut since = Instant::now();
        loop {
            state.send_modify(|s| {
                s.synced = false;
                s.resume = true;
                s.reply = false;
            });
            let result = match peer.open_stream(channel_name, stream).await {
                Ok(channel) => {
                    let result = carry(&state, &channel).await;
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
                Err(_) => {}
            }
            if synced {
                since = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        result = link => result,
        () = local => Err(Error::State),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leynet_host::{LeyNet, MemoryStorage, Result, identity::Identity};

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
