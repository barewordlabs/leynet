//! A connection that can be read to its end, even once writing has failed.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A WebSocket answers pings while it reads. When it cannot write such an answer
/// any more, it gives up at once, and what had arrived before is lost. That is
/// often the goodbye of a device that said it and left. So after the first write
/// that fails, this drops what is written, and only reading ends the connection.
pub(crate) struct Stream {
    io: Box<dyn Io>,
    broken: bool,
}

impl Stream {
    pub(crate) fn new(io: impl Io + 'static) -> Self {
        Self {
            io: Box::new(io),
            broken: false,
        }
    }

    /// Whether something that was written is lost.
    pub(crate) fn broken(&self) -> bool {
        self.broken
    }

    /// Write no more, as after a failure.
    pub(crate) fn give_up(&mut self) {
        self.broken = true;
    }

    /// Reports success with this value instead of a failure.
    fn settle<T>(&mut self, result: Poll<io::Result<T>>, value: T) -> Poll<io::Result<T>> {
        if matches!(result, Poll::Ready(Err(_))) {
            self.broken = true;
            return Poll::Ready(Ok(value));
        }
        result
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken {
            return Poll::Ready(Ok(buf.len()));
        }
        let result = match Pin::new(&mut self.io).poll_write(cx, buf) {
            Poll::Ready(Ok(0)) if !buf.is_empty() => {
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            result => result,
        };
        self.settle(result, buf.len())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.broken {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.io).poll_flush(cx);
        self.settle(result, ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.broken {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        self.settle(result, ())
    }
}
