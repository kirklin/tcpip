//! Streams as tokio's `AsyncRead` and `AsyncWrite`, whole or split into two halves.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::tcp::TcpStream;
use crate::error::Error;

/// How many bytes one write copies at most.
const WRITE: usize = 64 << 10;

fn read(stream: &TcpStream, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    let mut read = false;
    while buf.remaining() > 0 {
        // The first piece is waited for; whatever else is there is taken along.
        match stream.receive((!read).then(|| cx.waker()), buf.remaining()) {
            // The piece is copied here, with no lock of the stack held.
            Ok(Some(Some(piece))) => {
                buf.put_slice(&piece);
                read = true;
            }
            // The peer has finished: a read that fills nothing says so.
            Ok(Some(None)) => break,
            Ok(None) if read => break,
            Ok(None) => return Poll::Pending,
            Err(_) if read => break,
            Err(error) => return Poll::Ready(Err(error.into())),
        }
    }
    Poll::Ready(Ok(()))
}

fn write(stream: &TcpStream, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    loop {
        let room = match stream.send_room(Some(cx.waker())) {
            Ok(0) => return Poll::Pending,
            Ok(room) => room,
            Err(error) => return Poll::Ready(Err(error.into())),
        };
        // Copied into blocks of the pool with no lock of the stack held.
        let len = buf.len().min(WRITE).min(usize::try_from(room).unwrap_or(usize::MAX));
        let chunks = stream.stack().pool().copy(&buf[..len]);
        match stream.push(chunks) {
            // Another writer has taken the room in the meantime.
            Ok(0) => continue,
            Ok(taken) => return Poll::Ready(Ok(taken)),
            Err(error) => return Poll::Ready(Err(error.into())),
        }
    }
}

fn shutdown(stream: &TcpStream) -> Poll<io::Result<()>> {
    match stream.try_shutdown() {
        // A connection that is gone has nothing left to finish.
        Ok(()) | Err(Error::Closed) => Poll::Ready(Ok(())),
        Err(error) => Poll::Ready(Err(error.into())),
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        read(&self, cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        write(&self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        shutdown(&self)
    }
}

/// The reading half of a stream that was split.
#[derive(Debug)]
pub struct ReadHalf(Arc<TcpStream>);

/// The writing half of a stream that was split. Dropping it finishes sending, as
/// [`TcpStream::shutdown`] does.
#[derive(Debug)]
pub struct WriteHalf(Arc<TcpStream>);

impl TcpStream {
    /// Splits the stream into a half that reads and a half that writes, to be used by two
    /// tasks. The connection closes when both are dropped.
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        let stream = Arc::new(self);
        (ReadHalf(stream.clone()), WriteHalf(stream))
    }
}

impl ReadHalf {
    /// The stream both halves belong to.
    pub fn stream(&self) -> &TcpStream {
        &self.0
    }
}

impl WriteHalf {
    /// The stream both halves belong to.
    pub fn stream(&self) -> &TcpStream {
        &self.0
    }
}

impl Drop for WriteHalf {
    fn drop(&mut self) {
        let _ = self.0.try_shutdown();
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        read(&self.0, cx, buf)
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        write(&self.0, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        shutdown(&self.0)
    }
}
