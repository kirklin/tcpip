//! Driving a port: a loop that moves frames from a device into the stack, packets from the
//! stack to the device, and lets the stack's timers run out on time.

use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::task::{Context, Poll};

use crate::port::{Port, Transmit};
use crate::stack::Clock;
use crate::time::Instant;

/// The reading end of a device, as [`drive`] uses it.
pub trait Read {
    /// Waits for frames, and hands every frame that is ready to `port` in one batch, at the
    /// moment `clock` reads when they have arrived.
    fn poll_read(&mut self, cx: &mut Context<'_>, port: &Port, clock: &Clock) -> Poll<io::Result<()>>;
}

/// The writing end of a device, as [`drive`] uses it.
pub trait Write {
    /// Ready once the device takes packets without waiting.
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Hands the device a batch of packets. Called after [`Write::poll_writable`] was ready.
    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()>;
}

/// How many batches of frames are read before the timers and the output have their turn.
const READS: usize = 8;

/// Drives `port` with the two ends of a device until the device fails: frames the device
/// has read go into the stack, packets the stack has for the port go to the device, and the
/// stack is advanced whenever one of its timers runs out.
///
/// The stack has to have been built with a [`Clock`]; the calls of this loop and those of
/// the application's sockets read the time from it. One task drives one port. With several
/// ports, each task advances the stack; whichever comes first does the work.
pub async fn drive<R: Read, W: Write>(port: Port, mut reader: R, mut writer: W) -> io::Result<()> {
    let stack = port.stack().clone();
    let Some(clock) = stack.clock() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a stack that is driven needs a clock: see Builder::clock"));
    };
    let mut sleep = pin!(tokio::time::sleep(std::time::Duration::ZERO));
    let mut armed: Option<Instant> = None;
    poll_fn(|cx| {
        loop {
            // Frames from the device.
            let mut read = 0;
            while read < READS {
                match reader.poll_read(cx, &port, &clock) {
                    Poll::Ready(Ok(())) => read += 1,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => break,
                }
            }
            // Timers that have run out.
            let now = clock.now();
            if stack.next_timer().is_some_and(|timer| timer <= now) {
                stack.advance(now);
            }
            // Packets for the device. While the device takes none, they stay in the queue of
            // the port, where every connection has its allowance and no more.
            let mut wrote = false;
            if port.waiting() > 0 {
                match writer.poll_writable(cx) {
                    Poll::Ready(Ok(())) => {
                        let mut failed = None;
                        port.output(clock.now(), &mut |packets| {
                            if failed.is_none() {
                                failed = writer.write(packets).err();
                            }
                        });
                        if let Some(error) = failed {
                            return Poll::Ready(Err(error));
                        }
                        wrote = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
            if read == READS || wrote {
                // There may be more of either: go round again before waiting.
                continue;
            }
            // Nothing to do now. Three things end the wait: a frame, for which the reader
            // has taken the waker; a packet for the device; a timer.
            if port.poll_output(cx).is_ready() && writer.poll_writable(cx).is_ready() {
                continue;
            }
            // A call of the application may set a timer that is due before the one this task
            // sleeps for: it is woken then, and looks again.
            stack.watch_timer(cx.waker());
            match stack.next_timer() {
                Some(timer) => {
                    if armed != Some(timer) {
                        let ahead = timer.since(clock.now());
                        sleep.as_mut().reset(tokio::time::Instant::now() + ahead);
                        armed = Some(timer);
                    }
                    if sleep.as_mut().poll(cx).is_ready() {
                        armed = None;
                        continue;
                    }
                }
                None => armed = None,
            }
            return Poll::Pending;
        }
    })
    .await
}
