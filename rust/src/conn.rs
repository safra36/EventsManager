use crate::noise::Sealer;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;

// Caps how much is coalesced before writing, so a producer that never lets the queue drain still gets flushed
const MAX_BATCH: usize = 1 << 20;

// An empty message asks the writer to flush what is queued ahead of it and then close the stream
// Equivalent of Node's cork-per-tick: everything queued while the previous write was in flight goes out as one write,
// and in Noise mode that whole batch is sealed into as few records as possible
pub async fn writer<W, T>(
    mut w: W,
    mut rx: UnboundedReceiver<T>,
    queued: Option<Arc<AtomicUsize>>,
    kill: impl Future<Output = ()>,
    mut seal: Option<Sealer>,
) where
    W: AsyncWrite + Unpin,
    T: std::ops::Deref<Target: AsRef<[u8]>>,
{
    tokio::pin!(kill);
    let mut buf = Vec::with_capacity(64 << 10);
    loop {
        // Biased so a killed peer never gets another write, even when frames are already queued
        let first = tokio::select! {
            biased;
            _ = &mut kill => return,
            m = rx.recv() => match m { Some(m) => m, None => break },
        };
        let mut end = (*first).as_ref().is_empty();
        buf.extend_from_slice((*first).as_ref());
        while !end && buf.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(m) => {
                    end = (*m).as_ref().is_empty();
                    buf.extend_from_slice((*m).as_ref());
                }
                Err(_) => break,
            }
        }
        let bytes = match &mut seal {
            Some(s) => match s.seal(&buf) {
                Ok(b) => b,
                Err(_) => return,
            },
            None => &buf[..],
        };
        let done = tokio::select! {
            r = w.write_all(bytes) => r.is_ok(),
            _ = &mut kill => return,
        };
        if !done {
            return;
        }
        if end {
            break;
        }
        if let Some(q) = &queued {
            q.fetch_sub(buf.len(), Ordering::Relaxed);
        }
        buf.clear();
        if buf.capacity() > 4 * MAX_BATCH {
            buf.shrink_to(64 << 10);
        }
    }
    let _ = w.shutdown().await;
}

// Small default socket buffers split each batched write into many partial writes, each costing a
// readiness wake-up on both ends; bigger buffers let a whole batch move in one go
const SOCKET_BUFFER: u32 = 4 << 20;

fn tuned(addr: std::net::SocketAddr) -> std::io::Result<TcpSocket> {
    let s = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    s.set_send_buffer_size(SOCKET_BUFFER)?;
    s.set_recv_buffer_size(SOCKET_BUFFER)?;
    Ok(s)
}

pub async fn connect(addr: &str) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address");
    for a in tokio::net::lookup_host(addr).await? {
        match tuned(a)?.connect(a).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

// Accepted sockets inherit the listening socket's buffer sizes
pub async fn bind(addr: &str) -> std::io::Result<TcpListener> {
    let a = tokio::net::lookup_host(addr).await?.next().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))?;
    let s = tuned(a)?;
    s.bind(a)?;
    s.listen(1024)
}
