use crate::conn::writer;
use super::{dispatch, Error, Inner};
use crate::frame::{encode, DRAIN, SUB};
use crate::noise::{dial, TIMEOUT};
use crate::rand::unit;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::collections::HashMap;
use tokio::sync::{mpsc, oneshot};

type Tx = mpsc::UnboundedSender<Vec<u8>>;

type Reply = oneshot::Sender<Result<Vec<u8>, Error>>;

// Socket and pending calls share one lock so a call can never register after a disconnect already failed everything.
// Each connection has a generation; pending calls remember theirs so a closing connection fails only its own calls.
#[derive(Default)]
pub(super) struct Link {
    pub sock: Option<Tx>,
    pub gen: u64,
    pub addr: String,
    pub pending: HashMap<u32, (Reply, u64)>,
    // Connections being drained after a redirect stay writable until the broker closes them
    pub old: HashMap<u64, Tx>,
    pub moving: bool,
}

impl Inner {
    pub(super) fn disconnected(self: &Arc<Self>, gen: u64) {
        let (failed, dead) = {
            let mut l = self.link.lock().unwrap();
            let current = l.gen == gen && l.sock.is_some();
            if current {
                l.sock = None;
            }
            l.old.remove(&gen);
            let ids: Vec<u32> = l.pending.iter().filter(|(_, p)| p.1 == gen).map(|(id, _)| *id).collect();
            let failed: Vec<_> = ids.iter().filter_map(|id| l.pending.remove(id)).collect();
            (failed, current.then(|| l.addr.clone()))
        };
        failed.into_iter().for_each(|(p, _)| drop(p.send(Err(Error::Disconnected))));
        if let Some(addr) = dead.filter(|_| !self.closed.load(Ordering::Relaxed)) {
            tokio::spawn(reconnect(self.clone(), addr));
        }
    }

    // Only follow redirects to brokers our own broker vouched for, and one move at a time
    pub(super) fn redirected(self: &Arc<Self>, addr: String, gen: u64) {
        let listed = self.brokers.lock().unwrap().listed(&addr);
        let mut l = self.link.lock().unwrap();
        if !listed || l.gen != gen || l.sock.is_none() || l.moving {
            return;
        }
        l.moving = true;
        tokio::spawn(move_to(self.clone(), addr, gen));
    }
}

// Make-before-break: subscribe on the new broker, then drain the old one. The old broker keeps
// delivering until our new subscriptions are visible to it, and closes the connection once its in-flight
// calls are done; copies that arrive both ways meanwhile are dropped by dedup.
async fn move_to(inner: Arc<Inner>, addr: String, old: u64) {
    let ok = open(&inner, &addr).await.is_ok();
    {
        let mut l = inner.link.lock().unwrap();
        l.moving = false;
        if let Some(tx) = l.old.get(&old).filter(|_| ok) {
            let _ = tx.send(encode(DRAIN, 0, "", b"").unwrap());
        }
    }
    if ok {
        tokio::time::sleep(inner.opts.timeout + Duration::from_secs(1)).await;
        inner.link.lock().unwrap().old.remove(&old);
    }
}

// Jittered so a dead broker's clients spread over the survivors instead of stampeding one.
// Boxed to break the open -> read_loop -> reconnect -> open type cycle.
fn reconnect(inner: Arc<Inner>, mut dead: String) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        loop {
            tokio::time::sleep(inner.opts.retry.mul_f64(0.5 + unit())).await;
            // A redirect that was already under way may have connected us in the meantime
            if inner.closed.load(Ordering::Relaxed) || inner.link.lock().unwrap().sock.is_some() {
                return;
            }
            let a = inner.brokers.lock().unwrap().pick(&dead);
            if open(&inner, &a).await.is_ok() {
                return;
            }
            dead = a;
        }
    })
}

pub(super) async fn open(inner: &Arc<Inner>, addr: &str) -> io::Result<()> {
    let mut sock = crate::conn::connect(addr).await?;
    sock.set_nodelay(true)?;
    // No bus frame may be queued before m2 is processed, which holds because the link isn't installed yet
    let (seal, open) = match &inner.opts.psk {
        None => (None, None),
        Some(k) => {
            let hs = tokio::time::timeout(TIMEOUT, dial(&mut sock, k, &inner.opts.identity)).await;
            let (s, o) = hs.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timeout"))??;
            (Some(s), Some(o))
        }
    };
    let (rd, wr) = sock.into_split();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(writer(wr, rx, None, std::future::pending(), seal));
    let out = tx.downgrade();
    let gen = {
        let mut l = inner.link.lock().unwrap();
        let (prev, gen) = (l.gen, l.gen + 1);
        if let Some(old) = l.sock.replace(tx) {
            l.old.insert(prev, old);
        }
        (l.gen, l.addr) = (gen, addr.to_string());
        gen
    };
    let topics: Vec<String> = inner.handlers.lock().unwrap().keys().cloned().collect();
    topics.iter().for_each(|t| inner.send(SUB, t, b""));
    tokio::spawn(dispatch::read_loop(inner.clone(), rd, out, gen, open));
    Ok(())
}
