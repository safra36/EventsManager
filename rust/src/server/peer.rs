use crate::frame::{encode, ERR};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{mpsc::UnboundedSender, watch};

// Bigger frames are queued as one shared allocation instead of being copied into every subscriber's batch
const BIG: usize = 64 << 10;

// Cluster bookkeeping for a broker link; only touched while the server state lock is held
#[derive(Default)]
pub struct Link {
    pub addr: Option<String>,
    pub dup: bool,
    // Per unit of the peer's capacity, as reported in its last LOAD
    pub load: Option<f64>,
    pub capacity: f64,
}

// A client's load over the last tick, in units of one idle connection
#[derive(Default)]
pub struct Meter {
    pub last: (u64, u64),
    pub load: f64,
}

pub struct Peer {
    pub id: u64,
    pub identity: Option<String>,
    pub tx: UnboundedSender<Arc<Vec<u8>>>,
    pub queued: Arc<AtomicUsize>,
    pub kill: watch::Sender<bool>,
    pub max: usize,
    pub broker: AtomicBool,
    pub dialed: Option<String>,
    pub draining: AtomicBool,
    pub redirected: AtomicBool,
    // When the connection was accepted; the rebalancer leaves new arrivals alone for a while
    pub since: Instant,
    // Once released, a draining client no longer counts as local interest in its topics
    pub released: AtomicBool,
    // Frames and bytes it sent plus those routed to it, for its share of this broker's load
    pub frames: AtomicU64,
    pub bytes: AtomicU64,
    pub meter: Mutex<Meter>,
    pub link: Mutex<Link>,
}

impl Peer {
    pub fn is_broker(&self) -> bool {
        self.broker.load(Ordering::Relaxed)
    }

    pub fn send(&self, f: Arc<Vec<u8>>) {
        // A peer that can't keep up is dropped rather than buffered without bound
        if self.queued.load(Ordering::Relaxed) > self.max {
            self.kill.send_replace(true);
            return;
        }
        self.queued.fetch_add(f.len(), Ordering::Relaxed);
        let _ = self.tx.send(f);
    }

    pub fn send_vec(&self, f: Vec<u8>) {
        self.send(Arc::new(f));
    }

    pub fn count(&self, len: usize) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    pub fn fail(&self, rid: u32, msg: &str) {
        let f = err(rid, msg);
        self.count(f.len());
        self.send_vec(f);
    }

    // Graceful: the writer flushes everything queued before this, then closes
    pub fn end(&self) {
        let _ = self.tx.send(Arc::new(Vec::new()));
    }

    pub fn close(&self) {
        self.kill.send_replace(true);
    }
}

pub fn err(rid: u32, msg: &str) -> Vec<u8> {
    encode(ERR, rid, "", msg.as_bytes()).unwrap()
}

struct Dest {
    peer: Arc<Peer>,
    items: Vec<Arc<Vec<u8>>>,
    small: Vec<u8>,
}

// Frames bound for the same peer within one read are coalesced so the channel is hit once per batch
#[derive(Default)]
pub struct Batch(HashMap<u64, Dest>);

impl Batch {
    fn dest(&mut self, to: &Arc<Peer>) -> &mut Dest {
        let new = || Dest { peer: to.clone(), items: Vec::new(), small: Vec::new() };
        self.0.entry(to.id).or_insert_with(new)
    }

    pub fn out(&mut self, to: &Arc<Peer>, f: &[u8], shared: &mut Option<Arc<Vec<u8>>>) {
        to.count(f.len());
        let d = self.dest(to);
        if f.len() < BIG {
            return d.small.extend_from_slice(f);
        }
        if !d.small.is_empty() {
            d.items.push(Arc::new(std::mem::take(&mut d.small)));
        }
        d.items.push(shared.get_or_insert_with(|| Arc::new(f.to_vec())).clone());
    }

    pub fn flush(&mut self) {
        for (_, mut d) in self.0.drain() {
            if !d.small.is_empty() {
                d.items.push(Arc::new(d.small));
            }
            d.items.into_iter().for_each(|i| d.peer.send(i));
        }
    }
}
