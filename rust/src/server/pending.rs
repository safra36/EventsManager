use super::peer::{Batch, Peer};
use super::route::State;
use crate::frame::{encode_bytes, SUB, UNSUB};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Like JavaScript's Number(body) || 1: empty, invalid or zero means a weight of 1
pub fn weight_of(body: &[u8]) -> f64 {
    let w = std::str::from_utf8(body).ok().and_then(|b| b.trim().parse::<f64>().ok());
    w.filter(|w| w.is_finite() && *w != 0.0).unwrap_or(1.0)
}

impl State {
    // SUB to peers carries how many local handlers we have, so they can weight their calls to us
    pub fn interest(&self, t: &[u8], count: usize, b: &mut Batch) {
        let mut f = Vec::new();
        let _ = match count {
            0 => encode_bytes(&mut f, UNSUB, 0, t, b""),
            n => encode_bytes(&mut f, SUB, 0, t, n.to_string().as_bytes()),
        };
        for l in self.cluster.iter().flat_map(|c| c.links.values()) {
            b.out(l, &f, &mut None);
        }
    }

    pub fn attach(&mut self, s: &Arc<Peer>) {
        self.peers.insert(s.id, s.clone());
        if s.dialed.is_some() {
            s.send_vec(self.peer_msg());
        } else if !s.is_broker() {
            self.welcome(s);
        }
    }

    pub fn idle(&self, s: &Peer) -> bool {
        !self.pending.values().any(|p| p.to.id == s.id || p.from.id == s.id)
    }

    // Withdraws a draining client's interest from other brokers while it stays subscribed here
    pub fn release(&mut self, s: &Peer) {
        let mut b = Batch::default();
        for (t, n) in self.topics.release(s) {
            self.interest(&t, n, &mut b);
        }
        b.flush();
    }

    pub fn disconnect(&mut self, s: &Arc<Peer>) {
        self.peers.remove(&s.id);
        let mut b = Batch::default();
        for t in self.topics.of(s.id) {
            if let Some(n) = self.topics.unsub(s, &t) {
                self.interest(&t, n, &mut b);
            }
        }
        self.pending.retain(|_, p| {
            if p.to.id == s.id {
                p.from.fail(p.rid, "handler disconnected");
            }
            p.to.id != s.id && p.from.id != s.id
        });
        if s.is_broker() {
            self.link_closed(s);
        }
        b.flush();
    }

    // Handlers that never answer would otherwise leak pending entries
    pub fn sweep(&mut self, ttl: Duration) {
        let now = Instant::now();
        self.pending.retain(|_, p| {
            let live = now.duration_since(p.at) < ttl;
            if !live {
                p.from.fail(p.rid, "timeout");
            }
            live
        });
    }
}
