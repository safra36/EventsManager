use super::peer::Peer;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn rank_of(c: &Peer) -> u8 {
    match (c.is_broker(), c.draining.load(Ordering::Relaxed)) {
        (true, _) => 1,
        (false, true) => 2,
        _ => 0,
    }
}

// `local` counts this broker's client subscribers; it is what other brokers are told, and `weight`
// holds what each peer broker told us (keyed by link id), with `credit` for weighted round-robin
#[derive(Default)]
pub struct Topic {
    pub peers: Vec<Arc<Peer>>,
    rr: usize,
    local: usize,
    weight: HashMap<u64, f64>,
    credit: HashMap<u64, f64>,
}

impl Topic {
    // Smooth weighted round-robin over peer brokers by their handler counts (as in nginx), so a broker
    // with four handlers gets four times the calls of one with a single handler, evenly interleaved
    fn weighted(&mut self, s: &Peer) -> Option<Arc<Peer>> {
        let (mut best, mut top, mut total) = (None, f64::NEG_INFINITY, 0.0);
        for c in self.peers.iter().filter(|c| c.id != s.id && c.is_broker()) {
            let w = self.weight.get(&c.id).copied().unwrap_or(1.0);
            let cur = self.credit.get(&c.id).copied().unwrap_or(0.0) + w;
            self.credit.insert(c.id, cur);
            total += w;
            if cur > top {
                (best, top) = (Some(c), cur);
            }
        }
        let best = best?.clone();
        self.credit.insert(best.id, top - total);
        Some(best)
    }
}

#[derive(Default)]
pub struct Topics {
    subs: HashMap<Vec<u8>, Topic>,
    of: HashMap<u64, HashSet<Vec<u8>>>,
}

impl Topics {
    pub fn get(&self, t: &[u8]) -> Option<&Topic> {
        self.subs.get(t)
    }

    // `weight` is the handler count a peer broker reported with its SUB; it can be updated in place.
    // Returns the new local count when it changed, which other brokers need to hear about.
    pub fn sub(&mut self, s: &Arc<Peer>, t: &[u8], weight: f64) -> Option<usize> {
        let l = self.subs.entry(t.to_vec()).or_default();
        if s.is_broker() {
            l.weight.insert(s.id, weight);
        }
        if l.peers.iter().any(|p| p.id == s.id) {
            return None;
        }
        l.peers.push(s.clone());
        self.of.entry(s.id).or_default().insert(t.to_vec());
        if s.is_broker() {
            return None;
        }
        l.local += 1;
        Some(l.local)
    }

    pub fn unsub(&mut self, s: &Peer, t: &[u8]) -> Option<usize> {
        let l = self.subs.get_mut(t)?;
        let i = l.peers.iter().position(|p| p.id == s.id)?;
        l.peers.remove(i);
        l.weight.remove(&s.id);
        l.credit.remove(&s.id);
        if let Some(ts) = self.of.get_mut(&s.id) {
            ts.remove(t);
        }
        let changed = (!s.is_broker() && !s.released.load(Ordering::Relaxed)).then(|| {
            l.local -= 1;
            l.local
        });
        if l.peers.is_empty() {
            self.subs.remove(t);
        }
        changed
    }

    pub fn of(&mut self, id: u64) -> HashSet<Vec<u8>> {
        self.of.remove(&id).unwrap_or_default()
    }

    pub fn local(&self) -> impl Iterator<Item = (&[u8], usize)> {
        self.subs.iter().filter(|(_, l)| l.local > 0).map(|(t, l)| (&t[..], l.local))
    }

    // Ranks: 0 local handler, 1 another broker, 2 local handler that is draining away
    pub fn pick(&mut self, t: &[u8], s: &Peer, ranks: &[u8]) -> Option<Arc<Peer>> {
        ranks.iter().find_map(|&r| match r {
            1 => self.subs.get_mut(t)?.weighted(s),
            _ => self.scan(t, s, r),
        })
    }

    // A draining client stops counting as local interest (other brokers stop sending its traffic here)
    // but stays subscribed, so whatever is already on its way still reaches it. Returns each topic with
    // its new local count.
    pub fn release(&mut self, s: &Peer) -> Vec<(Vec<u8>, usize)> {
        if s.released.swap(true, Ordering::Relaxed) {
            return Vec::new();
        }
        let ts = self.of.get(&s.id).map(|ts| ts.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        ts.into_iter()
            .map(|t| {
                let l = self.subs.get_mut(&t).unwrap();
                l.local -= 1;
                (t, l.local)
            })
            .collect()
    }

    // Round-robin over the subscribers of one rank, skipping the sender
    fn scan(&mut self, t: &[u8], s: &Peer, rank: u8) -> Option<Arc<Peer>> {
        let l = self.subs.get_mut(t)?;
        for _ in 0..l.peers.len() {
            l.rr = (l.rr + 1) % l.peers.len();
            let c = &l.peers[l.rr];
            if c.id != s.id && rank_of(c) == rank {
                return Some(c.clone());
            }
        }
        None
    }

    // Every topic of a draining client has another subscriber that will keep receiving it
    pub fn covered(&self, s: &Peer) -> bool {
        let Some(ts) = self.of.get(&s.id) else { return true };
        ts.iter().all(|t| {
            let peers = self.subs.get(t).map_or(&[][..], |l| &l.peers);
            peers.iter().any(|c| c.id != s.id && rank_of(c) != 2)
        })
    }
}
