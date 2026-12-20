use super::members::Cluster;
use super::peer::{err, Batch, Peer};
use super::topics::Topics;
use crate::frame::{body_of, rid_of, set_rid, topic_of, CLUSTER, DRAIN, ERR, LOAD, PEER, PUB, REDIRECT, REQ, RES, REROUTED, SUB, UNSUB};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

pub type Authorize = Arc<dyn Fn(Option<&str>, &str, &[u8]) -> bool + Send + Sync>;

pub struct Pending {
    pub from: Arc<Peer>,
    pub rid: u32,
    pub to: Arc<Peer>,
    pub at: Instant,
}

// Peers flagged `broker` are links to other brokers in the cluster; everything else is a client
pub struct State {
    pub topics: Topics,
    pub pending: HashMap<u32, Pending>,
    pub peers: HashMap<u64, Arc<Peer>>,
    pub cluster: Option<Cluster>,
    pub frames: u64,
    pub bytes: u64,
    pub insecure: bool,
    // Clients that just sent DRAIN, picked up by whoever releases the state lock next
    pub drains: Vec<Arc<Peer>>,
    next: u32,
    authorize: Option<Authorize>,
}

impl State {
    pub fn new(authorize: Option<Authorize>, cluster: Option<Cluster>, insecure: bool) -> Self {
        let (topics, pending, peers) = Default::default();
        State { topics, pending, peers, cluster, frames: 0, bytes: 0, insecure, drains: Vec::new(), next: 0, authorize }
    }

    pub fn clients(&self) -> impl Iterator<Item = &Arc<Peer>> {
        self.peers.values().filter(|p| !p.is_broker())
    }

    fn allowed(&self, s: &Peer, action: &str, t: &[u8]) -> bool {
        // The origin broker already checked
        s.is_broker() || self.authorize.as_ref().is_none_or(|a| a(s.identity.as_deref(), action, t))
    }

    // Returns false for frames that should close the connection
    pub fn route(&mut self, s: &Arc<Peer>, f: &mut [u8], b: &mut Batch) -> bool {
        self.frames += 1;
        self.bytes += f.len() as u64;
        s.count(f.len());
        let ty = f[4] & !REROUTED;
        if ty == RES || ty == ERR {
            let id = rid_of(f);
            // Only the peer the request was sent to may answer it
            if self.pending.get(&id).is_some_and(|p| p.to.id == s.id) {
                if let Some(p) = self.pending.remove(&id) {
                    set_rid(f, p.rid);
                    b.out(&p.from, f, &mut None);
                }
            }
            return true;
        }
        match ty {
            DRAIN if s.is_broker() => return false,
            DRAIN => {
                if !s.draining.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    self.drains.push(s.clone());
                }
            }
            PEER | LOAD => return self.cluster_frame(s, f),
            // Without encryption a peer can't be told from a client until its PEER frame, so it may get client greetings
            CLUSTER | REDIRECT => {}
            SUB | UNSUB | PUB | REQ => self.topic_frame(s, f, b),
            _ => return false,
        }
        true
    }

    fn topic_frame(&mut self, s: &Arc<Peer>, f: &mut [u8], b: &mut Batch) {
        let t = topic_of(f);
        match f[4] & !REROUTED {
            SUB if self.allowed(s, "on", t) => {
                let weight = if s.is_broker() { super::pending::weight_of(body_of(f)) } else { 1.0 };
                if let Some(n) = self.topics.sub(s, t, weight) {
                    self.interest(t, n, b);
                }
            }
            UNSUB => {
                if let Some(n) = self.topics.unsub(s, t) {
                    self.interest(t, n, b);
                }
            }
            PUB if self.allowed(s, "emit", t) => {
                let mut shared = None;
                // Messages from a peer are only delivered locally, so nothing crosses more than one broker hop
                let from_link = s.is_broker();
                for c in self.topics.get(t).map_or(&[][..], |l| &l.peers) {
                    if c.id != s.id && !(from_link && c.is_broker()) {
                        b.out(c, f, &mut shared);
                    }
                }
            }
            REQ => {
                let rid = rid_of(f);
                if !self.allowed(s, "call", t) {
                    return b.out(s, &err(rid, "forbidden"), &mut None);
                }
                // From a client: local, then another broker, then a draining local as last resort. From a peer it
                // never goes back out, except once when our handler has just left; a draining local comes after that.
                let mut c = self.topics.pick(t, s, if s.is_broker() { &[0] } else { &[0, 1, 2] });
                let mut reroute = false;
                if c.is_none() && s.is_broker() {
                    if f[4] & REROUTED == 0 {
                        c = self.topics.pick(t, s, &[1]);
                        reroute = c.is_some();
                    }
                    if c.is_none() {
                        c = self.topics.pick(t, s, &[2]);
                    }
                }
                f[4] |= if reroute { REROUTED } else { 0 };
                let Some(c) = c else {
                    let msg = format!("no handler for {}", String::from_utf8_lossy(topic_of(f)));
                    return b.out(s, &err(rid, &msg), &mut None);
                };
                if !c.is_broker() {
                    f[4] &= !REROUTED;
                }
                self.next = self.next.wrapping_add(1);
                let at = Instant::now();
                self.pending.insert(self.next, Pending { from: s.clone(), rid, to: c.clone(), at });
                set_rid(f, self.next);
                b.out(&c, f, &mut None);
            }
            _ => {}
        }
    }
}
