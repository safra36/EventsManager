use super::peer::Peer;
use super::route::State;
use crate::frame::{body_of, encode, encode_bytes, topic_of, CLUSTER, LOAD, PEER, SUB};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const ADVERTISED: usize = 3;

// Like JavaScript's Number(): numbers and numeric strings count, anything else is NaN
fn num(v: Option<&serde_json::Value>) -> f64 {
    let n = v.and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
    n.filter(|n| n.is_finite()).unwrap_or(f64::NAN)
}

// LOAD body: [load per unit of capacity, capacity]; bad values mean 0 load and capacity 1
fn load_of(body: &[u8]) -> (f64, f64) {
    let l: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap_or_default();
    let (load, cap) = (num(l.first()), num(l.get(1)));
    (if load.is_nan() { 0.0 } else { load }, if cap > 0.0 { cap } else { 1.0 })
}

fn strings(body: &[u8]) -> Vec<String> {
    let l: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap_or_default();
    l.into_iter().filter_map(|v| v.as_str().filter(|a| a.len() < 256).map(str::to_string)).collect()
}

impl State {
    pub fn peer_msg(&self) -> Vec<u8> {
        let c = self.cluster.as_ref().unwrap();
        let known: Vec<&String> = c.known.keys().collect();
        encode(PEER, 0, &c.me, &serde_json::to_vec(&known).unwrap()).unwrap()
    }

    // The least loaded peers, so clients that fail over or get redirected spread toward spare capacity
    fn advert(&self) -> Option<Arc<Vec<u8>>> {
        let c = self.cluster.as_ref()?;
        let mut l: Vec<_> = c.links.iter().map(|(a, s)| (s.link.lock().unwrap().load.unwrap_or(0.0), crate::rand::random(), a)).collect();
        l.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.cmp(&y.1)));
        let best: Vec<&String> = l.iter().take(ADVERTISED).map(|x| x.2).collect();
        Some(Arc::new(encode(CLUSTER, 0, "", &serde_json::to_vec(&best).unwrap()).unwrap()))
    }

    pub fn welcome(&self, s: &Peer) {
        if let Some(f) = self.advert() {
            s.send(f);
        }
    }

    fn changed(&self) {
        let Some(f) = self.advert() else { return };
        self.clients().for_each(|c| c.send(f.clone()));
    }

    pub fn cluster_frame(&mut self, s: &Arc<Peer>, f: &[u8]) -> bool {
        if self.cluster.is_none() {
            return false;
        }
        if !s.is_broker() {
            // Without encryption there is no key to prove broker membership, so any socket may join
            if !self.insecure || f[4] != PEER {
                return false;
            }
            s.broker.store(true, Ordering::Relaxed);
        }
        if f[4] == LOAD {
            let (load, capacity) = load_of(body_of(f));
            let mut l = s.link.lock().unwrap();
            (l.load, l.capacity) = (Some(load), capacity);
            return true;
        }
        if s.dialed.is_none() {
            s.send_vec(self.peer_msg());
        }
        self.register(s, String::from_utf8_lossy(topic_of(f)).into_owned(), strings(body_of(f)));
        true
    }

    fn register(&mut self, s: &Arc<Peer>, addr: String, list: Vec<String>) {
        let c = self.cluster.as_mut().unwrap();
        if addr == c.me {
            return s.close();
        }
        if let Some(cur) = c.links.get(&addr).filter(|cur| cur.id != s.id).cloned() {
            // Both sides dialed at once: keep the link dialed by the smaller address so both ends agree
            let winner = c.me.clone().min(addr.clone());
            let dialer = |x: &Peer| if x.dialed.is_some() { &c.me } else { &addr };
            let loser = if *dialer(&cur) == winner && *dialer(s) != winner { s.clone() } else { cur };
            let mut l = loser.link.lock().unwrap();
            (l.dup, l.addr) = (true, None);
            drop(l);
            loser.close();
            if loser.id == s.id {
                return;
            }
        }
        s.link.lock().unwrap().addr = Some(addr.clone());
        c.links.insert(addr.clone(), s.clone());
        let k = c.known.entry(addr).or_default();
        (k.fails, k.dialing) = (0, false);
        list.into_iter().for_each(|a| c.learn(a));
        for (t, n) in self.topics.local() {
            let mut f = Vec::new();
            let _ = encode_bytes(&mut f, SUB, 0, t, n.to_string().as_bytes());
            s.send_vec(f);
        }
        self.changed();
    }

    pub fn link_closed(&mut self, s: &Peer) {
        let Some(addr) = s.link.lock().unwrap().addr.clone() else { return };
        let Some(c) = self.cluster.as_mut().filter(|c| c.links.get(&addr).is_some_and(|l| l.id == s.id)) else { return };
        c.links.remove(&addr);
        c.retry(&addr);
        if !c.stopped {
            self.changed();
        }
    }
}
