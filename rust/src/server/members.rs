use super::peer::Peer;
use crate::noise::Key;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const MAX_FAILS: u32 = 10;

pub struct ClusterOpts {
    // Defaults to 127.0.0.1:<listen port>
    pub advertise: Option<String>,
    pub peers: Vec<String>,
    // Separate from the client key; None means broker links are plain TCP
    pub psk: Option<Key>,
    pub interval: Duration,
    pub rebalance: bool,
    // This broker's relative speed; load is reported per unit of it
    pub capacity: f64,
}

impl Default for ClusterOpts {
    fn default() -> Self {
        ClusterOpts { advertise: None, peers: Vec::new(), psk: None, interval: Duration::from_secs(1), rebalance: true, capacity: 1.0 }
    }
}

#[derive(Default)]
pub struct Known {
    pub fails: u32,
    pub dialing: bool,
}

// Brokers form a full mesh: each knows every other, so any message is at most one broker hop away
pub struct Cluster {
    pub me: String,
    pub psk: Option<Key>,
    pub interval: Duration,
    pub rebalance: bool,
    pub links: HashMap<String, Arc<Peer>>,
    pub capacity: f64,
    pub last: (u64, u64),
    pub stopped: bool,
    // Addresses to dial after the given delay, picked up by whoever releases the state lock next
    pub dials: Vec<(String, Duration)>,
    seeds: Vec<String>,
    pub known: HashMap<String, Known>,
}

impl Cluster {
    pub fn new(o: ClusterOpts, me: String) -> Self {
        let mut c = Cluster {
            me,
            psk: o.psk,
            interval: o.interval,
            rebalance: o.rebalance,
            links: HashMap::new(),
            capacity: if o.capacity > 0.0 { o.capacity } else { 1.0 },
            last: (0, 0),
            stopped: false,
            dials: Vec::new(),
            seeds: o.peers.clone(),
            known: HashMap::new(),
        };
        o.peers.into_iter().for_each(|a| c.learn(a));
        c
    }

    pub fn learn(&mut self, addr: String) {
        if addr != self.me && !self.known.contains_key(&addr) {
            self.known.insert(addr.clone(), Known::default());
            self.dials.push((addr, Duration::ZERO));
        }
    }

    pub fn retry(&mut self, addr: &str) {
        let Some(k) = self.known.get_mut(addr).filter(|_| !self.stopped) else { return };
        k.fails += 1;
        if k.fails > MAX_FAILS && !self.seeds.iter().any(|s| s == addr) {
            self.known.remove(addr);
        } else {
            self.dials.push((addr.to_string(), self.interval));
        }
    }

    pub fn claim(&mut self, addr: &str) -> bool {
        let live = self.stopped || self.links.contains_key(addr);
        match self.known.get_mut(addr) {
            Some(k) if !live && !k.dialing => {
                k.dialing = true;
                true
            }
            _ => false,
        }
    }

    pub fn dial_ended(&mut self, addr: &str, retry: bool) {
        if let Some(k) = self.known.get_mut(addr) {
            k.dialing = false;
        }
        if retry {
            self.retry(addr);
        }
    }
}
