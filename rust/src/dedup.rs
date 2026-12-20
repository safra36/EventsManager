// Per-publisher sliding window, as in IPsec anti-replay. During a redirect a subscriber can get the same
// message via two brokers, in any order; the window remembers the last WINDOW sequence numbers it accepted.
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const WINDOW: u32 = 4096;
const IDLE: Duration = Duration::from_secs(60);
// Reading the clock on every message is measurable at millions per second
const SWEEP_EVERY: u32 = 4096;

struct Publisher {
    top: u32,
    bits: [u64; WINDOW as usize / 64],
    hit: bool,
}

impl Publisher {
    fn new(seq: u32) -> Self {
        let mut p = Publisher { top: seq, bits: [0; WINDOW as usize / 64], hit: true };
        p.mark(seq, true);
        p
    }

    fn at(s: u32) -> (usize, u64) {
        let b = (s & (WINDOW - 1)) as usize;
        (b / 64, 1 << (b % 64))
    }

    fn mark(&mut self, s: u32, on: bool) {
        let (i, m) = Self::at(s);
        if on {
            self.bits[i] |= m;
        } else {
            self.bits[i] &= !m;
        }
    }

    fn seen(&mut self, seq: u32) -> bool {
        self.hit = true;
        // Signed 32-bit difference, so the sequence can wrap around
        let d = seq.wrapping_sub(self.top) as i32;
        if d > 0 {
            if d as u32 >= WINDOW {
                self.bits = [0; WINDOW as usize / 64];
            } else {
                (1..=d as u32).for_each(|i| self.mark(self.top.wrapping_add(i), false));
            }
            self.top = seq;
            self.mark(seq, true);
            return false;
        }
        let (i, m) = Self::at(seq);
        // Older than the window: its first copy can only have arrived long ago, so treat it as a repeat
        if d == 0 || d.unsigned_abs() >= WINDOW || self.bits[i] & m != 0 {
            return true;
        }
        self.bits[i] |= m;
        false
    }
}

pub struct Dedup {
    // Messages usually come in runs from one publisher, so the last one is kept out of the map
    last: Option<([u8; 8], Publisher)>,
    pubs: HashMap<[u8; 8], Publisher>,
    calls: u32,
    swept: Instant,
}

impl Default for Dedup {
    fn default() -> Self {
        Dedup { last: None, pubs: HashMap::new(), calls: 0, swept: Instant::now() }
    }
}

impl Dedup {
    // True when this (publisher, seq) was already delivered
    pub fn seen(&mut self, id: [u8; 8], seq: u32) -> bool {
        self.calls = self.calls.wrapping_add(1);
        if self.calls % SWEEP_EVERY == 0 && self.swept.elapsed() >= IDLE {
            self.sweep();
        }
        if let Some((last, p)) = &mut self.last {
            if *last == id {
                return p.seen(seq);
            }
        }
        if let Some((old, p)) = self.last.take() {
            self.pubs.insert(old, p);
        }
        let (dup, p) = match self.pubs.remove(&id) {
            Some(mut p) => (p.seen(seq), p),
            None => (false, Publisher::new(seq)),
        };
        self.last = Some((id, p));
        dup
    }

    // Publishers silent for a whole IDLE period are forgotten
    fn sweep(&mut self) {
        self.swept = Instant::now();
        self.pubs.retain(|_, p| std::mem::take(&mut p.hit));
        if self.last.as_mut().is_some_and(|(_, p)| !std::mem::take(&mut p.hit)) {
            self.last = None;
        }
    }
}
