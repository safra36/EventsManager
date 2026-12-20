use super::route::State;
use crate::frame::{encode, LOAD, REDIRECT};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

// Formats like JavaScript's JSON.stringify, so whole numbers carry no ".0"
fn json_num(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e15 {
        (x as i64).to_string()
    } else {
        serde_json::to_string(&x).unwrap_or_else(|_| "0".into())
    }
}

// Load in units of one idle connection: the same formula for a client and for a whole broker
fn units(frames: u64, bytes: u64, secs: f64) -> f64 {
    frames as f64 / secs / 1000.0 + bytes as f64 / secs / 1e6
}

impl State {
    pub fn tick(&mut self) {
        let (frames, bytes) = (self.frames, self.bytes);
        let clients = self.clients().count() as f64;
        let Some(c) = self.cluster.as_mut() else { return };
        let secs = c.interval.as_secs_f64();
        // Divided by this broker's declared capacity so brokers of different speed are compared fairly
        let mine = (clients + units(frames - c.last.0, bytes - c.last.1, secs)) / c.capacity;
        c.last = (frames, bytes);
        let body = format!("[{},{}]", json_num(mine), json_num(c.capacity));
        let f = Arc::new(encode(LOAD, 0, "", body.as_bytes()).unwrap());
        c.links.values().for_each(|l| l.send(f.clone()));
        let (rebalance, capacity, min_age) = (c.rebalance, c.capacity, c.interval * 10);
        self.measure(secs);
        if rebalance {
            self.shed(mine, capacity, min_age);
        }
    }

    // Each client's own load over the last tick, from the frames it sent and was sent
    fn measure(&self, secs: f64) {
        for c in self.clients() {
            let (frames, bytes) = (c.frames.load(Ordering::Relaxed), c.bytes.load(Ordering::Relaxed));
            let mut m = c.meter.lock().unwrap();
            m.load = 1.0 + units(frames - m.last.0, bytes - m.last.1, secs);
            m.last = (frames, bytes);
        }
    }

    // Redirects a few clients to the least loaded peer. A client only moves if, after the move, the
    // target is still less loaded than this broker: moving a heavy client would just flip the imbalance
    // and bounce it back next tick, so a lighter client goes instead (or nobody).
    fn shed(&mut self, mut mine: f64, capacity: f64, min_age: Duration) {
        let Some(c) = self.cluster.as_ref() else { return };
        let loads = c.links.iter().filter_map(|(a, s)| Some((s.link.lock().unwrap().load?, a, s)));
        let Some((mut there_now, addr, target)) = loads.min_by(|x, y| x.0.total_cmp(&y.0)) else { return };
        let target_cap = target.link.lock().unwrap().capacity;
        // Oldest connections first, like the reference's insertion-ordered client set
        let mut clients: Vec<_> = self.clients().collect();
        clients.sort_by_key(|c| c.id);
        let n = (clients.len() / 100).max(1);
        let f = Arc::new(encode(REDIRECT, 0, addr, b"").unwrap());
        let mut moved = 0;
        for cl in clients {
            // Hysteresis: one idle client here is worth 1 / capacity, so a gap of one client never triggers a move
            if moved == n || mine <= there_now * 1.2 + 1.0 / capacity {
                break;
            }
            // Newly arrived clients stay put for a while so measured loads can settle
            if cl.draining.load(Ordering::Relaxed) || cl.redirected.load(Ordering::Relaxed) || cl.since.elapsed() < min_age {
                continue;
            }
            let load = cl.meter.lock().unwrap().load;
            let (after, there) = (mine - load / capacity, there_now + load / target_cap);
            if there >= after {
                continue;
            }
            cl.redirected.store(true, Ordering::Relaxed);
            cl.send(f.clone());
            (mine, there_now) = (after, there);
            moved += 1;
        }
        // Counted as arrived until the target's next LOAD report, so one tick can't overshoot
        target.link.lock().unwrap().load = Some(there_now);
    }
}
