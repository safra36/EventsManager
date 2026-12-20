use super::peer::Peer;
use super::route::State;
use super::Core;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const LINGER: Duration = Duration::from_millis(250);
const POLL: Duration = Duration::from_millis(25);

enum Wait {
    Ready,
    Expired,
    Gone,
}

async fn until(core: &Core, s: &Peer, deadline: Instant, ready: impl Fn(&State, &Peer) -> bool) -> Wait {
    loop {
        {
            let st = core.state.lock().unwrap();
            if !st.peers.contains_key(&s.id) {
                return Wait::Gone;
            }
            if ready(&st, s) {
                return Wait::Ready;
            }
        }
        if Instant::now() >= deadline {
            return Wait::Expired;
        }
        tokio::time::sleep(POLL).await;
    }
}

// A draining client keeps receiving messages, and stays a last-resort handler, until every topic it
// subscribes to is covered elsewhere (its new broker's interest or another local subscriber). After a
// linger that lets that interest reach the other brokers too, this broker withdraws its own interest,
// then closes the connection once nothing is pending to or from the client. A move therefore neither
// loses messages nor leaves a gap with no handler; copies that arrive both ways are dropped by dedup.
pub fn spawn_drains(core: &Arc<Core>, drains: Vec<Arc<Peer>>) {
    for s in drains {
        let core = core.clone();
        tokio::spawn(async move {
            let deadline = Instant::now() + DRAIN_TIMEOUT;
            match until(&core, &s, deadline, |st, s| st.topics.covered(s)).await {
                Wait::Gone => return,
                Wait::Expired => return s.end(),
                Wait::Ready => {}
            }
            tokio::time::sleep(LINGER).await;
            {
                let mut st = core.state.lock().unwrap();
                if !st.peers.contains_key(&s.id) {
                    return;
                }
                st.release(&s);
            }
            if !matches!(until(&core, &s, deadline, |st, s| st.idle(s)).await, Wait::Gone) {
                s.end();
            }
        });
    }
}
