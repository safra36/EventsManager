use super::conn::{run, Hello};
use super::route::State;
use super::Core;
use crate::noise::{dial, BROKER, TIMEOUT};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

impl State {
    pub fn take_dials(&mut self) -> Vec<(String, Duration)> {
        self.cluster.as_mut().map(|c| std::mem::take(&mut c.dials)).unwrap_or_default()
    }
}

pub fn spawn_dials(core: &Arc<Core>, dials: Vec<(String, Duration)>) {
    for (addr, delay) in dials {
        let core = core.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            connect(core, addr).await;
        });
    }
}

async fn open(addr: &str, psk: Option<crate::noise::Key>) -> io::Result<(TcpStream, Hello)> {
    let mut sock = crate::conn::connect(addr).await?;
    sock.set_nodelay(true)?;
    let (seal, open) = match psk {
        None => (None, None),
        Some(k) => {
            let (s, o) = tokio::time::timeout(TIMEOUT, dial(&mut sock, &k, BROKER)).await.map_err(io::Error::other)??;
            (Some(s), Some(o))
        }
    };
    let hello = Hello { seal, open, identity: None, broker: true, dialed: Some(addr.to_string()) };
    Ok((sock, hello))
}

// Boxed to break the connect -> run -> spawn_dials -> connect type cycle
fn connect(core: Arc<Core>, addr: String) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let psk = {
            let mut st = core.state.lock().unwrap();
            let Some(c) = st.cluster.as_mut() else { return };
            if !c.claim(&addr) {
                return;
            }
            c.psk
        };
        let id = core.ids.fetch_add(1, Ordering::Relaxed);
        let peer = match open(&addr, psk).await {
            Ok((sock, hello)) => Some(run(&core, sock, id, hello).await),
            Err(_) => None,
        };
        let dials = {
            let mut st = core.state.lock().unwrap();
            // A registered link retries from link_closed; a duplicate lost the race on purpose
            let retry = peer.is_none_or(|p| {
                let l = p.link.lock().unwrap();
                l.addr.is_none() && !l.dup
            });
            if let Some(c) = st.cluster.as_mut() {
                c.dial_ended(&addr, retry);
            }
            st.take_dials()
        };
        spawn_dials(&core, dials);
    })
}

pub fn ticker(core: Arc<Core>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(interval);
        iv.tick().await;
        loop {
            iv.tick().await;
            let dials = {
                let mut st = core.state.lock().unwrap();
                st.tick();
                st.take_dials()
            };
            spawn_dials(&core, dials);
        }
    })
}
