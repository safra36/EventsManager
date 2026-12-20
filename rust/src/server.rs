mod cluster;
mod conn;
mod drain;
mod members;
mod mesh;
mod peer;
mod pending;
mod rebalance;
mod route;
mod topics;

use crate::frame::MAX_FRAME;
use crate::noise::{Key, Psk};
pub use members::ClusterOpts;
use members::Cluster;
pub use route::Authorize;
use route::State;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

pub struct ServerOpts {
    pub max_frame: usize,
    pub max_buffered: usize,
    pub max_connections: usize,
    pub pending_ttl: Duration,
    pub authorize: Option<Authorize>,
    // None means plain TCP
    pub psk: Option<Psk>,
    pub cluster: Option<ClusterOpts>,
}

impl Default for ServerOpts {
    fn default() -> Self {
        ServerOpts {
            max_frame: MAX_FRAME,
            max_buffered: 64 << 20,
            max_connections: 10000,
            pending_ttl: Duration::from_secs(60),
            authorize: None,
            psk: None,
            cluster: None,
        }
    }
}

struct Core {
    state: Mutex<State>,
    psk: Option<Psk>,
    cluster_psk: Option<Key>,
    max_frame: usize,
    max_buffered: usize,
    ids: AtomicU64,
}

pub struct Server {
    pub addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
    core: Arc<Core>,
}

impl Server {
    // Stops accepting and sweeping; connections already open keep being served
    pub fn close(&self) {
        self.tasks.iter().for_each(|t| t.abort());
    }

    // Like a crashed broker: stops everything and drops every connection, broker links included
    pub fn kill(&self) {
        self.close();
        let mut st = self.core.state.lock().unwrap();
        if let Some(c) = st.cluster.as_mut() {
            c.stopped = true;
        }
        st.peers.values().for_each(|p| p.close());
    }

    pub fn peers(&self) -> Vec<String> {
        let st = self.core.state.lock().unwrap();
        st.cluster.iter().flat_map(|c| c.links.keys().cloned()).collect()
    }
}

// The server only reads headers and forwards the original bytes; payloads are never decoded
pub async fn listen(addr: &str, opts: ServerOpts) -> io::Result<Server> {
    let l = crate::conn::bind(addr).await?;
    let addr = l.local_addr()?;
    let ttl = opts.pending_ttl;
    let cluster = opts.cluster.map(|c| {
        let me = c.advertise.clone().unwrap_or_else(|| format!("127.0.0.1:{}", addr.port()));
        Cluster::new(c, me)
    });
    if cluster.as_ref().is_some_and(|c| c.me.len() > 255) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "advertise address longer than 255 bytes"));
    }
    let tick = cluster.as_ref().map(|c| c.interval);
    let core = Arc::new(Core {
        cluster_psk: cluster.as_ref().and_then(|c| c.psk),
        state: Mutex::new(State::new(opts.authorize, cluster, opts.psk.is_none())),
        psk: opts.psk,
        max_frame: opts.max_frame,
        max_buffered: opts.max_buffered,
        ids: AtomicU64::new(1),
    });

    let st = core.clone();
    let mut tasks = vec![tokio::spawn(async move {
        let mut iv = tokio::time::interval((ttl / 4).max(Duration::from_millis(50)));
        loop {
            iv.tick().await;
            st.state.lock().unwrap().sweep(ttl);
        }
    })];
    if let Some(interval) = tick {
        tasks.push(mesh::ticker(core.clone(), interval));
        let dials = core.state.lock().unwrap().take_dials();
        mesh::spawn_dials(&core, dials);
    }

    let (c, conns) = (core.clone(), Arc::new(AtomicUsize::new(0)));
    let max_connections = opts.max_connections;
    tasks.push(tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = l.accept().await else { continue };
            if conns.load(Ordering::Relaxed) >= max_connections {
                continue;
            }
            conns.fetch_add(1, Ordering::Relaxed);
            let (core, conns) = (c.clone(), conns.clone());
            let id = core.ids.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                conn::accepted(core, sock, id).await;
                conns.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }));
    Ok(Server { addr, tasks, core })
}
