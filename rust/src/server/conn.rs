use super::drain::spawn_drains;
use super::mesh::spawn_dials;
use super::peer::{Batch, Peer};
use super::Core;
use crate::conn::writer;
use crate::frame::Parser;
use crate::noise::{accept, fill, Opener, Sealer, TIMEOUT};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

pub struct Hello {
    pub seal: Option<Sealer>,
    pub open: Option<Opener>,
    pub identity: Option<String>,
    pub broker: bool,
    pub dialed: Option<String>,
}

pub async fn accepted(core: Arc<Core>, mut sock: TcpStream, id: u64) {
    let _ = sock.set_nodelay(true);
    let hello = match &core.psk {
        None => Hello { seal: None, open: None, identity: None, broker: false, dialed: None },
        // Any handshake failure just closes the socket, so a prober learns nothing
        Some(psk) => match tokio::time::timeout(TIMEOUT, accept(&mut sock, psk, core.cluster_psk.as_ref())).await {
            Ok(Ok(a)) => Hello { seal: Some(a.seal), open: Some(a.open), identity: a.identity, broker: a.broker, dialed: None },
            _ => return,
        },
    };
    run(&core, sock, id, hello).await;
}

pub async fn run(core: &Arc<Core>, sock: TcpStream, id: u64, h: Hello) -> Arc<Peer> {
    let (mut rd, wr) = sock.into_split();
    let (tx, rx) = mpsc::unbounded_channel();
    let (kill, mut killed) = watch::channel(false);
    let queued = Arc::new(AtomicUsize::new(0));
    let me = Arc::new(Peer {
        id,
        identity: h.identity,
        tx,
        queued: queued.clone(),
        kill,
        max: core.max_buffered,
        broker: AtomicBool::new(h.broker),
        dialed: h.dialed,
        draining: AtomicBool::default(),
        redirected: AtomicBool::default(),
        since: std::time::Instant::now(),
        released: AtomicBool::default(),
        frames: Default::default(),
        bytes: Default::default(),
        meter: Default::default(),
        link: Default::default(),
    });

    let mut wk = killed.clone();
    tokio::spawn(writer(
        wr,
        rx,
        Some(queued),
        async move {
            // The sender disappearing means a normal close, where queued frames should still be flushed
            if wk.wait_for(|k| *k).await.is_err() {
                std::future::pending::<()>().await;
            }
        },
        h.seal,
    ));
    core.state.lock().unwrap().attach(&me);

    let (mut parser, mut open) = (Parser::new(core.max_frame), h.open);
    let mut batch = Batch::default();
    loop {
        let n = tokio::select! {
            r = fill(&mut rd, &mut parser, &mut open) => r,
            _ = killed.wait_for(|k| *k) => break,
        };
        if !matches!(n, Ok(n) if n > 0) {
            break;
        }
        let (res, dials, drains) = {
            let mut st = core.state.lock().unwrap();
            let res = parser.parse(|f| st.route(&me, f, &mut batch));
            (res, st.take_dials(), std::mem::take(&mut st.drains))
        };
        batch.flush();
        spawn_dials(core, dials);
        spawn_drains(core, drains);
        if res.is_err() {
            break;
        }
    }
    let dials = {
        let mut st = core.state.lock().unwrap();
        st.disconnect(&me);
        st.take_dials()
    };
    spawn_dials(core, dials);
    me
}
