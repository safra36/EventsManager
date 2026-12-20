mod brokers;
mod dispatch;
mod handler;
mod link;
mod opts;

use crate::dedup::Dedup;
use crate::frame::{encode, encode_prefixed, PUB, REQ, SUB, UNSUB};
pub use handler::{Handler, HandlerFuture, OnError};
pub use opts::{ClientOpts, Error};
use brokers::Brokers;
use handler::isolate;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::io;
use std::sync::{Arc, Mutex};
use link::Link;
use tokio::sync::oneshot;

struct Inner {
    brokers: Mutex<Brokers>,
    opts: ClientOpts,
    handlers: Mutex<HashMap<String, Handler>>,
    link: Mutex<Link>,
    next: AtomicU32,
    // Random per client instance, so subscribers can tell its messages apart across reconnects and redirects
    pub_id: [u8; 8],
    seq: AtomicU32,
    dedup: Mutex<Dedup>,
    closed: AtomicBool,
}

#[derive(Clone)]
pub struct Client(Arc<Inner>);

impl Client {
    pub async fn connect(addr: &str, opts: ClientOpts) -> io::Result<Client> {
        let seeds = if opts.servers.is_empty() { vec![addr.to_string()] } else { opts.servers.clone() };
        let inner = Inner {
            brokers: Mutex::new(Brokers::new(seeds)),
            opts,
            handlers: Mutex::default(),
            link: Mutex::default(),
            next: AtomicU32::new(0),
            pub_id: crate::rand::random().to_be_bytes(),
            seq: AtomicU32::new(0),
            dedup: Mutex::default(),
            closed: AtomicBool::new(false),
        };
        let c = Client(Arc::new(inner));
        let mut err = io::Error::other("no servers");
        let seeds = c.0.brokers.lock().unwrap().seeds();
        for a in seeds {
            match link::open(&c.0, &a).await {
                Ok(_) => return Ok(c),
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    pub fn on<F, Fut>(&self, topic: &str, f: F) -> &Self
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, String>> + Send + 'static,
    {
        let h: Handler = Arc::new(move |b| Box::pin(f(b)));
        if self.0.handlers.lock().unwrap().insert(topic.to_string(), h).is_none() {
            self.0.send(SUB, topic, b"");
        }
        self
    }

    pub fn off(&self, topic: &str) -> &Self {
        if self.0.handlers.lock().unwrap().remove(topic).is_some() {
            self.0.send(UNSUB, topic, b"");
        }
        self
    }

    pub fn emit(&self, topic: &str, body: &[u8]) -> Result<(), Error> {
        let seq = self.0.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut f = Vec::new();
        encode_prefixed(&mut f, PUB, seq, topic.as_bytes(), &self.0.pub_id, body).map_err(|e| Error::Invalid(e.to_string()))?;
        if let Some(h) = self.0.handler(topic) {
            let (fut, on_error) = (isolate(&h, body.to_vec()), self.0.opts.on_error.clone());
            tokio::spawn(async move {
                if let Err(e) = fut.await {
                    on_error(e);
                }
            });
        }
        if let Some(s) = &self.0.link.lock().unwrap().sock {
            let _ = s.send(f);
        }
        Ok(())
    }

    pub async fn call(&self, topic: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
        if let Some(h) = self.0.handler(topic) {
            return isolate(&h, body.to_vec()).await.map_err(Error::Remote);
        }
        let id = self.0.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let f = encode(REQ, id, topic, body).map_err(|e| Error::Invalid(e.to_string()))?;
        let (tx, rx) = oneshot::channel();
        {
            let mut l = self.0.link.lock().unwrap();
            let gen = l.gen;
            match &l.sock {
                Some(s) if s.send(f).is_ok() => l.pending.insert(id, (tx, gen)),
                _ => return Err(Error::Disconnected),
            };
        }
        match tokio::time::timeout(self.0.opts.timeout, rx).await {
            Ok(r) => r.unwrap_or(Err(Error::Disconnected)),
            Err(_) => {
                self.0.link.lock().unwrap().pending.remove(&id);
                Err(Error::Timeout)
            }
        }
    }

    // The broker currently in use, as host:port
    pub fn broker(&self) -> Option<String> {
        let l = self.0.link.lock().unwrap();
        l.sock.as_ref().map(|_| l.addr.clone())
    }

    pub fn close(&self) {
        self.0.closed.store(true, Ordering::Relaxed);
        self.0.link.lock().unwrap().sock = None;
    }
}

impl Inner {
    fn handler(&self, topic: &str) -> Option<Handler> {
        self.handlers.lock().unwrap().get(topic).cloned()
    }

    fn send(&self, ty: u8, topic: &str, body: &[u8]) {
        let (Ok(f), Some(s)) = (encode(ty, 0, topic, body), &self.link.lock().unwrap().sock) else { return };
        let _ = s.send(f);
    }
}
