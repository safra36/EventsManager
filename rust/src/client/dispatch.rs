use super::handler::{isolate, Isolated};
use super::{Error, Inner};
use crate::dedup::Dedup;
use crate::frame::{body_of, encode_into, rid_of, topic_of, Parser, CLUSTER, ERR, PUB, PUB_ID, REDIRECT, REQ, RES};
use crate::noise::{fill, Opener};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::mpsc::WeakUnboundedSender;

type Out = WeakUnboundedSender<Vec<u8>>;

// State a reader carries across the frames of one read
struct Read<'a> {
    replies: Vec<u8>,
    out: &'a Out,
    gen: u64,
    dedup: &'a mut Dedup,
}

fn reply_into(buf: &mut Vec<u8>, rid: u32, r: Result<Vec<u8>, String>) {
    let _ = match r {
        Ok(b) => encode_into(buf, RES, rid, "", &b),
        Err(e) => encode_into(buf, ERR, rid, "", e.as_bytes()),
    };
}

// Only a weak sender is held here so close() can end the writer while the read side is still open
pub async fn read_loop(inner: Arc<Inner>, mut rd: OwnedReadHalf, out: Out, gen: u64, mut open: Option<Opener>) {
    let mut parser = Parser::new(inner.opts.max_frame);
    loop {
        if !matches!(fill(&mut rd, &mut parser, &mut open).await, Ok(n) if n > 0) {
            break;
        }
        // Handlers are polled once with this task's context so ones that finish immediately need no task of their own.
        // Dedup is locked once per read rather than per message, and never held across an await.
        let (res, replies) = poll_fn(|cx| {
            let mut dedup = inner.dedup.lock().unwrap();
            let mut r = Read { replies: Vec::new(), out: &out, gen, dedup: &mut dedup };
            let res = parser.parse(|f| inner.on_frame(f, cx, &mut r));
            Poll::Ready((res, r.replies))
        })
        .await;
        if let (false, Some(tx)) = (replies.is_empty(), out.upgrade()) {
            let _ = tx.send(replies);
        }
        if res.is_err() {
            break;
        }
    }
    inner.disconnected(gen);
}

impl Inner {
    fn on_frame(self: &Arc<Self>, f: &[u8], cx: &mut Context<'_>, r: &mut Read) -> bool {
        let ty = f[4];
        let rid = rid_of(f);
        if ty == RES || ty == ERR {
            let Some((p, _)) = self.link.lock().unwrap().pending.remove(&rid) else { return true };
            let b = body_of(f);
            let _ = p.send(match ty {
                ERR => Err(Error::Remote(String::from_utf8_lossy(b).into_owned())),
                _ => Ok(b.to_vec()),
            });
            return true;
        }
        if ty == CLUSTER {
            self.brokers.lock().unwrap().update(body_of(f));
            return true;
        }
        if ty == REDIRECT {
            self.redirected(String::from_utf8_lossy(topic_of(f)).into_owned(), r.gen);
            return true;
        }
        let h = std::str::from_utf8(topic_of(f)).ok().and_then(|t| self.handler(t));
        match (ty, h.as_ref()) {
            (REQ, None) => reply_into(&mut r.replies, rid, Err("no handler".into())),
            (REQ, Some(h)) => {
                let mut fut = isolate(h, body_of(f).to_vec());
                match Pin::new(&mut fut).poll(cx) {
                    Poll::Ready(res) => reply_into(&mut r.replies, rid, res),
                    Poll::Pending => {
                        let out = r.out.clone();
                        tokio::spawn(async move {
                            let mut b = Vec::new();
                            reply_into(&mut b, rid, fut.await);
                            if let Some(tx) = out.upgrade() {
                                let _ = tx.send(b);
                            }
                        });
                    }
                }
            }
            (PUB, Some(h)) => {
                let Some((id, args)) = body_of(f).split_first_chunk::<PUB_ID>() else { return true };
                if !r.dedup.seen(*id, rid) {
                    self.run(isolate(h, args.to_vec()), cx);
                }
            }
            _ => {}
        }
        true
    }

    // Not rethrown: handler failures on events are reported, never allowed to take the client down
    fn run(&self, mut fut: Isolated, cx: &mut Context<'_>) {
        match Pin::new(&mut fut).poll(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(e)) => (self.opts.on_error)(e),
            Poll::Pending => {
                let on_error = self.opts.on_error.clone();
                tokio::spawn(async move {
                    if let Err(e) = fut.await {
                        on_error(e);
                    }
                });
            }
        }
    }
}
