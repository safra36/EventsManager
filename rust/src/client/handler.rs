use std::any::Any;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;
pub type Handler = Arc<dyn Fn(Vec<u8>) -> HandlerFuture + Send + Sync>;
pub type OnError = Arc<dyn Fn(String) + Send + Sync>;

// Panics are turned into errors: a remote peer could otherwise crash every subscriber by sending args that make a handler panic
pub enum Isolated {
    Running(HandlerFuture),
    Panicked(Option<String>),
}

pub fn isolate(h: &Handler, body: Vec<u8>) -> Isolated {
    match catch_unwind(AssertUnwindSafe(|| h(body))) {
        Ok(f) => Isolated::Running(f),
        Err(p) => Isolated::Panicked(Some(panic_message(p))),
    }
}

impl Future for Isolated {
    type Output = Result<Vec<u8>, String>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Isolated::Running(f) => catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(cx)))
                .unwrap_or_else(|p| Poll::Ready(Err(panic_message(p)))),
            Isolated::Panicked(m) => Poll::Ready(Err(m.take().unwrap_or_default())),
        }
    }
}

fn panic_message(p: Box<dyn Any + Send>) -> String {
    match p.downcast::<String>() {
        Ok(s) => *s,
        Err(p) => p.downcast_ref::<&str>().map_or("handler panicked", |s| s).to_string(),
    }
}
