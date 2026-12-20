use eventsmanager::client::{Client, ClientOpts, Error};
use eventsmanager::server::{listen, Server, ServerOpts};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

async fn server(opts: ServerOpts) -> Server {
    listen("127.0.0.1:0", opts).await.unwrap()
}

async fn client(s: &Server, opts: ClientOpts) -> Client {
    Client::connect(&s.addr.to_string(), opts).await.unwrap()
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

fn counter(c: &Client, topic: &str) -> Arc<AtomicUsize> {
    let n = Arc::new(AtomicUsize::new(0));
    let m = n.clone();
    c.on(topic, move |_| {
        m.fetch_add(1, Ordering::SeqCst);
        async { Ok(Vec::new()) }
    });
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn fanout_excludes_sender() {
    let s = server(ServerOpts::default()).await;
    let (a, b, c) = (client(&s, Default::default()).await, client(&s, Default::default()).await, client(&s, Default::default()).await);
    let (na, nb, nc) = (counter(&a, "t"), counter(&b, "t"), counter(&c, "t"));
    settle().await;
    a.emit("t", b"[1]").unwrap();
    settle().await;
    // The sender only sees its own local call, never an echo from the broker
    let got = [na.load(Ordering::SeqCst), nb.load(Ordering::SeqCst), nc.load(Ordering::SeqCst)];
    assert_eq!(got, [1, 1, 1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn round_robin_across_handlers() {
    let s = server(ServerOpts::default()).await;
    let (a, b, c) = (client(&s, Default::default()).await, client(&s, Default::default()).await, client(&s, Default::default()).await);
    b.on("rr", |_| async { Ok(b"\"b\"".to_vec()) });
    c.on("rr", |_| async { Ok(b"\"c\"".to_vec()) });
    settle().await;
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(a.call("rr", b"[]").await.unwrap());
    }
    assert_eq!(seen.iter().filter(|r| r == &b"\"b\"").count(), 2);
    assert_eq!(seen.iter().filter(|r| r == &b"\"c\"").count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn thousand_concurrent_calls() {
    let s = server(ServerOpts::default()).await;
    let (a, b) = (client(&s, Default::default()).await, client(&s, Default::default()).await);
    b.on("add", |body| async move {
        let v: Vec<i64> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        Ok(serde_json::to_vec(&v.iter().sum::<i64>()).unwrap())
    });
    settle().await;
    let calls: Vec<_> = (0..1000i64)
        .map(|i| {
            let a = a.clone();
            tokio::spawn(async move { (i, a.call("add", format!("[{i},1]").as_bytes()).await) })
        })
        .collect();
    for c in calls {
        let (i, r) = c.await.unwrap();
        assert_eq!(r.unwrap(), (i + 1).to_string().into_bytes());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_errors_reach_caller() {
    let s = server(ServerOpts::default()).await;
    let errors = Arc::new(AtomicUsize::new(0));
    let e = errors.clone();
    let on_error = Arc::new(move |_: String| {
        e.fetch_add(1, Ordering::SeqCst);
    });
    let a = client(&s, Default::default()).await;
    let b = client(&s, ClientOpts { on_error, ..Default::default() }).await;
    b.on("boom", |_| async { Err::<Vec<u8>, _>("boom".to_string()) });
    b.on("panic", |_| -> std::future::Ready<Result<Vec<u8>, String>> { panic!("kaboom") });
    settle().await;
    assert_eq!(a.call("boom", b"[]").await, Err(Error::Remote("boom".into())));
    assert_eq!(a.call("panic", b"[]").await, Err(Error::Remote("kaboom".into())));
    a.emit("panic", b"[]").unwrap();
    settle().await;
    assert_eq!(errors.load(Ordering::SeqCst), 1);
    assert_eq!(a.call("boom", b"[]").await, Err(Error::Remote("boom".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_handler() {
    let s = server(ServerOpts::default()).await;
    let a = client(&s, Default::default()).await;
    assert_eq!(a.call("nope", b"[]").await, Err(Error::Remote("no handler for nope".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn timeouts() {
    let s = server(ServerOpts { pending_ttl: Duration::from_millis(200), ..Default::default() }).await;
    let fast = ClientOpts { timeout: Duration::from_millis(100), ..Default::default() };
    let (a, b) = (client(&s, fast).await, client(&s, Default::default()).await);
    let c = client(&s, Default::default()).await;
    b.on("hang", |_| std::future::pending());
    settle().await;
    assert_eq!(a.call("hang", b"[]").await, Err(Error::Timeout));
    // The broker's TTL sweep answers when the caller is willing to wait longer than the TTL
    assert_eq!(c.call("hang", b"[]").await, Err(Error::Remote("timeout".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_disconnect_mid_call() {
    let s = server(ServerOpts::default()).await;
    let (a, b) = (client(&s, Default::default()).await, client(&s, Default::default()).await);
    b.on("hang", |_| std::future::pending());
    settle().await;
    let call = tokio::spawn(async move { a.call("hang", b"[]").await });
    settle().await;
    b.close();
    assert_eq!(call.await.unwrap(), Err(Error::Remote("handler disconnected".into())));
}
