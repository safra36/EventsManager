use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::noise::{Key, Psk};
use eventsmanager::server::{listen, ClusterOpts, Server, ServerOpts};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Mode {
    psk: Option<Key>,
    cluster: Option<Key>,
}

const PLAIN: Mode = Mode { psk: None, cluster: None };
const NOISE: Mode = Mode { psk: Some([0xaa; 32]), cluster: Some([0xbb; 32]) };

async fn broker(m: Mode, peers: &[&Server]) -> Server {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let cluster = ClusterOpts {
        advertise: Some(addr.clone()),
        peers: peers.iter().map(|s| s.addr.to_string()).collect(),
        psk: m.cluster,
        interval: Duration::from_millis(200),
        rebalance: false,
        ..Default::default()
    };
    let opts = ServerOpts { psk: m.psk.map(Psk::Shared), cluster: Some(cluster), ..Default::default() };
    listen(&addr, opts).await.unwrap()
}

async fn client(m: Mode, s: &Server) -> Client {
    let opts = ClientOpts { psk: m.psk, retry: Duration::from_millis(100), timeout: Duration::from_secs(3), on_error: Arc::new(|_| {}), ..Default::default() };
    Client::connect(&s.addr.to_string(), opts).await.unwrap()
}

async fn until<F: Future<Output = bool>>(what: &str, ms: u64, mut f: impl FnMut() -> F) {
    let end = Instant::now() + Duration::from_millis(ms);
    while !f().await {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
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

fn answer(c: &Client, topic: &str, r: &'static [u8]) {
    c.on(topic, move |_| async move { Ok(r.to_vec()) });
}

async fn mesh(m: Mode) {
    let a_srv = broker(m, &[]).await;
    let (b_srv, c_srv) = (broker(m, &[&a_srv]).await, broker(m, &[&a_srv]).await);
    let all = [&a_srv, &b_srv, &c_srv];
    until("mesh", 5000, || async { all.iter().all(|s| s.peers().len() == 2) }).await;

    let (a, b, c) = (client(m, &a_srv).await, client(m, &b_srv).await, client(m, &c_srv).await);
    let got = [counter(&a, "t"), counter(&b, "t"), counter(&c, "t")];
    wait(300).await;
    let p = client(m, &b_srv).await;
    for i in 0..100 {
        p.emit("t", format!("[{i}]").as_bytes()).unwrap();
    }
    let counts = || got.iter().map(|n| n.load(Ordering::SeqCst)).collect::<Vec<_>>();
    until("fanout", 3000, || async { counts() == [100, 100, 100] }).await;
    wait(200).await;
    assert_eq!(counts(), [100, 100, 100], "each subscriber gets every message exactly once");

    answer(&c, "only-c", b"\"c1\"");
    wait(300).await;
    assert_eq!(a.call("only-c", b"[1]").await.unwrap(), b"\"c1\"");

    let a2 = client(m, &a_srv).await;
    answer(&a2, "who", b"\"A\"");
    answer(&c, "who", b"\"C\"");
    wait(300).await;
    for _ in 0..20 {
        assert_eq!(a.call("who", b"[]").await.unwrap(), b"\"A\"", "the local handler is preferred");
    }

    let bh = client(m, &b_srv).await;
    answer(&bh, "svc", b"\"ok\"");
    wait(300).await;
    assert_eq!(a.call("svc", b"[]").await.unwrap(), b"\"ok\"");
    b_srv.kill();
    until("failover", 5000, || async { a.call("svc", b"[]").await.is_ok_and(|r| r == b"\"ok\"") }).await;
    for x in [a, b, c, p, a2, bh] {
        x.close();
    }
    all.iter().for_each(|s| s.kill());
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_mesh_pubsub_rpc_failover() {
    mesh(PLAIN).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn noise_mesh_pubsub_rpc_failover() {
    mesh(NOISE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_key_cannot_claim_broker() {
    let a = broker(NOISE, &[]).await;
    let opts = ClientOpts { psk: NOISE.psk, identity: "@broker".into(), ..Default::default() };
    assert!(Client::connect(&a.addr.to_string(), opts).await.is_err());
    a.kill();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_cluster_key_cannot_join() {
    let a = broker(NOISE, &[]).await;
    let e = broker(Mode { cluster: Some([0xcc; 32]), ..NOISE }, &[&a]).await;
    wait(800).await;
    assert_eq!(a.peers().len() + e.peers().len(), 0);
    a.kill();
    e.kill();
}
