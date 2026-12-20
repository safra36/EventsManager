// Its own test binary, so other tests running in parallel don't skew the load the brokers report
use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::noise::Psk;
use eventsmanager::server::{listen, ClusterOpts, Server, ServerOpts};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [0xaa; 32];

async fn broker(seed: Option<&Server>) -> Server {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let cluster = ClusterOpts {
        advertise: Some(addr.clone()),
        peers: seed.map(|s| s.addr.to_string()).into_iter().collect(),
        psk: Some([0xbb; 32]),
        interval: Duration::from_millis(200),
        rebalance: true,
        ..Default::default()
    };
    listen(&addr, ServerOpts { psk: Some(Psk::Shared(KEY)), cluster: Some(cluster), ..Default::default() }).await.unwrap()
}

fn spread(clients: &[Client]) -> HashMap<String, usize> {
    let mut n = HashMap::new();
    for c in clients {
        *n.entry(c.broker().unwrap_or_default()).or_default() += 1;
    }
    n
}

async fn until(what: &str, ms: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_millis(ms);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rebalance_spreads_clients_without_failed_calls() {
    let a = broker(None).await;
    let (b, c) = (broker(Some(&a)).await, broker(Some(&a)).await);
    until("mesh", 5000, || [&a, &b, &c].iter().all(|s| s.peers().len() == 2)).await;

    let opts = || ClientOpts { psk: Some(KEY), retry: Duration::from_millis(100), timeout: Duration::from_secs(3), ..Default::default() };
    let mut clients = Vec::new();
    for _ in 0..30 {
        clients.push(Client::connect(&a.addr.to_string(), opts()).await.unwrap());
    }
    for h in &clients[..10] {
        h.on("work", |body| async move {
            let v: Vec<i64> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            Ok((v[0] + 1).to_string().into_bytes())
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (stop, calls, failed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let lanes: Vec<_> = (0..20)
        .map(|_| {
            let (caller, stop, calls, failed) = (clients[29].clone(), stop.clone(), calls.clone(), failed.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    calls.fetch_add(1, Ordering::Relaxed);
                    match caller.call("work", b"[1]").await {
                        Ok(r) if r == b"2" => {}
                        r => {
                            failed.fetch_add(1, Ordering::Relaxed);
                            eprintln!("failed call: {r:?}");
                        }
                    }
                }
            })
        })
        .collect();
    until("rebalance", 15000, || {
        let n = spread(&clients);
        n.len() == 3 && n.values().all(|&v| v >= 7)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.store(true, Ordering::Relaxed);
    for l in lanes {
        l.await.unwrap();
    }
    let (calls, failed) = (calls.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));
    println!("distribution {:?} calls {calls} failed {failed}", spread(&clients));
    assert_eq!(failed, 0);

    let d = broker(Some(&a)).await;
    let d_addr = d.addr.to_string();
    until("new broker gets clients", 15000, || spread(&clients).get(&d_addr).is_some_and(|&n| n >= 4)).await;
    println!("after 4th broker {:?}", spread(&clients));
    clients.iter().for_each(|c| c.close());
    [a, b, c, d].iter().for_each(|s| s.kill());
}
