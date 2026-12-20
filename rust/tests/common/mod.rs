#![allow(dead_code)]
use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::server::{listen, ClusterOpts, Server, ServerOpts};
use std::collections::HashMap;
use std::time::Duration;

// Plain-TCP broker with a 200 ms cluster interval, advertising the address it actually listens on
pub async fn broker(seed: Option<&Server>, capacity: f64) -> Server {
    broker_with(seed, capacity, true).await
}

pub async fn broker_with(seed: Option<&Server>, capacity: f64, rebalance: bool) -> Server {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let cluster = ClusterOpts {
        advertise: Some(addr.clone()),
        peers: seed.map(|s| s.addr.to_string()).into_iter().collect(),
        interval: Duration::from_millis(200),
        capacity,
        rebalance,
        ..Default::default()
    };
    listen(&addr, ServerOpts { cluster: Some(cluster), ..Default::default() }).await.unwrap()
}

pub async fn client(s: &Server) -> Client {
    let opts = ClientOpts { retry: Duration::from_millis(100), timeout: Duration::from_secs(3), ..Default::default() };
    Client::connect(&s.addr.to_string(), opts).await.unwrap()
}

pub async fn wait(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

pub fn spread(clients: &[Client]) -> HashMap<String, usize> {
    let mut n = HashMap::new();
    for c in clients {
        *n.entry(c.broker().unwrap_or_default()).or_default() += 1;
    }
    n
}
