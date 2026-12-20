mod common;
use common::{broker, client, spread, wait};

#[tokio::test(flavor = "multi_thread")]
async fn faster_broker_takes_more_clients() {
    let a = broker(None, 1.0).await;
    let b = broker(Some(&a), 3.0).await;
    wait(800).await;
    let mut clients = Vec::new();
    for _ in 0..40 {
        clients.push(client(&a).await);
    }
    wait(8000).await;
    let n = spread(&clients);
    let count = |s: &eventsmanager::server::Server| n.get(&s.addr.to_string()).copied().unwrap_or(0);
    let (on_a, on_b) = (count(&a), count(&b));
    println!("40 idle clients, A capacity 1: {on_a}, B capacity 3: {on_b}");
    assert!(on_b > on_a + 10, "B should end with clearly more");
}
