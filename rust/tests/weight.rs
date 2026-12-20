// A caller with no local handler must spread calls by handler count, not by broker
mod common;
use common::{broker_with, client, wait};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread")]
async fn calls_are_weighted_by_handler_count() {
    let a = broker_with(None, 1.0, false).await;
    let (b, c) = (broker_with(Some(&a), 1.0, false).await, broker_with(Some(&a), 1.0, false).await);
    wait(800).await;
    let mut hs = vec![client(&a).await];
    for _ in 0..4 {
        hs.push(client(&b).await);
    }
    let counts: Vec<Arc<AtomicUsize>> = (0..5).map(|_| Arc::default()).collect();
    for (h, n) in hs.iter().zip(&counts) {
        let n = n.clone();
        h.on("svc", move |_| {
            n.fetch_add(1, Ordering::Relaxed);
            async { Ok(Vec::new()) }
        });
    }
    let caller = client(&c).await;
    wait(400).await;
    for _ in 0..100 {
        let batch: Vec<_> = (0..50).map(|_| tokio::spawn({
            let caller = caller.clone();
            async move { caller.call("svc", b"[]").await }
        })).collect();
        for r in batch {
            r.await.unwrap().unwrap();
        }
    }
    let n: Vec<usize> = counts.iter().map(|n| n.load(Ordering::Relaxed)).collect();
    println!("calls per handler (A, B, B, B, B): {n:?} -> A share {:.1}%", 100.0 * n[0] as f64 / 5000.0);
    assert!(n.iter().all(|&x| (900..=1100).contains(&x)), "each handler should get 20% +- 2%");
}
