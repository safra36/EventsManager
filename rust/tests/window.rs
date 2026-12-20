// Publisher emits a numbered stream while it and the subscribers get redirected; nothing may be lost or doubled
mod common;
use common::{broker, client, spread, wait};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

type Seen = Arc<Mutex<HashMap<u64, u32>>>;

#[tokio::test(flavor = "multi_thread")]
async fn redirects_lose_and_duplicate_nothing() {
    let a = broker(None, 1.0).await;
    let (_b, _c) = (broker(Some(&a), 1.0).await, broker(Some(&a), 1.0).await);
    wait(800).await;
    let publisher = client(&a).await;
    wait(300).await;
    let (mut subs, mut seen) = (Vec::new(), Vec::<Seen>::new());
    for _ in 0..20 {
        let s = client(&a).await;
        let got = Seen::default();
        let g = got.clone();
        s.on("seq", move |b| {
            let n: Vec<u64> = serde_json::from_slice(&b).unwrap_or_default();
            *g.lock().unwrap().entry(n[0]).or_default() += 1;
            async { Ok(Vec::new()) }
        });
        subs.push(s);
        seen.push(got);
    }
    wait(300).await;

    let (start, mut n) = (Instant::now(), 0u64);
    while start.elapsed().as_millis() < 6000 {
        // 10 messages per elapsed millisecond, however coarse the timer is
        while n < start.elapsed().as_millis() as u64 * 10 {
            publisher.emit("seq", format!("[{n}]").as_bytes()).unwrap();
            n += 1;
        }
        wait(1).await;
    }
    wait(500).await;

    let (mut missing, mut dups) = (0, 0);
    for got in &seen {
        let got = got.lock().unwrap();
        for k in 0..n {
            match got.get(&k).copied().unwrap_or(0) {
                0 => missing += 1,
                c => dups += c - 1,
            }
        }
    }
    let a_addr = a.addr.to_string();
    let moved = subs.iter().filter(|s| s.broker().is_some_and(|b| b != a_addr)).count();
    let pub_moved = publisher.broker().is_some_and(|b| b != a_addr);
    println!(
        "published {n} x 20 subscribers, {moved} subscribers redirected (publisher redirected: {pub_moved}): missing {missing}, duplicates {dups}, spread {:?}",
        spread(&subs)
    );
    assert_eq!((missing, dups), (0, 0));
}
