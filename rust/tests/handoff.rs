// Caller on C; handlers start on A and get redirected away while C keeps calling (cross-broker path)
mod common;
use common::{broker, client, wait};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[tokio::test(flavor = "multi_thread")]
async fn handlers_move_without_failed_calls() {
    let a = broker(None, 1.0).await;
    let (_b, c) = (broker(Some(&a), 1.0).await, broker(Some(&a), 1.0).await);
    wait(800).await;
    let mut handlers = Vec::new();
    for _ in 0..5 {
        let h = client(&a).await;
        h.on("svc", |b| async move {
            let v: Vec<i64> = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
            Ok((v[0] * 2).to_string().into_bytes())
        });
        handlers.push(h);
    }
    let mut idle = Vec::new();
    for _ in 0..25 {
        idle.push(client(&a).await);
    }
    let caller = client(&c).await;
    wait(400).await;

    let (stop, calls, failed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let errs: Arc<Mutex<Vec<String>>> = Arc::default();
    let lanes: Vec<_> = (0..20)
        .map(|_| {
            let (caller, stop, calls, failed, errs) = (caller.clone(), stop.clone(), calls.clone(), failed.clone(), errs.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    calls.fetch_add(1, Ordering::Relaxed);
                    match caller.call("svc", b"[2]").await {
                        Ok(r) if r == b"4" => {}
                        r => {
                            failed.fetch_add(1, Ordering::Relaxed);
                            errs.lock().unwrap().push(format!("{r:?}"));
                        }
                    }
                }
            })
        })
        .collect();
    wait(6000).await;
    stop.store(true, Ordering::Relaxed);
    for l in lanes {
        l.await.unwrap();
    }
    let a_addr = a.addr.to_string();
    let moved = handlers.iter().filter(|h| h.broker().is_some_and(|b| b != a_addr)).count();
    let (calls, failed) = (calls.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));
    let mut errs = errs.lock().unwrap().clone();
    errs.dedup();
    println!("handlers moved off A: {moved}/5, calls from C: {calls}, failed: {failed} {errs:?}");
    assert_eq!(failed, 0);
    assert!(moved > 0);
}
