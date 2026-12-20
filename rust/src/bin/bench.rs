use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::noise::parse_key;
use std::fmt::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MSGS: usize = 500_000;
const CALLS: usize = 200_000;
const WINDOW: usize = 1000;
const LATENCY: usize = 10_000;

fn commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn rate(n: usize, t: Instant) -> String {
    commas((n as f64 / t.elapsed().as_secs_f64()).round() as u64)
}

fn pct(mut ts: Vec<f64>) -> String {
    ts.sort_by(f64::total_cmp);
    let at = |q: f64| ts[(ts.len() as f64 * q) as usize];
    format!("p50 {:.0}µs  p99 {:.0}µs", at(0.5), at(0.99))
}

fn micros(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e6
}

async fn pubsub(a: &Client, b: &Client) -> String {
    let (n, done) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let d = done.clone();
    b.on("tick", move |_| {
        if n.fetch_add(1, Ordering::Relaxed) + 1 == MSGS {
            d.notify_one();
        }
        async { Ok(Vec::new()) }
    });
    // Started before the 50ms subscribe grace period, as bench.js does
    let t = Instant::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut body = String::new();
    for i in 0..MSGS {
        body.clear();
        let _ = write!(body, "[{i}]");
        a.emit("tick", body.as_bytes()).unwrap();
        if i % 10_000 == 9_999 {
            tokio::task::yield_now().await;
        }
    }
    done.notified().await;
    rate(MSGS, t)
}

async fn rpc(a: &Client) -> String {
    let sent = Arc::new(AtomicUsize::new(0));
    let t = Instant::now();
    let lanes: Vec<_> = (0..WINDOW)
        .map(|_| {
            let (a, sent) = (a.clone(), sent.clone());
            tokio::spawn(async move {
                let mut ts = Vec::new();
                while sent.fetch_add(1, Ordering::Relaxed) < CALLS {
                    let s = Instant::now();
                    a.call("add", b"[1,2]").await.expect("call");
                    ts.push(micros(s));
                }
                ts
            })
        })
        .collect();
    let mut ts = Vec::with_capacity(CALLS);
    for l in lanes {
        ts.extend(l.await.unwrap());
    }
    let r = rate(CALLS, t);
    format!("{r} calls/s ({WINDOW} in flight), under load {}", pct(ts))
}

async fn latency(a: &Client) -> String {
    let mut ts = Vec::with_capacity(LATENCY);
    for _ in 0..LATENCY {
        let t = Instant::now();
        a.call("add", b"[1,2]").await.expect("call");
        ts.push(micros(t));
    }
    format!("{} (sequential)", pct(ts))
}

#[tokio::main]
async fn main() {
    let port = std::env::args().nth(1).expect("usage: bench <port>");
    let addr = format!("127.0.0.1:{port}");
    let psk = std::env::var("BUS_PSK").ok().map(|h| parse_key(&h).expect("BUS_PSK"));
    let mode = if psk.is_some() { "Noise PSK" } else { "plain TCP" };
    let opts = || ClientOpts { timeout: Duration::from_secs(60), psk, identity: "bench".into(), ..ClientOpts::default() };
    println!("rust {}, {} msgs, {} calls", env!("RUSTC_VERSION"), commas(MSGS as u64), commas(CALLS as u64));
    let (a, b) = tokio::join!(Client::connect(&addr, opts()), Client::connect(&addr, opts()));
    let (a, b) = (a.expect("connect"), b.expect("connect"));
    // Parsed and serialized with JSON on both sides, as the Node handler does
    b.on("add", |body| async move {
        let args: Vec<i64> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        serde_json::to_vec(&args.iter().sum::<i64>()).map_err(|e| e.to_string())
    });
    println!("\n{mode}, server on :{port}");
    println!("  pub/sub   {} msg/s", pubsub(&a, &b).await);
    println!("  rpc       {}", rpc(&a).await);
    println!("  latency   {}", latency(&a).await);
    a.close();
    b.close();
}
