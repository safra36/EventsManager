use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::frame::{encode, PUB, SUB};
use eventsmanager::noise::{dial, parse_key, Key, Psk};
use eventsmanager::server::{listen, Server, ServerOpts};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const K: Key = [7u8; 32];

async fn server(psk: Psk) -> Server {
    listen("127.0.0.1:0", ServerOpts { psk: Some(psk), ..Default::default() }).await.unwrap()
}

async fn client(s: &Server, key: Key, identity: &str) -> std::io::Result<Client> {
    let opts = ClientOpts { psk: Some(key), identity: identity.into(), ..Default::default() };
    Client::connect(&s.addr.to_string(), opts).await
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

// Windows resets rather than closes a socket that still had unread input, so either counts as closed
async fn assert_closed(mut s: TcpStream) {
    let mut buf = [0u8; 256];
    let r = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) => return Ok(()),
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
        }
    });
    if let Err(e) = r.await.expect("not closed") {
        assert!(matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted));
    }
}

fn collect(c: &Client, topic: &str) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    c.on(topic, move |b| {
        g.lock().unwrap().push(b);
        async { Ok(Vec::new()) }
    });
    got
}

#[test]
fn key_must_be_64_hex() {
    assert_eq!(parse_key(&"07".repeat(32)).unwrap(), K);
    assert!(parse_key("abcd").is_err());
    assert!(parse_key(&"zz".repeat(32)).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn happy_path_pubsub_and_rpc() {
    let s = server(Psk::Shared(K)).await;
    let (a, b) = (client(&s, K, "a").await.unwrap(), client(&s, K, "b").await.unwrap());
    let got = collect(&b, "t");
    b.on("add", |body| async move {
        let v: Vec<i64> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        Ok(serde_json::to_vec(&v.iter().sum::<i64>()).unwrap())
    });
    settle().await;
    a.emit("t", b"[1]").unwrap();
    assert_eq!(a.call("add", b"[1,2]").await.unwrap(), b"3");
    settle().await;
    assert_eq!(*got.lock().unwrap(), [b"[1]".to_vec()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_key_refused() {
    let s = server(Psk::Shared(K)).await;
    assert!(client(&s, [8u8; 32], "x").await.is_err());
    // The server must still serve correctly keyed clients afterwards
    let a = client(&s, K, "x").await.unwrap();
    assert!(a.call("nope", b"[]").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_identity_refused() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let opts = ServerOpts {
        psk: Some(Psk::Lookup(Arc::new(|id| (id == "alice").then_some(K)))),
        authorize: Some(Arc::new(move |id, _, _| {
            s2.lock().unwrap().push(id.map(str::to_string));
            true
        })),
        ..Default::default()
    };
    let s = listen("127.0.0.1:0", opts).await.unwrap();
    assert!(client(&s, K, "mallory").await.is_err());
    let a = client(&s, K, "alice").await.unwrap();
    collect(&a, "t");
    settle().await;
    // Lookup mode is the only one where the identity is trusted enough to reach authorize
    assert_eq!(*seen.lock().unwrap(), [Some("alice".to_string())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_client_dropped() {
    let s = server(Psk::Shared(K)).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    raw.write_all(&encode(SUB, 0, "t", b"").unwrap()).await.unwrap();
    raw.write_all(&encode(PUB, 0, "t", b"[1]").unwrap()).await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_record_closes() {
    let s = server(Psk::Shared(K)).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    let (mut seal, _) = dial(&mut raw, &K, "t").await.unwrap();
    let ok = seal.seal(&encode(SUB, 0, "t", b"").unwrap()).unwrap().to_vec();
    raw.write_all(&ok).await.unwrap();
    let mut bad = seal.seal(&encode(PUB, 0, "t", b"[1]").unwrap()).unwrap().to_vec();
    bad[4] ^= 1;
    raw.write_all(&bad).await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn large_frame_spans_records() {
    let s = server(Psk::Shared(K)).await;
    let (a, b) = (client(&s, K, "a").await.unwrap(), client(&s, K, "b").await.unwrap());
    let got = collect(&b, "big");
    b.on("echo", |body| async move { Ok(body) });
    settle().await;
    let body: Vec<u8> = (0..1 << 20).map(|i| b'a' + (i % 26) as u8).collect();
    a.emit("big", &body).unwrap();
    assert_eq!(a.call("echo", &body).await.unwrap(), body);
    settle().await;
    assert_eq!(*got.lock().unwrap(), [body]);
}
