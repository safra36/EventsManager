use eventsmanager::client::{Client, ClientOpts};
use eventsmanager::frame::{body_of, encode, rid_of, topic_of, Parser, PUB, REQ, SUB};
use eventsmanager::server::{listen, Server, ServerOpts};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn parser_one_byte_at_a_time() {
    let mut wire = encode(REQ, 7, "add", b"[1,2]").unwrap();
    wire.extend(encode(PUB, 0, "tick", b"[0]").unwrap());
    let mut p = Parser::new(1 << 20);
    let mut got = Vec::new();
    for b in wire {
        p.feed(&[b]);
        p.parse(|f| {
            got.push((f[4], rid_of(f), topic_of(f).to_vec(), body_of(f).to_vec()));
            true
        })
        .unwrap();
    }
    assert_eq!(got, [(REQ, 7, b"add".to_vec(), b"[1,2]".to_vec()), (PUB, 0, b"tick".to_vec(), b"[0]".to_vec())]);
}

#[test]
fn long_topic_is_an_error() {
    assert!(encode(PUB, 0, &"x".repeat(256), b"").is_err());
}

async fn server(max_frame: usize) -> Server {
    listen("127.0.0.1:0", ServerOpts { max_frame, ..Default::default() }).await.unwrap()
}

// Windows resets rather than closes a socket that still had unread input, so either counts as closed
async fn assert_closed(mut s: TcpStream) {
    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.expect("not closed");
    match r {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert!(matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn server_handles_byte_at_a_time() {
    let s = server(1 << 20).await;
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    let sub = Client::connect(&s.addr.to_string(), ClientOpts::default()).await.unwrap();
    sub.on("t", move |b| {
        g.lock().unwrap().push(b);
        async { Ok(Vec::new()) }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    raw.set_nodelay(true).unwrap();
    // PUB bodies start with an 8-byte publisher id; rid is its sequence number
    for b in encode(PUB, 1, "t", b"pubid123[\"hi\"]").unwrap() {
        raw.write_all(&[b]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(*got.lock().unwrap(), [b"[\"hi\"]".to_vec()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_frame_closes() {
    let s = server(1024).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    raw.write_all(&2000u32.to_be_bytes()).await.unwrap();
    raw.write_all(&[PUB, 0, 0, 0, 0, 1, b't']).await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_topic_len_closes() {
    let s = server(1024).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    let mut f = encode(PUB, 0, "t", b"").unwrap();
    f[9] = 5;
    raw.write_all(&f).await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_type_closes() {
    let s = server(1024).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    raw.write_all(&encode(12, 0, "t", b"").unwrap()).await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_eof_closes() {
    let s = server(1024).await;
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    raw.shutdown().await.unwrap();
    assert_closed(raw).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_consumer_is_dropped() {
    let s = listen("127.0.0.1:0", ServerOpts { max_buffered: 1 << 10, ..Default::default() }).await.unwrap();
    let mut slow = TcpStream::connect(s.addr).await.unwrap();
    slow.write_all(&encode(SUB, 0, "t", b"").unwrap()).await.unwrap();
    let a = Client::connect(&s.addr.to_string(), ClientOpts::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let body = vec![b'x'; 60 << 10];
    for _ in 0..1000 {
        a.emit("t", &body).unwrap();
    }
    let mut buf = vec![0u8; 1 << 20];
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while matches!(slow.read(&mut buf).await, Ok(n) if n > 0) {}
    });
    drained.await.expect("slow consumer was not dropped");
}
