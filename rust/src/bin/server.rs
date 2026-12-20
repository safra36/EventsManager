use eventsmanager::noise::{parse_key, Psk};
use eventsmanager::server::{listen, ClusterOpts, ServerOpts};
use std::env::var;
use std::time::Duration;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port = args.next().unwrap_or_else(|| "4200".into());
    let host = args.next().unwrap_or_else(|| "127.0.0.1".into());
    let key = |name| var(name).ok().map(|h| parse_key(&h).unwrap_or_else(|e| panic!("{name}: {e}")));
    let psk = key("BUS_PSK").map(Psk::Shared);
    let (peers, advertise) = (var("BUS_PEERS").ok(), var("BUS_ADVERTISE").ok());
    let cluster = (peers.is_some() || advertise.is_some()).then(|| ClusterOpts {
        advertise,
        peers: peers.unwrap_or_default().split(',').filter(|a| !a.is_empty()).map(str::to_string).collect(),
        psk: key("BUS_CLUSTER_PSK"),
        capacity: var("BUS_CAPACITY").ok().map_or(1.0, |c| c.parse().expect("BUS_CAPACITY")),
        interval: var("BUS_INTERVAL").ok().map_or(Duration::from_secs(1), |ms| Duration::from_millis(ms.parse().expect("BUS_INTERVAL"))),
        rebalance: var("BUS_REBALANCE").map_or(true, |v| v != "0"),
    });
    let s = listen(&format!("{host}:{port}"), ServerOpts { psk, cluster, ..Default::default() }).await.expect("listen");
    println!("listening {}", s.addr.port());
    std::future::pending::<()>().await;
}
