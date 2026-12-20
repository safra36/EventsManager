# EventsManager

> **Proof of concept.** This is an experimental system built to explore the design (clustered pub/sub + RPC, Noise encryption, multi-language wire compatibility). It is not production-hardened, has no stability guarantees, and the wire format may change.

Tiny pub/sub + RPC bus over TCP, with wire-compatible Node, Go (`go/`), Rust (`rust/`) and pure x86-64 assembly (`asm/`, Windows) implementations. Mutually authenticated and encrypted with the Noise protocol (`Noise_NNpsk0_25519_AESGCM_SHA256`).

## Usage
```js
const { createServer, connect } = require('eventsmanager')

createServer({ port: 2000, psk: process.env.BUS_PSK })  // 64 hex chars: openssl rand -hex 32

const bus = await connect({ port: 2000, psk: process.env.BUS_PSK, identity: 'worker-1' })
bus.on('user.get', async (id) => db.find(id))  // subscriber + RPC handler
bus.emit('user.created', user)                 // publish to every subscriber
const u = await bus.call('user.get', 42)       // RPC, round-robined across handlers
```

Calls to a topic handled in the same process skip the network. Clients reconnect and resubscribe automatically; calls in flight during a disconnect reject.

## Cluster
```js
createServer({ port: 4001, psk, cluster: { psk: clusterKey, advertise: '10.0.0.1:4001', peers: ['10.0.0.2:4001'] } })
const bus = await connect({ servers: ['10.0.0.1:4001', '10.0.0.2:4001'], psk })
```
- Brokers find each other from one seed and form a full mesh (every broker links to every other), so any message is at most one broker hop away. Brokers can be mixed: Node, Go and Rust in one cluster.
- Each broker only tells its peers about topics that gain their first, or lose their last, local subscriber. A message crosses to another broker only if that broker has subscribers for it, and is then delivered only to its local clients.
- RPC calls go to a handler on the same broker if there is one; otherwise to a broker that has one.
- Clients receive up to 3 fallback brokers (least loaded first). If their broker dies they reconnect to one of them, at random and with jitter, and resubscribe.
- Load balancing: every second, brokers share a load figure (connections + messages/s ÷ 1000 + bytes/s ÷ 1 MB), divided by the broker's `capacity` (default 1; give faster brokers more, e.g. a Rust broker `capacity: 3`). Each broker also measures every client's own load. A broker clearly busier than its least loaded peer (more than 20% plus one connection) redirects a few clients there, oldest first, at most 1% of its clients per second. It only moves a client if the target would still be less loaded than itself afterwards, so a client carrying heavy traffic is never bounced back and forth. Clients connected for less than 10 seconds are never moved.
- Redirects lose nothing and fail nothing. The client connects and resubscribes to the new broker first, then drains the old one. The old broker keeps delivering to it, and keeps it as a last-resort RPC handler, until its subscriptions are visible from the new broker. A short linger later, the old broker withdraws its own interest, waits for every in-flight call to finish, and only then closes the link.
- No duplicates: every published message carries the publisher's id and a sequence number, and subscribers drop copies they have already seen (a 4096-message sliding window per publisher). Measured with a publisher and 13 of 20 subscribers redirected mid-stream, 10 runs: 0 missing, 0 duplicates.
- A request that reaches a broker whose handler has just left is passed on once to another broker that has one, so callers don't see "no handler" while handlers move.
- Calls that leave a broker are spread across the other brokers in proportion to how many handlers each has (each broker tells its peers its handler count per topic), so every handler gets an even share wherever it is connected.
- Brokers authenticate to each other with a separate cluster key, so a client holding the client key can't pose as a broker.

`PAIRS=16 node bench-cluster.js` (Node brokers, Noise, 16 client processes each running a caller and a handler, all on one 20-core laptop shared by brokers and clients):

| brokers | handler on same broker | handler on another broker |
|---|---|---|
| 1 | 553k calls/s | 553k calls/s |
| 2 | 922k | 390k |
| 3 | 1.20M | 562k |
| 4 | 1.26M (2.3×) | 712k (1.3×) |

Calls whose handler sits on another broker pass through two brokers, so they scale less. Keeping callers and handlers on the same broker is the fast path.

## Security
- `psk` is a 32-byte key (64 hex chars); anything shorter is rejected, so there is no password to guess offline.
- Both sides prove they hold the key in a Noise handshake (ephemeral X25519 + PSK), so a man in the middle can't read traffic or impersonate either side, and past sessions stay safe if the key leaks later (forward secrecy). All traffic is AES-256-GCM; a tampered record closes the connection.
- The same handshake is implemented in Node, Go and Rust (Rust uses the `snow` crate), so any client works with any server.
- Per-client keys: `psk: (identity) => keys[identity]` on the server, returning nothing to reject. The identity is bound into the handshake but sent in clear text, so don't put secrets in it.
- `authorize(identity, op, topic)` on the server, with `op` being `'on' | 'emit' | 'call'`, stops a client from registering as a handler for topics it shouldn't serve. Identity is only set with per-client keys; with one shared key it is `undefined`.
- A subscriber that throws is reported to `onError` (default `console.error`) instead of crashing the process.
- Plain TCP requires `insecure: true`.

## Benchmark
Every server works with every client. Each language's bench (`npm run bench`, `go run ./cmd/bench -port N`, `cargo run --release --bin bench N`, `asm/bin/bench.exe N`) runs against an already running server, with `BUS_PSK` set for Noise. Results below are encrypted (Noise) with dedup on, median of 3 interleaved runs: Windows 11 laptop (i7-12700H), localhost, 2 clients, tiny JSON payloads. Under load means 1000 RPCs in flight; sequential means one at a time.

| Server | Client | pub/sub msg/s | RPC calls/s | under load p50 / p99 | sequential p50 / p99 |
|---|---|---|---|---|---|
| node | node | 0.74M | 285k | 3.3 / 6.8 ms | 183 / 558 µs |
| node | go | 0.91M | 428k | 1.9 / 5.1 ms | 167 / 337 µs |
| node | rust | 1.37M | 599k | 1.5 / 3.9 ms | 154 / 359 µs |
| node | asm | 1.30M | 785k | 1.1 / 3.1 ms | 138 / 366 µs |
| go | node | 0.67M | 343k | 2.6 / 5.4 ms | 169 / 360 µs |
| go | go | 3.62M | 608k | 1.2 / 4.5 ms | 139 / 232 µs |
| go | rust | 2.79M | 889k | 1.1 / 2.0 ms | 122 / 214 µs |
| go | asm | 3.05M | 1.78M | 0.5 / 1.0 ms | 123 / 218 µs |
| rust | node | 0.74M | 320k | 2.9 / 5.3 ms | 143 / 404 µs |
| rust | go | 1.45M | 565k | 1.2 / 5.1 ms | 120 / 214 µs |
| rust | rust | 2.61M | 928k | 1.0 / 1.9 ms | 108 / 211 µs |
| rust | asm | 2.48M | 1.45M | 0.6 / 1.1 ms | 106 / 255 µs |
| asm | node | 0.73M | 341k | 2.7 / 5.7 ms | 141 / 375 µs |
| asm | go | 3.53M | 577k | 1.2 / 5.1 ms | 115 / 223 µs |
| asm | rust | 2.80M | 1.01M | 0.9 / 1.8 ms | 103 / 193 µs |
| asm | asm | 3.25M | 2.24M | 0.4 / 0.9 ms | 102 / 243 µs |

Node's encrypted sequential latency is inflated because each bench measures latency right after its load phases: measured on its own, a Node↔Node encrypted call takes ~200 µs (plain TCP ~120 µs), most of the difference being Node creating a new AES-GCM cipher object per record.

## Assembly implementation (`asm/`)
Broker, client library, bench and a role-based test tool (`emcli.exe`) in hand-written x86-64 assembly (MASM), with no C runtime: the only imports are `kernel32`, `ws2_32` and `bcrypt`. The broker has the full feature set (Noise, cluster, dedup-safe redirects, weighted routing) and is a 52 KB executable using ~6–12 MB of memory under load; the crypto (SHA-256, HMAC, AES-256-GCM, X25519, Noise) uses SHA-NI, AES-NI and PCLMULQDQ and passes the official test vectors (`asm/bin/cryptotest.exe`). Build with `asm/build-crypto.sh`, `asm/build.sh` and `asm/build-client.sh` (needs Visual Studio's `ml64`/`link` and the Windows SDK). Requires an x86-64 CPU with AES-NI, SHA-NI, BMI2 and ADX.

The client language sets most of the ceiling; real networks, larger payloads and more subscribers will lower all of these.
