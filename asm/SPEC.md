# EventsManager wire protocol (current, complete)

Single source of truth for the assembly implementation. The Node files in the repo root are the
reference implementation; when this document and the Node code disagree, the Node code wins. Say so.

## 1. Transport
- TCP. Every connection sets TCP_NODELAY, SO_SNDBUF = 4 MB and SO_RCVBUF = 4 MB. Windows' 64 KB default
  stalls writers behind slightly slower readers; this was measured to cost 1.5-3x throughput.
- Two modes, chosen per process: **plain** (no handshake) or **Noise** (section 3). Never mixed.
- After the transport is ready, both directions carry a byte stream of frames (section 2). In Noise mode
  the stream is split into encrypted records (section 3.4); record boundaries are unrelated to frames.

## 2. Frames
```
u32be len        number of bytes after this field (so total = len + 4); valid range 6 .. maxFrame
u8    type       low 7 bits = frame type; bit 0x80 = REROUTED (only ever on REQ, only between brokers)
u32be rid
u8    topicLen   0..255
      topic      topicLen bytes, UTF-8
      body       the rest
```
- Reject (close the connection) when: len + 4 < 10, len + 4 > maxFrame (default 16 MiB), or
  topicLen > len + 4 - 10. A server also closes on a frame type it doesn't know (see each type).
- Writers batch: all frames queued for a connection are written together (cork per event-loop turn).

| type | name | sent by | rid | topic | body |
|---|---|---|---|---|---|
| 1 | SUB | client->broker | 0 | topic | client: ignored (send empty). broker->broker: ASCII decimal handler count, e.g. `4` |
| 2 | UNSUB | client->broker, broker->broker | 0 | topic | empty |
| 3 | PUB | client->broker->client | publisher sequence number | topic | 8-byte publisher id, then payload |
| 4 | REQ | client->broker->client | request id | topic | payload |
| 5 | RES | client->broker->client | request id | empty | result payload ('' = no value) |
| 6 | ERR | anyone | request id | empty | UTF-8 error message |
| 7 | PEER | broker<->broker | 0 | sender's advertise address `host:port` | JSON array of address strings |
| 8 | CLUSTER | broker->client | 0 | empty | JSON array (<= 3) of address strings |
| 9 | REDIRECT | broker->client | 0 | target broker address | empty |
| 10 | DRAIN | client->broker | 0 | empty | empty |
| 11 | LOAD | broker<->broker | 0 | empty | JSON `[load, capacity]`, numbers may be fractional, e.g. `[3.25,1]` |

Payloads of PUB/REQ are JSON arrays of call arguments, RES a JSON value; brokers never parse them.

## 3. Noise (when a PSK is configured)
Protocol `Noise_NNpsk0_25519_AESGCM_SHA256`, Noise spec rev 34. Test vector: go/bus/noise_vector_test.go.

### 3.1 Keys
- A PSK is exactly 32 bytes, configured as 64 hex chars. Anything else is a startup error.
- Brokers have a **client key** and an optional separate **cluster key** for broker-to-broker links.

### 3.2 Handshake (client = initiator, server = responder)
```
hello    = u8 idLen || identity (UTF-8, <= 255 bytes; client default "client"; brokers use "@broker")
prologue = ASCII "eventsmanager/1" || hello
C -> S : hello || u16be(len m1) || m1        m1 = "psk, e" + EncryptAndHash(empty)  -> 48 bytes
S -> C : u16be(len m2) || m2                 m2 = "e, ee" + EncryptAndHash(empty)   -> 48 bytes
```
- Symmetric state: protocol name is exactly 32 bytes, so h = name (not hashed), ck = h, then MixHash(prologue).
- Initiator m1: `psk` -> MixKeyAndHash(psk); `e` -> generate ephemeral, MixHash(e.pub) AND MixKey(e.pub)
  (psk handshake rule); EncryptAndHash(empty).
- Responder m2: `e` -> same as above with its own ephemeral; `ee` -> MixKey(DH(e, re)); EncryptAndHash(empty).
- HKDF(ck, ikm, n): t = HMAC-SHA256(ck, ikm); o1 = HMAC(t, 0x01); o2 = HMAC(t, o1 || 0x02); o3 = HMAC(t, o2 || 0x03).
  MixKey: (ck, k) = HKDF(ck, ikm, 2), n = 0. MixKeyAndHash: (ck, th, k) = HKDF(ck, psk, 3), MixHash(th), n = 0.
- AES-256-GCM nonce = 4 zero bytes || u64be counter. During the handshake the AD is h; in transport the AD is empty.
- Split(): (k1, k2) = HKDF(ck, empty, 2). Initiator sends with k1 and receives with k2; responder the reverse.
- Server: read hello; identity `@broker` -> cluster key (no cluster key configured -> reject); otherwise the
  client key (or a per-identity lookup if implemented). Unknown -> close silently.
- Reject handshake messages > 1024 bytes. Any failure closes the TCP connection with no message.
  The server closes connections that haven't finished the handshake within 10 s.
- The client sends no frames before processing m2. The server may receive records right after m1 (keep leftover bytes).
- Ephemeral keys come from the OS CSPRNG (BCryptGenRandom), clamped per RFC 7748.

### 3.3 Constant time
X25519 ladder with a mask-based conditional swap and no secret-dependent branches or table indexes; GCM tag
comparison in constant time. Test vectors cannot detect timing leaks; review for them explicitly.

### 3.4 Records
```
record = u16be(len ct) || ct        ct = AES-256-GCM(k, n++, ad = empty, plaintext) incl. 16-byte tag, len(ct) <= 65535
```
- A flush seals everything queued for that connection into as few records as possible (<= 65519 plaintext each).
- Readers buffer partial records and decrypt in order; a decrypt failure closes the connection.

## 4. Broker
### 4.1 Per-connection state
`broker` flag (a link to another broker), `topics` set, frame/byte counters (in and out), `since` (accept time,
clients only), `draining`, `released`, `redirected`, `load` (clients: own load; links: last reported LOAD) and
`capacity` (links: last reported).

### 4.2 Topic table
topic -> { list of subscribed sockets (clients and links), `local` = count of non-released client subscribers,
per-link `weight` (handler count it reported) and `credit` (for weighted round-robin), round-robin cursor }.
- SUB from a client: add it if absent; `local += 1`; then **interest(topic, local)**.
- SUB from a link: weight = parsed decimal body, or 1 if empty or invalid or <= 0. If already present, only update the weight.
- UNSUB, or close: remove it; forget that link's weight and credit; for a client that isn't released, `local -= 1`
  and **interest(topic, local)**. Delete the topic entry when its list is empty.
- interest(topic, count): send to every link: count > 0 -> SUB with body = count in decimal; count == 0 -> UNSUB.
  Sent on every change of `local`, not only 0 <-> 1.

### 4.3 Routing
Count every received frame into the broker totals and the socket's counters. `type = byte & 0x7f`.
- **RES/ERR**: look up pending[rid]; ignore unless it exists and its `to` is this socket; delete it, rewrite the
  rid to the original, and send to `from`.
- **DRAIN**: from a link -> close the link; from a client -> drain (4.6).
- **PEER/LOAD** -> cluster (4.7). **CLUSTER/REDIRECT** received by a broker -> ignore.
- **SUB/UNSUB** -> topic table (authorization hook optional; skipped for links).
- **PUB**: for each subscriber except the sender: if the sender is a link, deliver only to clients (never link to
  link). Forward the original bytes unchanged.
- **REQ**: candidates via pick (4.4):
  - from a client: ranks 0, 1, 2 in order.
  - from a link: rank 0; if none and the REROUTED bit is clear, rank 1 and set REROUTED if one is found; if
    still none, rank 2.
  - none -> ERR `no handler for <topic>` with the request's rid.
  - Before sending to a client, clear REROUTED. Allocate a broker rid (u32 counter, wraps), store pending
    {from, rid, to, at}, rewrite the rid, and send.
- Any other type -> close the sender.
- Pending sweep every max(pendingTtl / 4, 50) ms (pendingTtl default 60 s): expired -> ERR `timeout` to `from`.
- On close: unsubscribe all its topics; pending with to == it -> ERR `handler disconnected` to `from` and delete;
  pending with from == it -> delete. A link close also runs cluster.closed (4.7).
- Output: before queueing to a socket, if its queued-but-unwritten bytes exceed maxBuffered (64 MiB), close it.
  Count every frame sent into that socket's counters.

### 4.4 Pick
rank(c) = 1 if c is a link, else 2 if c is draining, else 0. Never pick the sender.
- Ranks 0 and 2: round-robin over the topic's list with a shared cursor (advance the cursor, take the first
  entry of that rank).
- Rank 1: smooth weighted round-robin as in nginx: for each eligible link, credit += weight and total += weight;
  pick the link with the highest credit (the first one wins ties); then credit[picked] -= total.

### 4.5 Clients: welcome
After a client connection is ready, send CLUSTER (4.7).

### 4.6 Drain (client sent DRAIN)
Mark it draining; it keeps receiving everything and remains a rank-2 handler.
1. Every 25 ms check **covered**: every topic of the client has another subscriber that is a link or a
   non-draining client.
2. Once covered, wait 250 ms (linger), then **release**: for each of its topics `local -= 1` and
   interest(topic, local); mark it released (its later unsubscribe must not decrement again).
3. Every 25 ms check **idle**: no pending entry has it as `to` or `from`. Then close it gracefully (flush first).
- A deadline 10 s after DRAIN closes it at any step.

### 4.7 Cluster (only when cluster mode is configured)
Config: advertise address (default `127.0.0.1:<port>`), seed peers, cluster key, interval (default 1000 ms),
rebalance (default on), capacity (default 1).
- **known**: addr -> {fails, dialing}. **links**: addr -> live link socket.
- learn(addr): ignore self or known; add it and dial it.
- Dial: identity `@broker` with the cluster key (plain mode: no handshake); mark the socket as a link and
  record that this side dialed it. Once ready, attach it as a connection and send PEER(self, JSON of all known
  addresses). On close before registration (and not a duplicate): retry.
- retry(addr): `fails += 1`; if fails > 10 and the address is not a seed, forget it; otherwise dial again after `interval`.
- Receiving PEER(addr, list) on a socket:
  - Noise mode: only from a socket authenticated as `@broker`; otherwise close it.
  - Plain mode: a client socket sending PEER becomes a link and is removed from the client set.
  - If this side didn't dial it, reply PEER first. Then register:
    - addr == self -> close.
    - If another live link to addr exists: the winner is the link dialed by min(self, addr) (plain string
      comparison). Close the loser and mark it a duplicate so its close doesn't retry or unregister; if the
      loser is this socket, stop here.
    - Record the link (fails = 0, dialing = false); send it SUB(topic, local) for every topic with local > 0;
      learn every address in the list; send CLUSTER to all clients.
- LOAD from a link: store load = number or 0, capacity = number if > 0 else 1.
- Link closed (registered, current): remove it, send CLUSTER to all clients, retry.
- CLUSTER body: up to 3 link addresses with the lowest reported load, ties random.
- Tick every `interval`:
  - units(df, db, secs) = df / secs / 1000 + db / secs / 1e6
  - mine = (client count + units(broker frame delta, broker byte delta, interval / 1000)) / capacity
  - each client: load = 1 + units(its frame delta in+out, its byte delta in+out, interval / 1000)
  - send LOAD `[mine, capacity]` to every link (shortest decimal form; integers without ".0").
  - if rebalance: shed.
- **shed**: target = the link with the lowest load (none -> return).
  - unbalanced = mine > target.load * 1.2 + 1 / capacity.
  - n = max(1, floor(client count / 100)).
  - Walk clients oldest first. Stop when n have moved or it is no longer unbalanced. Skip draining, redirected,
    or younger than 10 x interval.
  - after = mine - c.load / capacity; there = target.load + c.load / target.capacity.
  - Skip if there >= after. Otherwise send REDIRECT(target addr), mark redirected, mine = after, target.load = there.

## 5. Client
- Options: servers (list of `host:port` seeds), psk + identity (Noise) or plain, call timeout (default 10 s),
  retry (default 1 s), maxFrame.
- Publisher id: 8 random bytes per client instance (kept across reconnects). Sequence: u32 that starts at 0;
  each emit increments it first, so the first PUB has rid 1. It wraps.
- **on(topic, handler)**: register; send SUB if connected. **off(topic)**: unregister; send UNSUB.
  Handlers serve both PUB and REQ.
- **emit(topic, payload)**: if a local handler exists, invoke it locally too; send PUB(seq, topic, id || payload).
- **call(topic, payload)**: a local handler -> call it directly. Otherwise not connected -> error
  `disconnected`; else rid = next u32, pending[rid] = {connection, deadline}, send REQ.
- Incoming:
  - RES/ERR -> settle pending.
  - PUB -> dedup, then the handler.
  - REQ -> the handler; reply RES (result) or ERR (message); no handler -> ERR `no handler`.
  - CLUSTER -> replace the advertised list.
  - REDIRECT(addr) -> move (below), only if it arrived on the current connection, addr is in the advertised list,
    and no move is in progress.
- Call timeouts: sweep every max(timeout / 4, 50) ms -> error `timeout`. A connection closing fails only its own
  pending calls (`disconnected`).
- **Dedup** (per publisher id): window 4096, bitmap indexed by seq & 4095, plus `top`.
  - Unknown publisher -> accept, top = seq, mark.
  - d = int32(seq - top). d > 0 -> clear bits top+1..seq (all if d >= 4096), top = seq, mark, accept.
  - d == 0, or -d >= 4096, or bit set -> duplicate. Else mark and accept.
  - Forget publishers not seen for 60 s. Cache the last publisher to skip the lookup. A PUB body < 8 bytes is ignored.
- **move(addr)**: open a new connection, send SUB for every handler, make it current (new emits and calls use it),
  then send DRAIN on the old one. The broker closes the old one when done; fallback: close it after timeout + 1 s.
- Connection lost (current): after retry * (0.5 + random), connect to a random address from advertised + seeds,
  excluding the one that died unless it is the only one; resubscribe. Skip if a move already reconnected.
- Initial connect: try seeds in random order; the first success wins.

## 6. Constants
maxFrame 16 MiB · maxBuffered 64 MiB · pendingTtl 60 s · handshake timeout 10 s · handshake message max 1024 ·
record plaintext max 65519 · socket buffers 4 MB · dedup window 4096, idle 60 s · drain poll 25 ms, linger
250 ms, deadline 10 s · cluster interval 1000 ms, retry after interval, forget non-seed after 10 failures ·
minimum client age before redirect 10 x interval · advertised peers 3 · hysteresis 1.2x + 1/capacity ·
shed per tick max(1, clients / 100).
