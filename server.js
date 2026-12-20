const { T, REROUTED, encode, ridOf, topicOf, bodyOf, Parser } = require('./frame')
const { listen, onData, send } = require('./transport')
const { createCluster } = require('./cluster')
const { createTopics } = require('./topics')
const { createDrain } = require('./drain')

// The server only reads headers and forwards the original bytes; payloads are never decoded.
// Sockets flagged `broker` are links to other brokers in the cluster; everything else is a client.
const createServer = ({
  port,
  host,
  maxFrame,
  maxBuffered = 64 << 20,
  maxConnections = 10000,
  pendingTtl = 60000,
  authorize = () => true,
  cluster: clusterOpts,
  ...security
}) => {
  const topics = createTopics((t, count) => cluster.interest(t, count))
  const pending = new Map() // server rid -> { from, rid, to, at }
  const clients = new Set()
  const stats = { frames: 0, bytes: 0 }
  let next = 0

  const out = (s, f) => {
    // A peer that can't keep up is dropped rather than buffered without bound
    if (s.writableLength > maxBuffered) return s.destroy()
    s.frames++
    s.bytes += f.length
    send(s, f)
  }
  const fail = (s, rid, msg) => out(s, encode(T.ERR, rid, '', msg))
  const allowed = (s, op, t) => s.broker || authorize(s.identity, op, t)

  const drain = createDrain(pending, topics)

  const route = (s, f) => {
    stats.frames++
    stats.bytes += f.length
    s.frames++
    s.bytes += f.length
    const type = f[4] & ~REROUTED
    if (type === T.RES || type === T.ERR) {
      const id = ridOf(f)
      const p = pending.get(id)
      // Only the peer the request was sent to may answer it
      if (!p || p.to !== s) return
      pending.delete(id)
      f.writeUInt32BE(p.rid, 5)
      return out(p.from, f)
    }
    if (type === T.DRAIN) return s.broker ? s.destroy() : drain(s)
    if (type === T.PEER || type === T.LOAD) return cluster.frame(s, f)
    // Without encryption a peer can't be told from a client until its PEER frame, so it may get client greetings
    if (type === T.CLUSTER || type === T.REDIRECT) return
    const t = topicOf(f)
    if (type === T.SUB) return allowed(s, 'on', t) && topics.sub(s, t, s.broker ? Number(bodyOf(f)) || 1 : 1)
    if (type === T.UNSUB) return topics.unsub(s, t)
    if (type === T.PUB) {
      const l = topics.get(t)
      // Messages from a peer are only delivered locally, so nothing crosses more than one broker hop
      if (l && allowed(s, 'emit', t)) for (const c of l) if (c !== s && !(s.broker && c.broker)) out(c, f)
      return
    }
    if (type !== T.REQ) return s.destroy()
    if (!allowed(s, 'call', t)) return fail(s, ridOf(f), 'forbidden')
    const l = topics.get(t)
    // From a client: local, then another broker, then a draining local as last resort. From a peer it
    // never goes back out, except once when our handler has just left; a draining local comes after that.
    let c = l && topics.pick(l, s, s.broker ? [0] : [0, 1, 2])
    if (!c && l && s.broker) {
      if (!(f[4] & REROUTED) && (c = topics.pick(l, s, [1]))) f[4] |= REROUTED
      else c = topics.pick(l, s, [2])
    }
    if (!c) return fail(s, ridOf(f), `no handler for ${t}`)
    if (!c.broker) f[4] &= ~REROUTED
    next = (next + 1) >>> 0
    pending.set(next, { from: s, rid: ridOf(f), to: c, at: Date.now() })
    f.writeUInt32BE(next, 5)
    out(c, f)
  }

  // Handlers that never answer would otherwise leak pending entries
  const sweep = setInterval(() => {
    const old = Date.now() - pendingTtl
    for (const [id, p] of pending) {
      if (p.at > old) break
      pending.delete(id)
      fail(p.from, p.rid, 'timeout')
    }
  }, Math.max(pendingTtl / 4, 50)).unref()

  const attach = (s) => {
    s.setNoDelay(true)
    s.topics = new Set()
    s.frames = 0
    s.bytes = 0
    const parser = new Parser((f) => route(s, f), maxFrame)
    onData(s, (c) => parser.push(c))
    s.on('error', () => {})
    s.on('close', () => {
      clients.delete(s)
      for (const t of s.topics) topics.unsub(s, t)
      for (const [id, p] of pending) {
        if (p.to === s) fail(p.from, p.rid, 'handler disconnected')
        if (p.to === s || p.from === s) pending.delete(id)
      }
      if (s.broker) cluster.closed(s)
    })
    if (s.broker) return
    s.since = Date.now()
    clients.add(s)
    cluster.welcome(s)
  }

  const server = listen({ ...security, clusterPsk: clusterOpts && clusterOpts.psk }, attach)
  const cluster = createCluster(clusterOpts, { attach, clients, stats, localTopics: topics.local, insecure: !security.psk })
  server.maxConnections = maxConnections
  server.on('listening', () => cluster.start(server.address().port))
  server.on('close', () => {
    clearInterval(sweep)
    cluster.stop()
  })
  server.cluster = cluster
  server.listen(port, host)
  return server
}

module.exports = { createServer }
