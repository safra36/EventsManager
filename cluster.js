const { T, encode, topicOf, bodyOf, jsonList } = require('./frame')
const { dial, send, splitAddr, BROKER } = require('./transport')
const { shed, measure, units } = require('./rebalance')

const STUB = { start () {}, stop () {}, interest () {}, frame (s) { s.destroy() }, closed () {}, welcome () {} }
const ADVERTISED = 3
const MAX_FAILS = 10

const strings = (body) => jsonList(body).filter((a) => typeof a === 'string' && a.length < 256)
// LOAD body: [load per unit of capacity, capacity]
const loadOf = (body) => {
  const [load, cap] = jsonList(body)
  return [Number(load) || 0, Number(cap) > 0 ? Number(cap) : 1]
}

// Brokers form a full mesh: each knows every other, so any message is at most one broker hop away
const createCluster = (opts, core) => {
  if (!opts) return STUB
  const { peers: seeds = [], psk, advertise, interval = 1000, rebalance = true, capacity = 1 } = opts
  const known = new Map() // addr -> { fails, dialing }
  const links = new Map() // addr -> socket of the live link
  let self = advertise
  let timer = null
  let stopped = false
  let last = { frames: 0, bytes: 0 }

  const peerMsg = () => encode(T.PEER, 0, self, JSON.stringify([...known.keys()]))
  const toLinks = (f) => { for (const s of links.values()) send(s, f) }

  // The least loaded peers, so clients that fail over or get redirected spread toward spare capacity
  const advert = () => {
    const best = [...links].sort((a, b) => (a[1].load || 0) - (b[1].load || 0) || Math.random() - 0.5)
    return encode(T.CLUSTER, 0, '', JSON.stringify(best.slice(0, ADVERTISED).map(([a]) => a)))
  }
  const changed = () => {
    const f = advert()
    for (const c of core.clients) send(c, f)
  }

  const learn = (addr) => {
    if (addr === self || known.has(addr)) return
    known.set(addr, { fails: 0 })
    connect(addr)
  }

  const retry = (addr) => {
    const k = known.get(addr)
    if (stopped || !k) return
    if (++k.fails > MAX_FAILS && !seeds.includes(addr)) return known.delete(addr)
    setTimeout(connect, interval, addr)
  }

  const connect = (addr) => {
    const k = known.get(addr)
    if (stopped || !k || k.dialing || links.has(addr)) return
    k.dialing = true
    const [host, port] = splitAddr(addr)
    const [s, ready] = dial({ host, port, psk, identity: BROKER, insecure: !psk })
    s.broker = true
    s.dialed = addr
    s.on('error', () => {})
    s.once(ready, () => {
      core.attach(s)
      send(s, peerMsg())
    })
    s.on('close', () => {
      k.dialing = false
      if (!s.peer && !s.dup) retry(addr)
    })
  }

  const register = (s, addr, list) => {
    if (addr === self) return s.destroy()
    const cur = links.get(addr)
    if (cur && cur !== s) {
      // Both sides dialed at once: keep the link dialed by the smaller address so both ends agree
      const winner = self < addr ? self : addr
      const dialer = (x) => x.dialed ? self : addr
      const loser = dialer(cur) === winner && dialer(s) !== winner ? s : cur
      loser.dup = true
      loser.peer = null
      loser.destroy()
      if (loser === s) return
    }
    s.peer = addr
    links.set(addr, s)
    const k = known.get(addr) || { fails: 0 }
    k.fails = 0
    k.dialing = false
    known.set(addr, k)
    for (const [t, count] of core.localTopics()) send(s, encode(T.SUB, 0, t, String(count)))
    for (const a of list) learn(a)
    changed()
  }

  const frame = (s, f) => {
    // Without encryption there is no key to prove broker membership, so any socket may join
    if (!s.broker) {
      if (!core.insecure || f[4] !== T.PEER) return s.destroy()
      s.broker = true
      core.clients.delete(s)
    }
    if (f[4] === T.LOAD) {
      const [load, cap] = loadOf(bodyOf(f))
      s.load = load
      s.capacity = cap
      return
    }
    if (!s.dialed) send(s, peerMsg())
    register(s, topicOf(f), strings(bodyOf(f)))
  }

  const closed = (s) => {
    if (!s.peer || links.get(s.peer) !== s) return
    links.delete(s.peer)
    changed()
    retry(s.peer)
  }

  const tick = () => {
    // Divided by this broker's declared capacity so brokers of different speed are compared fairly
    const s = core.stats
    const mine = (core.clients.size + units(s.frames - last.frames, s.bytes - last.bytes, interval / 1000)) / capacity
    last = { ...s }
    measure(core.clients, interval)
    toLinks(encode(T.LOAD, 0, '', JSON.stringify([mine, capacity])))
    if (rebalance) shed(mine, capacity, links, core.clients, interval * 10)
  }

  return {
    start (port) {
      self = self || `127.0.0.1:${port}`
      for (const a of seeds) learn(a)
      timer = setInterval(tick, interval).unref()
    },
    stop () {
      stopped = true
      clearInterval(timer)
      for (const s of links.values()) s.destroy()
    },
    // SUB to peers carries how many local handlers we have, so they can weight their calls to us
    interest: (t, count) => toLinks(count > 0 ? encode(T.SUB, 0, t, String(count)) : encode(T.UNSUB, 0, t)),
    frame,
    closed,
    welcome: (c) => send(c, advert()),
    peers: () => [...links.keys()]
  }
}

module.exports = { createCluster }
