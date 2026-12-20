const crypto = require('crypto')
const { T, HEAD, PUB_ID, encode, ridOf, topicOf, bodyOf, Parser } = require('./frame')
const { dial, onData, send, splitAddr } = require('./transport')
const { createBrokers } = require('./brokers')
const { createCalls } = require('./calls')
const { createDedup } = require('./dedup')

const connect = (opts) => {
  const { timeout = 10000, retry = 1000, maxFrame, onError = console.error } = opts
  const brokers = createBrokers(opts.servers || [`${opts.host || '127.0.0.1'}:${opts.port}`])
  const calls = createCalls(timeout)
  const dedup = createDedup()
  const handlers = new Map()
  const pubId = crypto.randomBytes(PUB_ID)
  let seq = 0
  let sock = null
  let closed = false
  let moving = false

  // Not rethrown: a remote peer could otherwise crash every subscriber by sending args that make a handler throw
  const invoke = (fn, args) => {
    try { fn(...args) } catch (e) { onError(e) }
  }

  const reply = (s, rid, fn, args) => Promise.resolve()
    .then(() => fn(...args))
    .then((r) => r === undefined ? '' : JSON.stringify(r))
    .then((b) => send(s, encode(T.RES, rid, '', b)), (e) => send(s, encode(T.ERR, rid, '', String(e?.message ?? e))))

  const parse = (s) => {
    try {
      const a = JSON.parse(s)
      return Array.isArray(a) ? a : null
    } catch { return null }
  }

  const onPub = (f) => {
    const at = HEAD + f[9]
    if (f.length < at + PUB_ID || dedup.seen(f, at, ridOf(f))) return
    const fn = handlers.get(topicOf(f))
    const args = fn && parse(f.toString('utf8', at + PUB_ID))
    if (args) invoke(fn, args)
  }

  const onFrame = (s, f) => {
    const type = f[4]
    if (type === T.RES || type === T.ERR) return calls.settle(ridOf(f), f)
    if (type === T.PUB) return onPub(f)
    if (type === T.CLUSTER) return brokers.update(bodyOf(f))
    // Only follow redirects to brokers our own broker vouched for
    if (type === T.REDIRECT) return s === sock && brokers.listed(topicOf(f)) && move(topicOf(f))
    if (type !== T.REQ) return
    const args = parse(bodyOf(f))
    const fn = handlers.get(topicOf(f))
    if (!args) return send(s, encode(T.ERR, ridOf(f), '', 'bad payload'))
    if (!fn) return send(s, encode(T.ERR, ridOf(f), '', 'no handler'))
    reply(s, ridOf(f), fn, args)
  }

  // Jittered so a dead broker's clients spread over the survivors instead of stampeding one
  const reconnect = (dead) => setTimeout(() => {
    // A redirect that was already under way may have connected us in the meantime
    if (closed || sock) return
    const a = brokers.pick(dead)
    open(a).catch(() => reconnect(a))
  }, retry * (0.5 + Math.random()))

  const open = (addr) => new Promise((resolve, reject) => {
    const [host, port] = splitAddr(addr)
    const [s, ready] = dial({ ...opts, host, port })
    const parser = new Parser((f) => onFrame(s, f), maxFrame)
    s.on('error', reject)
    s.once(ready, () => {
      s.setNoDelay(true)
      onData(s, (c) => parser.push(c))
      sock = s
      for (const t of handlers.keys()) send(s, encode(T.SUB, 0, t))
      resolve(bus)
    })
    s.on('close', () => {
      calls.failAll(s)
      // A peer that drops us mid-handshake closes the socket without an error event
      if (sock !== s) return reject(new Error('connection closed before ready'))
      sock = null
      if (!closed) reconnect(addr)
    })
  })

  // Make-before-break: subscribe on the new broker, then drain the old one. The old broker keeps
  // delivering until our new subscriptions are visible to it, and closes the link once its in-flight
  // calls are done; copies that arrive both ways meanwhile are dropped by dedup.
  const move = (addr) => {
    if (moving) return
    moving = true
    const old = sock
    open(addr).then(() => {
      moving = false
      send(old, encode(T.DRAIN, 0))
      const t = setTimeout(() => old.end(), timeout + 1000)
      old.once('close', () => clearTimeout(t))
    }, () => { moving = false })
  }

  const first = async () => {
    let err
    for (const a of brokers.seeds()) {
      try { return await open(a) } catch (e) { err = e }
    }
    throw err
  }

  const bus = {
    on (topic, fn) {
      if (!handlers.has(topic) && sock) send(sock, encode(T.SUB, 0, topic))
      handlers.set(topic, fn)
      return bus
    },
    off (topic) {
      if (handlers.delete(topic) && sock) send(sock, encode(T.UNSUB, 0, topic))
      return bus
    },
    emit (topic, ...args) {
      const fn = handlers.get(topic)
      if (fn) invoke(fn, args)
      seq = (seq + 1) >>> 0
      if (sock) send(sock, encode(T.PUB, seq, topic, JSON.stringify(args), pubId))
    },
    call (topic, ...args) {
      const fn = handlers.get(topic)
      if (fn) return Promise.resolve().then(() => fn(...args))
      if (!sock) return Promise.reject(new Error('disconnected'))
      return new Promise((resolve, reject) => {
        const s = sock
        const f = encode(T.REQ, 0, topic, JSON.stringify(args))
        f.writeUInt32BE(calls.add(s, resolve, reject), 5)
        send(s, f)
      })
    },
    get broker () { return sock && sock.remoteAddress && `${sock.remoteAddress}:${sock.remotePort}` },
    close () {
      closed = true
      calls.close()
      dedup.close()
      if (sock) sock.end()
    }
  }

  return first()
}

module.exports = { connect }
