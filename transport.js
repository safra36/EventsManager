const net = require('net')
const { Handshake } = require('./noise')

const HANDSHAKE_TIMEOUT = 10000
const MAX_HANDSHAKE = 1024

// A full-entropy key removes offline guessing entirely, so no KDF and no passwords
const toKey = (psk) => {
  const k = Buffer.isBuffer(psk) ? psk : /^[0-9a-f]{64}$/i.test(psk) ? Buffer.from(psk, 'hex') : null
  if (!k || k.length !== 32) throw new Error('psk must be 32 bytes (64 hex chars), e.g. `openssl rand -hex 32`')
  return k
}

const u16 = (n) => { const b = Buffer.allocUnsafe(2); b.writeUInt16BE(n); return b }

// Reads until parse() returns a result; pauses the socket so no bytes are lost before onData attaches
const take = (s, parse) => new Promise((resolve, reject) => {
  let buf = Buffer.alloc(0)
  const done = (err, r) => {
    s.off('data', onData)
    s.off('close', onClose)
    s.pause()
    err ? reject(err) : resolve(r)
  }
  const onData = (c) => {
    buf = Buffer.concat([buf, c])
    let r
    try { r = parse(buf) } catch (e) { return done(e) }
    if (r) done(null, r)
  }
  const onClose = () => done(new Error('closed during handshake'))
  s.on('data', onData)
  s.on('close', onClose)
})

const msgAt = (buf, at) => {
  if (buf.length < at + 2) return null
  const len = buf.readUInt16BE(at)
  if (len > MAX_HANDSHAKE) throw new Error('handshake message too large')
  if (buf.length < at + 2 + len) return null
  return { msg: buf.subarray(at + 2, at + 2 + len), rest: buf.subarray(at + 2 + len) }
}
const parseHello = (buf) => {
  if (!buf.length) return null
  const r = msgAt(buf, 1 + buf[0])
  return r && { hello: buf.subarray(0, 1 + buf[0]), ...r }
}

// Brokers use a separate cluster key, so a client holding only the client key can't pose as a broker
const BROKER = '@broker'

const accept = async (s, psk, clusterPsk) => {
  s.setTimeout(HANDSHAKE_TIMEOUT, () => s.destroy())
  const { hello, msg, rest } = await take(s, parseHello)
  // With one shared key the identity is just a label the client picked, so it is only trusted per-client
  const perClient = typeof psk === 'function'
  const identity = hello.toString('utf8', 1)
  const broker = identity === BROKER
  const secret = broker ? clusterPsk : perClient ? psk(identity) : psk
  if (!secret) throw new Error('unknown identity')
  const hs = new Handshake(toKey(secret), hello)
  const m2 = hs.answer(msg)
  s.write(Buffer.concat([u16(m2.length), m2]))
  s.session = hs.session(false)
  if (broker) s.broker = true
  else if (perClient) s.identity = identity
  s.early = rest
  s.setTimeout(0)
  return s
}

const initiate = async (s, key, identity) => {
  const id = Buffer.from(identity)
  if (id.length > 255) throw new Error('identity longer than 255 bytes')
  const hello = Buffer.concat([Buffer.from([id.length]), id])
  const hs = new Handshake(key, hello)
  const m1 = hs.first()
  s.write(Buffer.concat([hello, u16(m1.length), m1]))
  const { msg, rest } = await take(s, (b) => msgAt(b, 0))
  hs.finish(msg)
  s.session = hs.session(true)
  s.early = rest
}

const listen = ({ psk, insecure, clusterPsk }, onConn) => {
  if (!psk && !insecure) throw new Error('psk is required (pass insecure: true for plain TCP)')
  if (!psk) return net.createServer(onConn)
  if (typeof psk !== 'function') toKey(psk)
  if (clusterPsk) toKey(clusterPsk)
  return net.createServer((s) => {
    s.on('error', () => {})
    accept(s, psk, clusterPsk).then(onConn, () => s.destroy())
  })
}

const splitAddr = (addr) => {
  const i = addr.lastIndexOf(':')
  return [addr.slice(0, i), Number(addr.slice(i + 1))]
}

// Returns [socket, event emitted once the connection is ready for bus frames]
const dial = ({ port, host = '127.0.0.1', psk, identity = 'client', insecure }) => {
  if (!psk && !insecure) throw new Error('psk is required (pass insecure: true for plain TCP)')
  const s = net.connect({ port, host })
  if (!psk) return [s, 'connect']
  const key = toKey(psk)
  s.once('connect', () => initiate(s, key, identity).then(() => s.emit('secure'), (e) => s.destroy(e)))
  return [s, 'secure']
}

// Feeds plaintext to fn; any decrypt or parse error closes the connection
const onData = (s, fn) => {
  const feed = s.session ? (c) => s.session.open(c, fn) : fn
  const guarded = (c) => { try { feed(c) } catch { s.destroy() } }
  if (s.early && s.early.length) guarded(s.early)
  s.early = null
  s.on('data', guarded)
  s.resume()
}

const uncork = (s) => s.uncork()
const flush = (s) => {
  const q = s.queue
  s.queue = null
  if (!s.destroyed) s.write(s.session.seal(q))
}

// Every write made in the same tick goes out as one syscall (and one sealed batch when encrypted)
const send = (s, b) => {
  if (s.session) {
    if (!s.queue) {
      s.queue = []
      process.nextTick(flush, s)
    }
    s.queue.push(b)
    return
  }
  if (!s.writableCorked) {
    s.cork()
    process.nextTick(uncork, s)
  }
  s.write(b)
}

module.exports = { listen, dial, onData, send, splitAddr, BROKER }
