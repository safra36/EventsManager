const { Worker, isMainThread, workerData, parentPort } = require('worker_threads')
const crypto = require('crypto')
const { createServer, connect } = require('.')

// The server runs in its own thread so routing cost isn't shared with the clients' event loop
if (!isMainThread) {
  const s = createServer({ port: 0, ...workerData })
  s.on('listening', () => parentPort.postMessage(s.address().port))
  return
}

const MSGS = 500000
const CALLS = 200000
const WINDOW = 1000
const LATENCY = 10000

const rate = (n, t) => Math.round(n / ((performance.now() - t) / 1000)).toLocaleString('en-US')
const us = (ts, q) => (ts[Math.floor(ts.length * q)] * 1000).toFixed(0)
const pct = (ts) => { ts.sort(); return `p50 ${us(ts, 0.5)}µs  p99 ${us(ts, 0.99)}µs` }

const pubsub = (pub, sub) => new Promise((resolve) => {
  let n = 0
  const t = performance.now()
  sub.on('tick', () => { if (++n === MSGS) resolve(rate(MSGS, t)) })
  const burst = (i) => {
    const end = Math.min(i + 10000, MSGS)
    for (; i < end; i++) pub.emit('tick', i)
    if (i < MSGS) setImmediate(burst, i)
  }
  setTimeout(burst, 50, 0)
})

const rpc = async (a) => {
  const ts = new Float64Array(CALLS)
  const t = performance.now()
  let sent = 0
  const lane = async () => {
    while (sent < CALLS) {
      const i = sent++
      const s = performance.now()
      await a.call('add', 1, 2)
      ts[i] = performance.now() - s
    }
  }
  await Promise.all(Array.from({ length: WINDOW }, lane))
  return `${rate(CALLS, t)} calls/s (${WINDOW} in flight), under load ${pct(ts)}`
}

const latency = async (a) => {
  const ts = new Float64Array(LATENCY)
  for (let i = 0; i < LATENCY; i++) {
    const t = performance.now()
    await a.call('add', 1, 2)
    ts[i] = performance.now() - t
  }
  return `${pct(ts)} (sequential)`
}

const measure = async (name, opts) => {
  const [a, b] = await Promise.all([connect(opts), connect(opts)])
  b.on('add', (x, y) => x + y)
  console.log(`\n${name}`)
  console.log(`  pub/sub   ${await pubsub(a, b)} msg/s`)
  console.log(`  rpc       ${await rpc(a)}`)
  console.log(`  latency   ${await latency(a)}`)
  a.close()
  b.close()
}

const run = async (name, security) => {
  const w = new Worker(__filename, { workerData: security })
  const port = await new Promise((resolve) => w.once('message', resolve))
  await measure(name, { port, ...security, timeout: 60000 })
  await w.terminate()
}

;(async () => {
  console.log(`node ${process.version}, ${MSGS.toLocaleString('en-US')} msgs, ${CALLS.toLocaleString('en-US')} calls`)
  // PORT targets an already running server, e.g. the Go or Rust one; BUS_PSK switches to Noise
  const psk = process.env.BUS_PSK
  const security = psk ? { psk, identity: 'bench' } : { insecure: true }
  const mode = psk ? 'Noise PSK' : 'plain TCP'
  if (process.env.PORT) return measure(`${mode}, server on :${process.env.PORT}`, { port: +process.env.PORT, ...security, timeout: 60000 })
  await run('plain TCP', { insecure: true })
  await run('Noise PSK', { psk: crypto.randomBytes(32).toString('hex') })
})()
