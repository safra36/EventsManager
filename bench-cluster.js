// Aggregate RPC throughput with 1..4 brokers and a fixed client load (PAIRS processes, default 8, one caller + handler each).
// Each Node broker is single-threaded, so on one machine a broker process stands in for a broker host.
const { fork } = require('child_process')
const crypto = require('crypto')
const { createServer, connect } = require('.')

const PAIRS = +process.env.PAIRS || 8
const LANES = 200
const SECONDS = 5
const BASE = 5600
const [role, ...args] = process.argv.slice(2)

const broker = ([port, peers, psk, cpsk]) => {
  createServer({ port: +port, psk, cluster: { psk: cpsk, advertise: `127.0.0.1:${port}`, peers: peers ? peers.split(',') : [], rebalance: false } })
}

const pair = async ([i, callerAddr, handlerAddr, psk]) => {
  const opts = { psk, timeout: 30000 }
  const handler = await connect({ ...opts, servers: [handlerAddr] })
  const caller = await connect({ ...opts, servers: [callerAddr] })
  handler.on(`work.${i}`, (x) => x + 1)
  await new Promise((resolve) => setTimeout(resolve, 1000))
  let calls = 0
  const end = Date.now() + SECONDS * 1000
  await Promise.all(Array.from({ length: LANES }, async () => {
    while (Date.now() < end) {
      await caller.call(`work.${i}`, 1)
      calls++
    }
  }))
  process.send(calls)
  process.exit(0)
}

const run = async (brokers, cross) => {
  const psk = crypto.randomBytes(32).toString('hex')
  const cpsk = crypto.randomBytes(32).toString('hex')
  const addr = (b) => `127.0.0.1:${BASE + b}`
  const procs = Array.from({ length: brokers }, (_, b) => fork(__filename, ['broker', BASE + b, b ? addr(0) : '', psk, cpsk]))
  await new Promise((resolve) => setTimeout(resolve, 2000))
  const counts = await Promise.all(Array.from({ length: PAIRS }, (_, i) => new Promise((resolve) => {
    const b = i % brokers
    fork(__filename, ['pair', i, addr(b), addr(cross ? (b + 1) % brokers : b), psk]).once('message', resolve)
  })))
  procs.forEach((p) => p.kill())
  await new Promise((resolve) => setTimeout(resolve, 500))
  return Math.round(counts.reduce((a, b) => a + b) / SECONDS)
}

const main = async () => {
  console.log(`Node brokers, Noise, ${PAIRS} client processes x ${LANES} calls in flight, ${SECONDS}s each`)
  console.log('brokers | handler on same broker | handler on another broker')
  for (let n = 1; n <= 4; n++) {
    const local = await run(n, false)
    const cross = n > 1 ? await run(n, true) : local
    console.log(`${n}       | ${local.toLocaleString('en-US')} calls/s | ${cross.toLocaleString('en-US')} calls/s`)
  }
}

if (role === 'broker') broker(args)
else if (role === 'pair') pair(args)
else main()
