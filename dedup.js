// Per-publisher sliding window, as in IPsec anti-replay. During a redirect a subscriber can get the same
// message via two brokers, in any order; the window remembers the last WINDOW sequence numbers it accepted.
const WINDOW = 4096
const IDLE = 60000

const bit = (s) => s & (WINDOW - 1)

const createDedup = () => {
  const pubs = new Map() // publisher id (8 bytes as latin1) -> { top, bits, hit }
  // Messages usually come in runs from one publisher, so remember the last one and skip building a key
  let lastHi = -1
  let lastLo = -1
  let last = null

  // Publishers silent for a whole IDLE period are forgotten
  const sweep = setInterval(() => {
    for (const [id, p] of pubs) {
      if (!p.hit) {
        pubs.delete(id)
        if (p === last) last = null
      }
      p.hit = false
    }
  }, IDLE).unref()

  const has = (p, s) => p.bits[bit(s) >>> 5] & (1 << (bit(s) & 31))
  const mark = (p, s) => { p.bits[bit(s) >>> 5] |= 1 << (bit(s) & 31) }
  const unmark = (p, s) => { p.bits[bit(s) >>> 5] &= ~(1 << (bit(s) & 31)) }

  // true when the message whose publisher id starts at `at` in `f`, with sequence `seq`, was already delivered
  const seen = (f, at, seq) => {
    const hi = f.readUInt32BE(at)
    const lo = f.readUInt32BE(at + 4)
    let p = last && hi === lastHi && lo === lastLo ? last : null
    if (!p) {
      const id = f.toString('latin1', at, at + 8)
      p = pubs.get(id)
      if (!p) pubs.set(id, p = { top: seq, bits: new Uint32Array(WINDOW / 32), hit: true, fresh: true })
      lastHi = hi
      lastLo = lo
      last = p
    }
    if (p.fresh) {
      p.fresh = false
      mark(p, seq)
      return false
    }
    p.hit = true
    // Signed 32-bit difference, so the sequence can wrap around
    const d = (seq - p.top) | 0
    if (d > 0) {
      if (d >= WINDOW) p.bits.fill(0)
      else for (let i = 1; i <= d; i++) unmark(p, (p.top + i) >>> 0)
      p.top = seq
      mark(p, seq)
      return false
    }
    // Older than the window: its first copy can only have arrived long ago, so treat it as a repeat
    if (d === 0 || -d >= WINDOW || has(p, seq)) return true
    mark(p, seq)
    return false
  }

  return { seen, close: () => clearInterval(sweep) }
}

module.exports = { createDedup, WINDOW }
