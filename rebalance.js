const { T, encode } = require('./frame')
const { send } = require('./transport')

// Load in units of one idle connection: the same formula for a client and for a whole broker
const units = (frames, bytes, seconds) => frames / seconds / 1000 + bytes / seconds / 1e6

// Each client's own load over the last tick, from the frames it sent and was sent
const measure = (clients, interval) => {
  for (const c of clients) {
    c.load = 1 + units(c.frames - (c.lastFrames || 0), c.bytes - (c.lastBytes || 0), interval / 1000)
    c.lastFrames = c.frames
    c.lastBytes = c.bytes
  }
}

// Redirects a few clients to the least loaded peer. A client only moves if, after the move, the
// target is still less loaded than this broker: moving a heavy client would just flip the imbalance
// and bounce it back next tick, so a lighter client goes instead (or nobody).
const shed = (mine, capacity, links, clients, minAge) => {
  let target = null
  for (const s of links.values()) if (s.load !== undefined && (!target || s.load < target.load)) target = s
  if (!target) return
  // Hysteresis: one idle client here is worth 1 / capacity, so a gap of one client never triggers a move
  const unbalanced = () => mine > target.load * 1.2 + 1 / capacity
  const n = Math.max(1, Math.floor(clients.size / 100))
  const f = encode(T.REDIRECT, 0, target.peer)
  // Newly arrived clients stay put for a while so measured loads can settle
  const settled = Date.now() - minAge
  let moved = 0
  for (const c of clients) {
    if (moved === n || !unbalanced()) break
    if (c.draining || c.redirected || c.since > settled) continue
    const after = mine - c.load / capacity
    const there = target.load + c.load / target.capacity
    if (there >= after) continue
    c.redirected = true
    send(c, f)
    mine = after
    // Counted as arrived until the target's next LOAD report, so one tick can't overshoot
    target.load = there
    moved++
  }
}

module.exports = { shed, measure, units }
