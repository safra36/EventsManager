const { T, bodyOf } = require('./frame')

// Outgoing RPC calls awaiting a RES/ERR, each tied to the connection it was sent on
const createCalls = (timeout) => {
  const pending = new Map() // rid -> [resolve, reject, deadline, socket]
  let next = 0

  // Map keeps insertion order and deadlines only grow, so the sweep can stop at the first live entry
  const sweep = setInterval(() => {
    const now = Date.now()
    for (const [id, p] of pending) {
      if (p[2] > now) break
      pending.delete(id)
      p[1](new Error('timeout'))
    }
  }, Math.max(timeout / 4, 50)).unref()

  return {
    add (s, resolve, reject) {
      next = (next + 1) >>> 0
      pending.set(next, [resolve, reject, Date.now() + timeout, s])
      return next
    },

    settle (id, f) {
      const p = pending.get(id)
      if (!p) return
      pending.delete(id)
      const b = bodyOf(f)
      if (f[4] === T.ERR) return p[1](new Error(b))
      try { p[0](b ? JSON.parse(b) : undefined) } catch (e) { p[1](e) }
    },

    failAll (s) {
      for (const [id, p] of pending) {
        if (p[3] !== s) continue
        pending.delete(id)
        p[1](new Error('disconnected'))
      }
    },

    close: () => clearInterval(sweep)
  }
}

module.exports = { createCalls }
