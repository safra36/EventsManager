const DRAIN_TIMEOUT = 10000
const LINGER = 250
const POLL = 25

// A draining client keeps receiving messages, and stays a last-resort handler, until every topic it
// subscribes to is covered elsewhere (its new broker's interest or another local subscriber). After a
// linger that lets that interest reach the other brokers too, this broker withdraws its own interest,
// then closes the link once nothing is pending to or from the client. A move therefore neither loses
// messages nor leaves a gap with no handler; copies that arrive both ways are dropped by client dedup.
const createDrain = (pending, topics) => {
  const idle = (s) => {
    for (const p of pending.values()) if (p.to === s || p.from === s) return false
    return true
  }

  const covered = (s) => {
    for (const t of s.topics) {
      const l = topics.get(t)
      if (!l || !l.some((c) => c !== s && (c.broker || !c.draining))) return false
    }
    return true
  }

  return (s) => {
    if (s.draining) return
    s.draining = true
    const deadline = Date.now() + DRAIN_TIMEOUT
    const wait = (ready, then) => {
      if (s.destroyed) return
      if (Date.now() >= deadline) return s.end()
      if (!ready()) return setTimeout(wait, POLL, ready, then)
      then()
    }
    wait(() => covered(s), () => setTimeout(() => {
      if (s.destroyed) return
      topics.release(s)
      wait(() => idle(s), () => s.end())
    }, LINGER))
  }
}

module.exports = { createDrain }
