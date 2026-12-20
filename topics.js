// topic -> subscribed sockets (clients and peer brokers). `.local` counts this broker's client
// subscribers; it is what other brokers are told, and `.weight` holds what each peer told us.
const rankOf = (c) => c.broker ? 1 : c.draining ? 2 : 0

// Round-robin over the sockets of one rank, skipping the sender
const scan = (l, s, rank) => {
  for (let n = 0; n < l.length; n++) {
    l.rr = ((l.rr || 0) + 1) % l.length
    const c = l[l.rr]
    if (c !== s && rankOf(c) === rank) return c
  }
}

// Smooth weighted round-robin over peer brokers by their handler counts, so a broker with four
// handlers gets four times the calls of one with a single handler, evenly interleaved
const weighted = (l, s) => {
  let best = null
  let top = -Infinity
  let total = 0
  for (const c of l) {
    if (c === s || !c.broker) continue
    const w = l.weight.get(c) || 1
    const cur = (l.credit.get(c) || 0) + w
    l.credit.set(c, cur)
    total += w
    if (cur > top) [best, top] = [c, cur]
  }
  if (best) l.credit.set(best, top - total)
  return best
}

const createTopics = (onInterest) => {
  const subs = new Map()
  const list = (t) => {
    let l = subs.get(t)
    if (!l) subs.set(t, l = Object.assign([], { local: 0, weight: new Map(), credit: new Map() }))
    return l
  }

  return {
    get: (t) => subs.get(t),

    // `weight` is the handler count a peer broker reported with its SUB; it can be updated in place
    sub (s, t, weight = 1) {
      const l = list(t)
      if (s.broker) l.weight.set(s, weight)
      if (l.includes(s)) return
      l.push(s)
      s.topics.add(t)
      if (!s.broker) onInterest(t, ++l.local)
    },

    unsub (s, t) {
      const l = subs.get(t)
      const i = l ? l.indexOf(s) : -1
      if (i < 0) return
      l.splice(i, 1)
      l.weight.delete(s)
      l.credit.delete(s)
      s.topics.delete(t)
      if (!s.broker && !s.released) onInterest(t, --l.local)
      if (!l.length) subs.delete(t)
    },

    // Ranks: 0 local handler, 1 another broker, 2 local handler that is draining away
    pick (l, s, ranks) {
      for (const rank of ranks) {
        const c = rank === 1 ? weighted(l, s) : scan(l, s, rank)
        if (c) return c
      }
    },

    // A draining client stops counting as local interest (other brokers stop sending its traffic here)
    // but stays subscribed, so whatever is already on its way still reaches it
    release (s) {
      s.released = true
      for (const t of s.topics) onInterest(t, --subs.get(t).local)
    },

    * local () {
      for (const [t, l] of subs) if (l.local) yield [t, l.local]
    }
  }
}

module.exports = { createTopics }
