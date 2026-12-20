const { jsonList } = require('./frame')

// The client's view of the cluster: configured seeds plus the brokers the current broker advertises
const createBrokers = (seeds) => {
  let advertised = []

  const shuffle = (l) => l.map((a) => [Math.random(), a]).sort((x, y) => x[0] - y[0]).map((x) => x[1])

  return {
    seeds: () => shuffle(seeds),
    listed: (addr) => advertised.includes(addr),
    update (body) {
      advertised = jsonList(body).filter((a) => typeof a === 'string')
    },
    // Seeds stay in the pool so a fully restarted cluster can still be found
    pick (avoid) {
      const all = [...new Set([...advertised, ...seeds])]
      const ok = all.filter((a) => a !== avoid)
      const from = ok.length ? ok : all
      return from[Math.floor(Math.random() * from.length)]
    }
  }
}

module.exports = { createBrokers }
