// Wire format: [u32 len][u8 type][u32 rid][u8 topicLen][topic][body], len counts everything after itself
// PEER, LOAD: broker <-> broker. CLUSTER, REDIRECT: broker -> client. DRAIN: client -> broker.
const T = { SUB: 1, UNSUB: 2, PUB: 3, REQ: 4, RES: 5, ERR: 6, PEER: 7, CLUSTER: 8, REDIRECT: 9, DRAIN: 10, LOAD: 11 }
const HEAD = 10
// Set by a broker on a REQ it forwards a second time, so a request is rerouted at most once; never sent to clients
const REROUTED = 0x80
// PUB bodies start with the publisher's 8-byte id; rid carries its sequence number, used for dedup
const PUB_ID = 8

const encode = (type, rid, topic = '', body = '', prefix = null) => {
  const tlen = Buffer.byteLength(topic)
  if (tlen > 255) throw new RangeError('topic longer than 255 bytes')
  const plen = prefix ? prefix.length : 0
  const b = Buffer.allocUnsafe(HEAD + tlen + plen + Buffer.byteLength(body))
  b.writeUInt32BE(b.length - 4, 0)
  b[4] = type
  b.writeUInt32BE(rid, 5)
  b[9] = tlen
  b.write(topic, HEAD)
  if (prefix) prefix.copy(b, HEAD + tlen)
  b.write(body, HEAD + tlen + plen)
  return b
}

// Bodies of control frames (PEER, CLUSTER, LOAD) are JSON arrays; anything else counts as empty
const jsonList = (body) => {
  try {
    const l = JSON.parse(body)
    return Array.isArray(l) ? l : []
  } catch { return [] }
}

const ridOf = (f) => f.readUInt32BE(5)
const topicOf = (f) => f.toString('utf8', HEAD, HEAD + f[9])
const bodyOf = (f) => f.toString('utf8', HEAD + f[9])

class Parser {
  constructor (onFrame, max = 16 << 20) {
    this.onFrame = onFrame
    this.max = max
    this.chunks = []
    this.size = 0
    this.need = 4
  }

  // Concatenates only once a whole frame has arrived, so large frames split over many packets stay O(n)
  push (chunk) {
    this.chunks.push(chunk)
    this.size += chunk.length
    if (this.size < this.need) return
    const buf = this.chunks.length === 1 ? chunk : Buffer.concat(this.chunks, this.size)
    let off = 0
    this.need = 4
    while (buf.length - off >= 4) {
      const len = buf.readUInt32BE(off) + 4
      if (len < HEAD || len > this.max) throw new Error('bad frame length')
      if (buf.length - off < len) { this.need = len; break }
      const f = buf.subarray(off, off + len)
      off += len
      if (f[9] > len - HEAD) throw new Error('bad topic length')
      this.onFrame(f)
    }
    this.chunks = off < buf.length ? [buf.subarray(off)] : []
    this.size = buf.length - off
  }
}

module.exports = { T, HEAD, REROUTED, PUB_ID, jsonList, encode, ridOf, topicOf, bodyOf, Parser }
