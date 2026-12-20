// Noise_NNpsk0_25519_AESGCM_SHA256 (Noise spec rev 34), shared byte-for-byte with the Go and Rust ports
const crypto = require('crypto')

// Exactly 32 bytes, so per the spec it is used as h directly instead of being hashed
const NAME = Buffer.from('Noise_NNpsk0_25519_AESGCM_SHA256')
const PROLOGUE = Buffer.from('eventsmanager/1')
const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex')
const EMPTY = Buffer.alloc(0)
const MAX_RECORD = 65535
const TAG = 16

const sha = (a, b) => crypto.createHash('sha256').update(a).update(b).digest()
const hmac = (k, ...parts) => {
  const m = crypto.createHmac('sha256', k)
  for (const p of parts) m.update(p)
  return m.digest()
}
const hkdf = (ck, ikm, n) => {
  const t = hmac(ck, ikm)
  const o1 = hmac(t, Buffer.from([1]))
  const o2 = hmac(t, o1, Buffer.from([2]))
  return n === 2 ? [o1, o2] : [o1, o2, hmac(t, o2, Buffer.from([3]))]
}

const nonce = (n) => {
  const b = Buffer.alloc(12)
  b.writeUInt32BE(Math.floor(n / 2 ** 32), 4)
  b.writeUInt32BE(n >>> 0, 8)
  return b
}
const seal = (k, n, ad, pt) => {
  const c = crypto.createCipheriv('aes-256-gcm', k, nonce(n))
  c.setAAD(ad)
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()])
}
const open = (k, n, ad, ct) => {
  if (ct.length < TAG) throw new Error('short ciphertext')
  const d = crypto.createDecipheriv('aes-256-gcm', k, nonce(n))
  d.setAAD(ad)
  d.setAuthTag(ct.subarray(-TAG))
  return Buffer.concat([d.update(ct.subarray(0, -TAG)), d.final()])
}

class Handshake {
  constructor (psk, hello) {
    this.h = NAME
    this.ck = NAME
    this.n = 0
    this.mixHash(Buffer.concat([PROLOGUE, hello]))
    // The psk token comes first in message 1 for both sides, so it can be applied up front
    const [ck, th, k] = hkdf(this.ck, psk, 3)
    this.ck = ck
    this.mixHash(th)
    this.k = k
  }

  mixHash (d) { this.h = sha(this.h, d) }
  mixKey (ikm) { [this.ck, this.k] = hkdf(this.ck, ikm, 2); this.n = 0 }
  encrypt (pt) { const c = seal(this.k, this.n++, this.h, pt); this.mixHash(c); return c }
  decrypt (c) { const p = open(this.k, this.n++, this.h, c); this.mixHash(c); return p }

  // In psk handshakes the e token also feeds MixKey, so the psk-derived key covers the ephemeral
  writeE () {
    this.e = crypto.generateKeyPairSync('x25519')
    const pub = this.e.publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_X25519.length)
    this.mixHash(pub)
    this.mixKey(pub)
    return pub
  }

  readE (msg) {
    if (msg.length < 32 + TAG) throw new Error('short handshake message')
    this.re = crypto.createPublicKey({ key: Buffer.concat([SPKI_X25519, msg.subarray(0, 32)]), format: 'der', type: 'spki' })
    this.mixHash(msg.subarray(0, 32))
    this.mixKey(msg.subarray(0, 32))
  }

  ee () { this.mixKey(crypto.diffieHellman({ privateKey: this.e.privateKey, publicKey: this.re })) }

  // Initiator: message 1 = psk, e
  first () { return Buffer.concat([this.writeE(), this.encrypt(EMPTY)]) }
  // Responder: read message 1, return message 2 = e, ee
  answer (m1) {
    this.readE(m1)
    this.decrypt(m1.subarray(32))
    const e = this.writeE()
    this.ee()
    return Buffer.concat([e, this.encrypt(EMPTY)])
  }

  // Initiator: read message 2
  finish (m2) {
    this.readE(m2)
    this.ee()
    this.decrypt(m2.subarray(32))
  }

  session (initiator) {
    const [k1, k2] = hkdf(this.ck, EMPTY, 2)
    return initiator ? new Session(k1, k2) : new Session(k2, k1)
  }
}

// Records are u16be length + AES-GCM ciphertext; a whole write batch is sealed into as few records as possible
class Session {
  constructor (tx, rx) {
    this.tx = tx
    this.rx = rx
    this.sn = 0
    this.rn = 0
    this.buf = null
  }

  seal (chunks) {
    const pt = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks)
    const out = []
    for (let o = 0; o < pt.length; o += MAX_RECORD - TAG) {
      const c = seal(this.tx, this.sn++, EMPTY, pt.subarray(o, o + MAX_RECORD - TAG))
      const len = Buffer.allocUnsafe(2)
      len.writeUInt16BE(c.length)
      out.push(len, c)
    }
    return Buffer.concat(out)
  }

  open (chunk, onPlain) {
    const b = this.buf ? Buffer.concat([this.buf, chunk]) : chunk
    let o = 0
    while (b.length - o >= 2) {
      const len = b.readUInt16BE(o)
      if (b.length - o - 2 < len) break
      onPlain(open(this.rx, this.rn++, EMPTY, b.subarray(o + 2, o + 2 + len)))
      o += 2 + len
    }
    this.buf = o < b.length ? b.subarray(o) : null
  }
}

module.exports = { Handshake }
