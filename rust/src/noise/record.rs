use crate::frame::Parser;
use snow::StatelessTransportState;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};

// A record's ciphertext length must fit the u16 prefix, and the GCM tag takes 16 of those bytes
const MAX_PLAIN: usize = 65535 - 16;

// Stateless mode lets the read and write halves share the keys while each keeps its own nonce
pub struct Sealer {
    st: Arc<StatelessTransportState>,
    n: u64,
    out: Vec<u8>,
}

impl Sealer {
    pub(super) fn new(st: Arc<StatelessTransportState>) -> Self {
        Sealer { st, n: 0, out: Vec::new() }
    }

    pub fn seal(&mut self, plain: &[u8]) -> io::Result<&[u8]> {
        self.out.clear();
        for chunk in plain.chunks(MAX_PLAIN) {
            let at = self.out.len();
            self.out.resize(at + 2 + chunk.len() + 16, 0);
            let n = self.st.write_message(self.n, chunk, &mut self.out[at + 2..]).map_err(io::Error::other)?;
            self.n += 1;
            self.out[at..at + 2].copy_from_slice(&(n as u16).to_be_bytes());
            self.out.truncate(at + 2 + n);
        }
        Ok(&self.out)
    }
}

pub struct Opener {
    st: Arc<StatelessTransportState>,
    n: u64,
    raw: Vec<u8>,
    plain: Vec<u8>,
}

impl Opener {
    pub(super) fn new(st: Arc<StatelessTransportState>) -> Self {
        Opener { st, n: 0, raw: Vec::with_capacity(256 << 10), plain: vec![0u8; 65535] }
    }

    // Returns the plaintext bytes fed to the parser, or 0 at end of stream
    async fn fill<R: AsyncRead + Unpin>(&mut self, rd: &mut R, p: &mut Parser) -> io::Result<usize> {
        loop {
            let (mut off, mut fed) = (0, 0);
            while self.raw.len() - off >= 2 {
                let len = u16::from_be_bytes([self.raw[off], self.raw[off + 1]]) as usize;
                let Some(ct) = self.raw.get(off + 2..off + 2 + len) else { break };
                let n = self
                    .st
                    .read_message(self.n, ct, &mut self.plain)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.n += 1;
                p.feed(&self.plain[..n]);
                fed += n;
                off += 2 + len;
            }
            self.raw.drain(..off);
            if fed > 0 {
                return Ok(fed);
            }
            self.raw.reserve(64 << 10);
            if rd.read_buf(&mut self.raw).await? == 0 {
                return Ok(0);
            }
        }
    }
}

pub async fn fill<R: AsyncRead + Unpin>(rd: &mut R, p: &mut Parser, open: &mut Option<Opener>) -> io::Result<usize> {
    match open {
        Some(o) => o.fill(rd, p).await,
        None => p.read_from(rd).await,
    }
}
