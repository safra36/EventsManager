// Wire format: [u32 len][u8 type][u32 rid][u8 topicLen][topic][body], len counts everything after itself
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const SUB: u8 = 1;
pub const UNSUB: u8 = 2;
pub const PUB: u8 = 3;
pub const REQ: u8 = 4;
pub const RES: u8 = 5;
pub const ERR: u8 = 6;
// PEER, LOAD: broker <-> broker. CLUSTER, REDIRECT: broker -> client. DRAIN: client -> broker.
pub const PEER: u8 = 7;
pub const CLUSTER: u8 = 8;
pub const REDIRECT: u8 = 9;
pub const DRAIN: u8 = 10;
pub const LOAD: u8 = 11;
// Set on a REQ that one broker already passed on to another, so it is never passed on again
pub const REROUTED: u8 = 0x80;
// PUB bodies start with the publisher's 8-byte id; rid carries its sequence number, used for dedup
pub const PUB_ID: usize = 8;
pub const HEAD: usize = 10;
pub const MAX_FRAME: usize = 16 << 20;

const READ_CHUNK: usize = 64 << 10;

pub fn encode_into(out: &mut Vec<u8>, ty: u8, rid: u32, topic: &str, body: &[u8]) -> io::Result<()> {
    encode_bytes(out, ty, rid, topic.as_bytes(), body)
}

pub fn encode_bytes(out: &mut Vec<u8>, ty: u8, rid: u32, topic: &[u8], body: &[u8]) -> io::Result<()> {
    encode_prefixed(out, ty, rid, topic, &[], body)
}

// The prefix goes between topic and body, which is where a PUB carries its publisher id
pub fn encode_prefixed(out: &mut Vec<u8>, ty: u8, rid: u32, topic: &[u8], prefix: &[u8], body: &[u8]) -> io::Result<()> {
    if topic.len() > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "topic longer than 255 bytes"));
    }
    out.reserve(HEAD + topic.len() + prefix.len() + body.len());
    out.extend_from_slice(&((HEAD - 4 + topic.len() + prefix.len() + body.len()) as u32).to_be_bytes());
    out.push(ty);
    out.extend_from_slice(&rid.to_be_bytes());
    out.push(topic.len() as u8);
    out.extend_from_slice(topic);
    out.extend_from_slice(prefix);
    out.extend_from_slice(body);
    Ok(())
}

pub fn encode(ty: u8, rid: u32, topic: &str, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(&mut out, ty, rid, topic, body)?;
    Ok(out)
}

pub fn rid_of(f: &[u8]) -> u32 {
    u32::from_be_bytes([f[5], f[6], f[7], f[8]])
}

pub fn set_rid(f: &mut [u8], rid: u32) {
    f[5..9].copy_from_slice(&rid.to_be_bytes());
}

pub fn topic_of(f: &[u8]) -> &[u8] {
    &f[HEAD..HEAD + f[9] as usize]
}

pub fn body_of(f: &[u8]) -> &[u8] {
    &f[HEAD + f[9] as usize..]
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// Frames are parsed in place from one growing buffer; only the unparsed tail is moved after each batch
pub struct Parser {
    buf: Vec<u8>,
    need: usize,
    max: usize,
}

impl Parser {
    pub fn new(max: usize) -> Self {
        Parser { buf: Vec::with_capacity(4 * READ_CHUNK), need: 4, max }
    }

    pub async fn read_from<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> io::Result<usize> {
        self.buf.reserve(READ_CHUNK.max(self.need.saturating_sub(self.buf.len())));
        r.read_buf(&mut self.buf).await
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    // The callback returns false to reject a frame, which is treated like a malformed one
    pub fn parse(&mut self, mut on_frame: impl FnMut(&mut [u8]) -> bool) -> io::Result<()> {
        let mut off = 0;
        self.need = 4;
        let res = loop {
            let rest = self.buf.len() - off;
            if rest < 4 {
                break Ok(());
            }
            let b = &self.buf[off..];
            let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize + 4;
            if len < HEAD || len > self.max {
                break Err(bad("bad frame length"));
            }
            if rest < len {
                self.need = len;
                break Ok(());
            }
            let f = &mut self.buf[off..off + len];
            off += len;
            if f[9] as usize > len - HEAD {
                break Err(bad("bad topic length"));
            }
            if !on_frame(f) {
                break Err(bad("rejected frame"));
            }
        };
        self.buf.drain(..off);
        res
    }
}
