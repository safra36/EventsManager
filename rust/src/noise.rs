// Noise_NNpsk0_25519_AESGCM_SHA256 per the shared transport spec; snow is the reference the Node and Go ports are checked against
mod handshake;
mod record;

pub use handshake::{accept, dial, Accepted, BROKER, TIMEOUT};
pub use record::{fill, Opener, Sealer};
use std::io;
use std::sync::Arc;

pub type Key = [u8; 32];
pub type Lookup = Arc<dyn Fn(&str) -> Option<Key> + Send + Sync>;

#[derive(Clone)]
pub enum Psk {
    // With one shared key the identity is whatever the client picked, so it is never trusted
    Shared(Key),
    Lookup(Lookup),
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

// No KDF on purpose: only full-entropy 32-byte keys are accepted
pub fn parse_key(hex: &str) -> io::Result<Key> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return Err(invalid("psk must be 64 hex characters"));
    }
    let nib = |c: u8| (c as char).to_digit(16).ok_or_else(|| invalid("psk is not hex"));
    let mut k = [0u8; 32];
    for (i, p) in b.chunks(2).enumerate() {
        k[i] = (nib(p[0])? << 4 | nib(p[1])?) as u8;
    }
    Ok(k)
}
