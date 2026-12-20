use super::{invalid, Key, Opener, Psk, Sealer};
use snow::{Builder, HandshakeState};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PARAMS: &str = "Noise_NNpsk0_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"eventsmanager/1";
const MAX_MSG: usize = 1024;
pub const TIMEOUT: Duration = Duration::from_secs(10);
// Brokers use a separate cluster key, so a client holding only the client key can't pose as a broker
pub const BROKER: &str = "@broker";

pub struct Accepted {
    pub seal: Sealer,
    pub open: Opener,
    pub identity: Option<String>,
    pub broker: bool,
}

fn hs_err(e: snow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

// The hello goes into the prologue so tampering with the identity breaks the handshake
fn prologue(hello: &[u8]) -> Vec<u8> {
    [PROLOGUE, hello].concat()
}

fn builder<'a>(key: &'a Key, prologue: &'a [u8]) -> Builder<'a> {
    Builder::new(PARAMS.parse().unwrap()).psk(0, key).prologue(prologue)
}

fn split(hs: HandshakeState) -> io::Result<(Sealer, Opener)> {
    let st = Arc::new(hs.into_stateless_transport_mode().map_err(hs_err)?);
    Ok((Sealer::new(st.clone()), Opener::new(st)))
}

fn framed(mut out: Vec<u8>, m: &[u8]) -> Vec<u8> {
    out.extend_from_slice(&(m.len() as u16).to_be_bytes());
    out.extend_from_slice(m);
    out
}

async fn read_msg(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_MSG {
        return Err(invalid("handshake message too long"));
    }
    let mut m = vec![0u8; n];
    s.read_exact(&mut m).await?;
    Ok(m)
}

pub async fn dial(s: &mut TcpStream, key: &Key, identity: &str) -> io::Result<(Sealer, Opener)> {
    if identity.len() > 255 {
        return Err(invalid("identity longer than 255 bytes"));
    }
    let mut hello = vec![identity.len() as u8];
    hello.extend_from_slice(identity.as_bytes());
    let pro = prologue(&hello);
    let mut hs = builder(key, &pro).build_initiator().map_err(hs_err)?;
    let mut buf = [0u8; MAX_MSG];
    let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
    s.write_all(&framed(hello, &buf[..n])).await?;
    let m2 = read_msg(s).await?;
    hs.read_message(&m2, &mut buf).map_err(hs_err)?;
    split(hs)
}

// Reads exactly the handshake bytes, so records the client sends right after m2 stay in the socket for the reader
pub async fn accept(s: &mut TcpStream, psk: &Psk, cluster: Option<&Key>) -> io::Result<Accepted> {
    let mut len = [0u8; 1];
    s.read_exact(&mut len).await?;
    let mut hello = vec![0u8; 1 + len[0] as usize];
    s.read_exact(&mut hello[1..]).await?;
    hello[0] = len[0];
    let broker = &hello[1..] == BROKER.as_bytes();
    let (key, identity) = match psk {
        _ if broker => (*cluster.ok_or_else(|| invalid("no cluster key"))?, None),
        Psk::Shared(k) => (*k, None),
        Psk::Lookup(f) => {
            let id = std::str::from_utf8(&hello[1..]).map_err(|_| invalid("identity is not utf8"))?;
            (f(id).ok_or_else(|| invalid("unknown identity"))?, Some(id.to_string()))
        }
    };
    let pro = prologue(&hello);
    let mut hs = builder(&key, &pro).build_responder().map_err(hs_err)?;
    let m1 = read_msg(s).await?;
    let mut buf = [0u8; MAX_MSG];
    hs.read_message(&m1, &mut buf).map_err(hs_err)?;
    let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
    s.write_all(&framed(Vec::new(), &buf[..n])).await?;
    let (seal, open) = split(hs)?;
    Ok(Accepted { seal, open, identity, broker })
}
