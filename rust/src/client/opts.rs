use super::OnError;
use crate::frame::MAX_FRAME;
use crate::noise::Key;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    Remote(String),
    Timeout,
    Disconnected,
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Remote(m) | Error::Invalid(m) => f.write_str(m),
            Error::Timeout => f.write_str("timeout"),
            Error::Disconnected => f.write_str("disconnected"),
        }
    }
}

impl std::error::Error for Error {}

pub struct ClientOpts {
    pub timeout: Duration,
    pub retry: Duration,
    pub max_frame: usize,
    pub on_error: OnError,
    // None means plain TCP
    pub psk: Option<Key>,
    pub identity: String,
    // Seed brokers; when empty the address given to connect is the only seed
    pub servers: Vec<String>,
}

impl Default for ClientOpts {
    fn default() -> Self {
        ClientOpts {
            timeout: Duration::from_secs(10),
            retry: Duration::from_secs(1),
            max_frame: MAX_FRAME,
            on_error: Arc::new(|e| eprintln!("{e}")),
            psk: None,
            identity: "client".into(),
            servers: Vec::new(),
        }
    }
}
