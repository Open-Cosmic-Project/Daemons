//! Cliente de `cauthd`. Antes de enviar nada comprueba, con `SO_PEERCRED`,
//! que quien atiende el socket es el uid esperado (root): un socket falso no
//! recibe PINs.

use crate::wire::*;
use cosmic_authtoken::Method;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::fmt;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Wire(String),
    WrongServer(String),
    /// Respuesta de error del daemon.
    Remote { kind: ErrKind, free_attempts: Option<u32>, retry_after: Option<u64>, message: String },
    /// Respuesta de otro tipo que la esperada.
    Unexpected,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "E/S: {e}"),
            ClientError::Wire(m) => write!(f, "protocolo: {m}"),
            ClientError::WrongServer(m) => write!(f, "servicio no confiable: {m}"),
            ClientError::Remote { message, .. } => f.write_str(message),
            ClientError::Unexpected => f.write_str("respuesta inesperada"),
        }
    }
}
impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}
impl From<WireError> for ClientError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Io(e) => ClientError::Io(e),
            other => ClientError::Wire(other.to_string()),
        }
    }
}

pub struct Client {
    path: PathBuf,
    expected_uid: u32,
    timeout: Duration,
}

impl Client {
    pub fn new(path: impl Into<PathBuf>, expected_uid: u32) -> Client {
        Client { path: path.into(), expected_uid, timeout: Duration::from_secs(60) }
    }

    pub fn with_timeout(mut self, t: Duration) -> Client {
        self.timeout = t;
        self
    }

    fn call(&self, req: &Req) -> Result<Resp, ClientError> {
        let mut s = UnixStream::connect(&self.path)?;
        let cred = getsockopt(&s, PeerCredentials).map_err(|e| ClientError::Io(e.into()))?;
        if cred.uid() != self.expected_uid {
            return Err(ClientError::WrongServer(format!(
                "el socket lo atiende el uid {}, no el {}",
                cred.uid(),
                self.expected_uid
            )));
        }
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        let bytes = serde_json::to_vec(req).map_err(|e| ClientError::Wire(e.to_string()))?;
        write_frame(&mut s, &bytes)?;
        let resp: Resp = serde_json::from_slice(&read_frame(&mut s)?)
            .map_err(|e| ClientError::Wire(format!("respuesta no válida: {e}")))?;
        match resp {
            Resp::Err { kind, free_attempts, retry_after, message } => {
                Err(ClientError::Remote { kind, free_attempts, retry_after, message })
            }
            ok => Ok(ok),
        }
    }

    pub fn offer(&self, q: &Query) -> Result<(Method, u64), ClientError> {
        match self.call(&Req::Offer { query: q.clone() })? {
            Resp::Offer { method, pin_locked_for } => {
                let m = match method.as_str() {
                    "pin" => Method::Pin,
                    "biometric" => Method::Biometric,
                    _ => return Err(ClientError::Unexpected),
                };
                Ok((m, pin_locked_for))
            }
            _ => Err(ClientError::Unexpected),
        }
    }

    fn token(resp: Resp) -> Result<Vec<u8>, ClientError> {
        match resp {
            Resp::Token { token } => unhex(&token).ok_or(ClientError::Unexpected),
            _ => Err(ClientError::Unexpected),
        }
    }

    pub fn submit_pin(&self, q: &Query, pin: &str) -> Result<Vec<u8>, ClientError> {
        Self::token(self.call(&Req::SubmitPin { query: q.clone(), pin: Secret::new(pin) })?)
    }

    pub fn submit_biometric(&self, q: &Query) -> Result<Vec<u8>, ClientError> {
        Self::token(self.call(&Req::SubmitBiometric { query: q.clone() })?)
    }

    pub fn public_key(&self) -> Result<[u8; 32], ClientError> {
        match self.call(&Req::PublicKey {})? {
            Resp::PublicKey { key } => unhex(&key)
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .ok_or(ClientError::Unexpected),
            _ => Err(ClientError::Unexpected),
        }
    }

    pub fn has_pin(&self) -> Result<bool, ClientError> {
        match self.call(&Req::Status {})? {
            Resp::Status { has_pin } => Ok(has_pin),
            _ => Err(ClientError::Unexpected),
        }
    }

    pub fn set_initial_pin(&self, pin: &str) -> Result<(), ClientError> {
        match self.call(&Req::SetInitialPin { pin: Secret::new(pin) })? {
            Resp::Done => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }

    pub fn change_pin(&self, old: &str, new: &str) -> Result<(), ClientError> {
        match self.call(&Req::ChangePin { old: Secret::new(old), new: Secret::new(new) })? {
            Resp::Done => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }
}
