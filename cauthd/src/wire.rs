//! Protocolo de `cauthd`: marcos de 4 bytes (longitud, big-endian) más JSON.
//! Una petición y una respuesta por conexión.

use crate::error::AuthError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, Read, Write};

pub const MAX_FRAME: usize = 64 * 1024;

#[derive(Debug)]
pub enum WireError {
    Eof,
    Io(io::Error),
    Empty,
    TooLarge(usize),
    Json(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Eof => f.write_str("conexión cerrada"),
            WireError::Io(e) => write!(f, "E/S: {e}"),
            WireError::Empty => f.write_str("marco vacío"),
            WireError::TooLarge(n) => write!(f, "marco demasiado grande ({n} bytes)"),
            WireError::Json(m) => write!(f, "mensaje no válido: {m}"),
        }
    }
}
impl std::error::Error for WireError {}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tamaño de marco no válido"));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, WireError> {
    let mut len = [0u8; 4];
    match r.read(&mut len[..1]) {
        Ok(0) => return Err(WireError::Eof),
        Ok(_) => {}
        Err(e) => return Err(WireError::Io(e)),
    }
    r.read_exact(&mut len[1..]).map_err(WireError::Io)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 {
        return Err(WireError::Empty);
    }
    if n > MAX_FRAME {
        return Err(WireError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).map_err(WireError::Io)?;
    Ok(buf)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Texto secreto: `Debug` no lo muestra.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Lo que `cprivd` pide aprobar (el hash lo calcula `cprivd`, en hexadecimal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub uid: u32,
    pub request_hash: String,
    pub require_pin: bool,
    pub biometric_max_failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Req {
    // socket del broker (solo root)
    Offer { query: Query },
    SubmitPin { query: Query, pin: Secret },
    SubmitBiometric { query: Query },
    // (variantes con llaves vacías: así `deny_unknown_fields` también rechaza campos extra)
    PublicKey {},
    // socket de usuarios (cada uno, solo su PIN)
    Status {},
    SetInitialPin { pin: Secret },
    ChangePin { old: Secret, new: Secret },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrKind {
    WrongPin,
    Locked,
    BiometricFailed,
    BiometricNotAllowed,
    NoPin,
    PinAlreadySet,
    PinInvalid,
    WrongUser,
    Forbidden,
    BadRequest,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Resp {
    Offer { method: String, pin_locked_for: u64 },
    Token { token: String },
    PublicKey { key: String },
    Status { has_pin: bool },
    Done,
    Err { kind: ErrKind, free_attempts: Option<u32>, retry_after: Option<u64>, message: String },
}

impl Resp {
    pub fn err(kind: ErrKind, message: &str) -> Resp {
        Resp::Err { kind, free_attempts: None, retry_after: None, message: message.to_string() }
    }

    pub fn from_auth_error(e: &AuthError) -> Resp {
        let mut r = Resp::err(ErrKind::Internal, &e.to_string());
        if let Resp::Err { kind, free_attempts, retry_after, message } = &mut r {
            match e {
                AuthError::WrongUser => *kind = ErrKind::WrongUser,
                AuthError::NoPin => *kind = ErrKind::NoPin,
                AuthError::PinAlreadySet => *kind = ErrKind::PinAlreadySet,
                AuthError::PinInvalid(_) => *kind = ErrKind::PinInvalid,
                AuthError::Locked { retry_after: t } => {
                    *kind = ErrKind::Locked;
                    *retry_after = Some(*t);
                }
                AuthError::WrongPin { free_attempts: n } => {
                    *kind = ErrKind::WrongPin;
                    *free_attempts = Some(*n);
                }
                AuthError::BiometricNotAllowed => *kind = ErrKind::BiometricNotAllowed,
                AuthError::BiometricFailed => *kind = ErrKind::BiometricFailed,
                // los detalles de almacenamiento no salen del daemon
                AuthError::Storage(_) | AuthError::Internal(_) => *message = "error interno".into(),
            }
        }
        r
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("Resp siempre es serializable")
    }
}
