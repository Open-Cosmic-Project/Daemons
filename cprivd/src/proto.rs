//! Protocolo entre el cliente `sudo` y `cprivd`.
//!
//! Marcos de 4 bytes (longitud, big-endian) más JSON, con tope de tamaño que
//! se comprueba ANTES de reservar memoria. Los mensajes del cliente rechazan
//! campos desconocidos. El PIN viaja en un tipo cuyo `Debug` está tapado para
//! que no acabe en un registro.

use crate::broker::{AuthFailure, Outcome};
use cosmic_authtoken::Method;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, Read, Write};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;

#[derive(Debug)]
pub enum ProtoError {
    /// Conexión cerrada limpiamente entre mensajes.
    Eof,
    Io(io::Error),
    Empty,
    TooLarge(usize),
    Json(String),
    Version(u32),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::Eof => f.write_str("conexión cerrada"),
            ProtoError::Io(e) => write!(f, "E/S: {e}"),
            ProtoError::Empty => f.write_str("marco vacío"),
            ProtoError::TooLarge(n) => write!(f, "marco demasiado grande ({n} bytes)"),
            ProtoError::Json(m) => write!(f, "mensaje no válido: {m}"),
            ProtoError::Version(v) => write!(f, "versión de protocolo no soportada: {v}"),
        }
    }
}
impl std::error::Error for ProtoError {}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tamaño de marco no válido"));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, ProtoError> {
    let mut len = [0u8; 4];
    match r.read(&mut len[..1]) {
        Ok(0) => return Err(ProtoError::Eof),
        Ok(_) => {}
        Err(e) => return Err(ProtoError::Io(e)),
    }
    r.read_exact(&mut len[1..]).map_err(ProtoError::Io)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 {
        return Err(ProtoError::Empty);
    }
    if n > MAX_FRAME {
        return Err(ProtoError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).map_err(ProtoError::Io)?;
    Ok(buf)
}

/// Texto secreto: `Debug` no lo muestra.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMsg {
    Run {
        v: u32,
        argv: Vec<String>,
        #[serde(default)]
        term: Option<String>,
    },
    Pin { challenge: u64, pin: Secret },
    Biometric { challenge: u64 },
    Cancel { challenge: u64 },
}

impl ClientMsg {
    pub fn parse(bytes: &[u8]) -> Result<ClientMsg, ProtoError> {
        let msg: ClientMsg =
            serde_json::from_slice(bytes).map_err(|e| ProtoError::Json(e.to_string()))?;
        if let ClientMsg::Run { v, .. } = &msg
            && *v != PROTOCOL_VERSION
        {
            return Err(ProtoError::Version(*v));
        }
        Ok(msg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ServerMsg {
    Challenge {
        challenge: u64,
        method: String,
        pin_locked_for: u64,
        exe: String,
        args: Vec<String>,
        profile: String,
        require_pin: bool,
    },
    Retry {
        reason: String,
        method: String,
        free_attempts: Option<u32>,
        retry_after: Option<u64>,
        pin_locked_for: u64,
    },
    Granted,
    /// El programa terminó (código de salida; 128+n si lo mató la señal n).
    Exit { code: i32 },
    Denied { reason: String },
}

fn method_name(m: Method) -> String {
    match m {
        Method::Pin => "pin",
        Method::Biometric => "biometric",
    }
    .to_string()
}

impl ServerMsg {
    pub fn from_outcome(o: &Outcome) -> ServerMsg {
        match o {
            Outcome::Challenge(c) => ServerMsg::Challenge {
                challenge: c.id,
                method: method_name(c.method),
                pin_locked_for: c.pin_locked_for,
                exe: c.exe.to_string_lossy().into_owned(),
                args: c.args.clone(),
                profile: c.profile.clone(),
                require_pin: c.require_pin,
            },
            Outcome::Retry(r) => {
                let (reason, free, after) = match &r.failure {
                    AuthFailure::WrongPin { free_attempts } => ("PIN incorrecto", Some(*free_attempts), None),
                    AuthFailure::Locked { retry_after } => ("PIN bloqueado temporalmente", None, Some(*retry_after)),
                    AuthFailure::BiometricFailed => ("biometría no reconocida", None, None),
                    AuthFailure::BiometricNotAllowed => ("biometría no permitida; usa el PIN", None, None),
                    _ => ("intento fallido", None, None),
                };
                ServerMsg::Retry {
                    reason: reason.to_string(),
                    method: method_name(r.method),
                    free_attempts: free,
                    retry_after: after,
                    pin_locked_for: r.pin_locked_for,
                }
            }
            Outcome::Launch(_) => ServerMsg::Granted,
            Outcome::Denied(d) => ServerMsg::Denied { reason: d.public().to_string() },
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("ServerMsg siempre es serializable")
    }
}
