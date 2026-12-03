use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// La solicitud es de otro usuario que el de este autenticador.
    WrongUser,
    /// Todavía no hay PIN configurado.
    NoPin,
    PinAlreadySet,
    /// El PIN nuevo no cumple la política.
    PinInvalid(String),
    /// Demasiados fallos: reintentar dentro de `retry_after` segundos.
    Locked { retry_after: u64 },
    /// PIN incorrecto; quedan `free_attempts` intentos antes de bloquear.
    WrongPin { free_attempts: u32 },
    /// La biometría no está permitida ahora (sin sensor, regla con PIN
    /// obligatorio o fallos agotados).
    BiometricNotAllowed,
    BiometricFailed,
    /// No se pudo leer o escribir el estado: se deniega.
    Storage(String),
    Internal(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::WrongUser => f.write_str("la solicitud es de otro usuario"),
            AuthError::NoPin => f.write_str("no hay PIN configurado"),
            AuthError::PinAlreadySet => f.write_str("ya hay un PIN configurado"),
            AuthError::PinInvalid(m) => write!(f, "PIN no válido: {m}"),
            AuthError::Locked { retry_after } => {
                write!(f, "demasiados intentos; reintenta en {retry_after} s")
            }
            AuthError::WrongPin { free_attempts } => {
                write!(f, "PIN incorrecto ({free_attempts} intentos antes del bloqueo)")
            }
            AuthError::BiometricNotAllowed => f.write_str("biometría no permitida; usa el PIN"),
            AuthError::BiometricFailed => f.write_str("biometría no reconocida"),
            AuthError::Storage(m) => write!(f, "almacenamiento: {m}"),
            AuthError::Internal(m) => write!(f, "error interno: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}
