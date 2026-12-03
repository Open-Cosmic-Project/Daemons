//! PIN: política y hash argon2id (formato PHC, con sal aleatoria).

use crate::error::AuthError;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};

pub const PIN_MIN_LEN: usize = 6;
pub const PIN_MAX_LEN: usize = 128;

// Tope a los parámetros de un hash LEÍDO del disco: si alguien manipula el
// estado, no puede obligarnos a reservar gigabytes al verificar.
const MAX_M_KIB: u32 = 262_144; // 256 MiB
const MAX_T: u32 = 10;
const MAX_P: u32 = 8;

/// Parámetros de argon2id para PINs NUEVOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Default for PinParams {
    /// 19 MiB, 2 pasadas, 1 hilo (recomendación OWASP para argon2id).
    fn default() -> Self {
        PinParams { m_kib: 19_456, t: 2, p: 1 }
    }
}

impl PinParams {
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, AuthError> {
        if m_kib > MAX_M_KIB || t > MAX_T || p > MAX_P {
            return Err(AuthError::Internal("parámetros de argon2 fuera de rango".into()));
        }
        Params::new(m_kib, t, p, None)
            .map_err(|e| AuthError::Internal(format!("parámetros de argon2: {e}")))?;
        Ok(PinParams { m_kib, t, p })
    }
}

/// Política de PIN: entre 6 y 128 bytes, sin NUL. Puede ser alfanumérico.
pub fn validate_pin(pin: &str) -> Result<(), AuthError> {
    if pin.len() < PIN_MIN_LEN {
        return Err(AuthError::PinInvalid(format!("mínimo {PIN_MIN_LEN} caracteres")));
    }
    if pin.len() > PIN_MAX_LEN {
        return Err(AuthError::PinInvalid(format!("máximo {PIN_MAX_LEN} bytes")));
    }
    if pin.contains('\0') {
        return Err(AuthError::PinInvalid("no puede contener NUL".into()));
    }
    Ok(())
}

pub fn hash_pin(pin: &str, params: PinParams) -> Result<String, AuthError> {
    validate_pin(pin)?;
    let internal = |e: &dyn std::fmt::Display| AuthError::Internal(format!("argon2: {e}"));
    let mut salt_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| internal(&e))?;
    let p = Params::new(params.m_kib, params.t, params.p, None).map_err(|e| internal(&e))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let phc = a2.hash_password(pin.as_bytes(), &salt).map_err(|e| internal(&e))?;
    Ok(phc.to_string())
}

/// ¿Es un hash que aceptamos VERIFICAR? Solo argon2id y con parámetros por
/// debajo de los topes. No calcula nada: sirve para no reservar memoria por un
/// hash manipulado en disco.
pub fn phc_is_acceptable(phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return false;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    params.m_cost() <= MAX_M_KIB && params.t_cost() <= MAX_T && params.p_cost() <= MAX_P
}

/// `true` solo si el PIN coincide. Cualquier problema (hash ilegible o no
/// aceptable, PIN demasiado largo) es `false`.
pub fn verify_pin(pin: &str, phc: &str) -> bool {
    if pin.len() > PIN_MAX_LEN || !phc_is_acceptable(phc) {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default().verify_password(pin.as_bytes(), &parsed).is_ok()
}
