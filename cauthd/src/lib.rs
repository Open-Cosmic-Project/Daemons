//! cauthd (lógica): autenticación de usuario y emisión de tokens.
//!
//! Esta etapa es solo biblioteca; el daemon (socket, `SO_PEERCRED`, arranque
//! bajo demanda) viene después y solo la envolverá.
//!
//! Reglas de diseño (todas con test):
//! - el PIN es la base: siempre se puede usar, y se guarda con argon2id;
//! - la biometría es opcional y se elige primero cuando está disponible, la
//!   regla no exige PIN y no se agotó el máximo de fallos seguidos;
//! - cada intento se REGISTRA en disco ANTES de comprobarlo, y se borra solo
//!   si acierta; matar el proceso o cortar la corriente a mitad no regala
//!   intentos gratis;
//! - si no se puede persistir el intento, se deniega aunque la credencial sea
//!   correcta (falla cerrada); un estado corrupto nunca se "reinicia";
//! - biometría fallida o con error cuenta como fallo;
//! - la clave de firma y el estado viven en un directorio privado del
//!   daemon (SELinux lo protegerá de `sudo_t` en la fase 1).
//!
//! Límite conocido: el bloqueo por intentos usa el reloj de pared. Quien pueda
//! adelantar el reloj del sistema puede saltarse la espera; un elemento seguro
//! con contador monotónico lo resuelve del todo, y en QEMU no existe.

mod auth;
pub mod client;
mod error;
pub mod keys;
mod pin;
pub mod server;
mod state;
pub mod tty;
pub mod wire;

pub use auth::{
    lock_delay, Authenticator, Biometric, Credential, NoBiometric, Offer, Request,
    DEFAULT_TOKEN_TTL, FREE_ATTEMPTS,
};
pub use cosmic_authtoken::Method;
pub use error::AuthError;
pub use pin::{
    hash_pin, phc_is_acceptable, validate_pin, verify_pin, PinParams, PIN_MAX_LEN, PIN_MIN_LEN,
};
pub use state::{State, Store};
