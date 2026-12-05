//! `AuthBackend` que habla con el daemon `cauthd` por su socket.
//!
//! `cprivd` no tiene la clave de firma: solo la pública, que pide a `cauthd`
//! al arrancar, y con ella verifica cada token (ver `Broker::answer`).

use crate::broker::{AuthBackend, AuthFailure, AuthOffer, AuthQuery, Cred};
use cauthd::client::{Client, ClientError};
use cauthd::wire::{hex, ErrKind, Query};
use std::path::PathBuf;

pub struct CauthdBackend {
    client: Client,
}

impl CauthdBackend {
    pub fn new(socket: impl Into<PathBuf>, expected_uid: u32) -> CauthdBackend {
        CauthdBackend { client: Client::new(socket, expected_uid) }
    }

    /// Clave pública con la que se verifican los tokens.
    pub fn public_key(&self) -> Result<[u8; 32], ClientError> {
        self.client.public_key()
    }
}

fn query(q: &AuthQuery) -> Query {
    Query {
        uid: q.uid,
        request_hash: hex(&q.request_hash),
        require_pin: q.require_pin,
        biometric_max_failures: q.biometric_max_failures,
    }
}

fn map(e: ClientError) -> AuthFailure {
    match e {
        ClientError::Remote { kind, free_attempts, retry_after, message } => match kind {
            ErrKind::WrongPin => AuthFailure::WrongPin { free_attempts: free_attempts.unwrap_or(0) },
            ErrKind::Locked => AuthFailure::Locked { retry_after: retry_after.unwrap_or(1) },
            ErrKind::BiometricFailed => AuthFailure::BiometricFailed,
            ErrKind::BiometricNotAllowed => AuthFailure::BiometricNotAllowed,
            ErrKind::NoPin => AuthFailure::NoPin,
            _ => AuthFailure::Unavailable(message),
        },
        other => AuthFailure::Unavailable(other.to_string()),
    }
}

impl AuthBackend for CauthdBackend {
    fn offer(&mut self, q: &AuthQuery, _now: u64) -> Result<AuthOffer, AuthFailure> {
        let (method, pin_locked_for) = self.client.offer(&query(q)).map_err(map)?;
        Ok(AuthOffer { method, pin_locked_for })
    }

    fn submit(&mut self, q: &AuthQuery, cred: Cred, _now: u64) -> Result<Vec<u8>, AuthFailure> {
        match cred {
            Cred::Pin(p) => self.client.submit_pin(&query(q), &p),
            Cred::Biometric => self.client.submit_biometric(&query(q)),
        }
        .map_err(map)
    }
}
