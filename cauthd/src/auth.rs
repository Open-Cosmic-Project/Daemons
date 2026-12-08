//! Orquestación: elegir método, contar intentos, verificar y emitir token.

use crate::error::AuthError;
use crate::pin::{hash_pin, validate_pin, verify_pin, PinParams};
use crate::state::{State, Store};
use cosmic_authtoken::{Method, Signer};

/// Segundos de vida de un token emitido.
pub const DEFAULT_TOKEN_TTL: u64 = 30;
/// Fallos de PIN seguidos permitidos antes del primer bloqueo.
pub const FREE_ATTEMPTS: u32 = 5;

/// Espera obligatoria tras `failures` fallos seguidos de PIN:
/// 0 s hasta 4 fallos, luego 30 s y se duplica por cada fallo más, con tope
/// de 1 hora.
pub fn lock_delay(failures: u32) -> u64 {
    if failures < FREE_ATTEMPTS {
        return 0;
    }
    let doublings = (failures - FREE_ATTEMPTS).min(7);
    (30u64 << doublings).min(3600)
}

/// Segundos que faltan para poder volver a probar el PIN. Nunca más que el
/// retraso que corresponde a la racha de fallos: si el reloj retrocede (un
/// dispositivo sin RTC arranca en 1970, antes de tener la hora) no se queda
/// bloqueado décadas. Adelantar el reloj sigue siendo el límite conocido.
fn remaining_lock(st: &State, now: u64) -> u64 {
    let delay = lock_delay(st.pin_failures);
    st.last_failure.saturating_add(delay).saturating_sub(now).min(delay)
}

/// Lo que `cprivd` pide aprobar. `request_hash` lo calcula `cprivd`
/// (`cosmic_authtoken::request_hash`), y `require_pin` y
/// `biometric_max_failures` salen de su `sudo.conf`.
#[derive(Debug, Clone)]
pub struct Request {
    pub uid: u32,
    pub request_hash: [u8; 32],
    pub require_pin: bool,
    pub biometric_max_failures: u32,
}

pub enum Credential<'a> {
    Pin(&'a str),
    Biometric,
}

/// Qué conviene pedirle ahora al usuario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer {
    pub method: Method,
    /// Segundos que faltan para poder probar el PIN (0 = ya se puede).
    pub pin_locked_for: u64,
}

/// Backend de biometría. En hardware real debe apoyarse en el TEE o en un
/// elemento seguro; aquí solo es una interfaz.
pub trait Biometric {
    fn available(&self, uid: u32) -> bool;
    /// `Ok(true)` solo si el hardware confirma al usuario. Un error cuenta
    /// como fallo.
    fn verify(&mut self, uid: u32) -> Result<bool, String>;
}

/// Sin biometría: el PIN es el único método.
pub struct NoBiometric;

impl Biometric for NoBiometric {
    fn available(&self, _uid: u32) -> bool {
        false
    }
    fn verify(&mut self, _uid: u32) -> Result<bool, String> {
        Ok(false)
    }
}

/// Autenticador de UN usuario.
pub struct Authenticator<B: Biometric> {
    uid: u32,
    store: Store,
    signer: Signer,
    bio: B,
    params: PinParams,
    token_ttl: u64,
}

impl<B: Biometric> Authenticator<B> {
    pub fn new(uid: u32, store: Store, signer: Signer, bio: B, params: PinParams) -> Self {
        Authenticator { uid, store, signer, bio, params, token_ttl: DEFAULT_TOKEN_TTL }
    }

    /// Clave pública con la que `cprivd` verifica los tokens.
    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public()
    }

    pub fn biometric_mut(&mut self) -> &mut B {
        &mut self.bio
    }

    pub fn has_pin(&self) -> Result<bool, AuthError> {
        Ok(self.store.load()?.pin_hash.is_some())
    }

    /// Primer PIN. Si ya hay uno, hay que usar `change_pin`.
    pub fn set_initial_pin(&mut self, pin: &str) -> Result<(), AuthError> {
        let mut st = self.store.load()?;
        if st.pin_hash.is_some() {
            return Err(AuthError::PinAlreadySet);
        }
        st.pin_hash = Some(hash_pin(pin, self.params)?);
        self.store.save(&st)
    }

    /// Cambiar el PIN exige el actual, y ese intento cuenta como cualquier
    /// otro para el bloqueo.
    pub fn change_pin(&mut self, old: &str, new: &str, now: u64) -> Result<(), AuthError> {
        validate_pin(new)?;
        self.check_pin_counted(old, now)?;
        let mut st = self.store.load()?;
        st.pin_hash = Some(hash_pin(new, self.params)?);
        self.store.save(&st)
    }

    fn bio_allowed(&self, st: &State, req: &Request) -> bool {
        !req.require_pin
            && req.biometric_max_failures >= 1
            && st.bio_failures < req.biometric_max_failures
            && self.bio.available(self.uid)
    }

    pub fn offer(&self, req: &Request, now: u64) -> Result<Offer, AuthError> {
        self.check_user(req)?;
        let st = self.store.load()?;
        if st.pin_hash.is_none() {
            return Err(AuthError::NoPin); // el PIN es la base: sin PIN no se ofrece nada
        }
        let method = if self.bio_allowed(&st, req) { Method::Biometric } else { Method::Pin };
        Ok(Offer { method, pin_locked_for: remaining_lock(&st, now) })
    }

    pub fn submit(
        &mut self,
        req: &Request,
        cred: Credential<'_>,
        now: u64,
    ) -> Result<Vec<u8>, AuthError> {
        self.check_user(req)?;
        let method = match cred {
            Credential::Pin(pin) => {
                self.check_pin_counted(pin, now)?;
                Method::Pin
            }
            Credential::Biometric => {
                self.check_bio_counted(req)?;
                Method::Biometric
            }
        };
        self.signer
            .issue(self.uid, method, req.request_hash, now, self.token_ttl)
            .map_err(|e| AuthError::Internal(e.to_string()))
    }

    fn check_user(&self, req: &Request) -> Result<(), AuthError> {
        if req.uid != self.uid {
            return Err(AuthError::WrongUser);
        }
        Ok(())
    }

    /// El intento se anota y se persiste ANTES de comprobar el PIN.
    fn check_pin_counted(&mut self, pin: &str, now: u64) -> Result<(), AuthError> {
        let mut st = self.store.load()?;
        let hash = st.pin_hash.clone().ok_or(AuthError::NoPin)?;
        let wait = remaining_lock(&st, now);
        if wait > 0 {
            return Err(AuthError::Locked { retry_after: wait });
        }
        st.pin_failures = st.pin_failures.saturating_add(1);
        st.last_failure = now;
        self.store.save(&st)?; // si no se puede anotar, se deniega

        if verify_pin(pin, &hash) {
            st.pin_failures = 0;
            st.last_failure = 0;
            st.bio_failures = 0; // acertar el PIN rehabilita la biometría
            self.store.save(&st)?;
            Ok(())
        } else {
            Err(AuthError::WrongPin {
                free_attempts: FREE_ATTEMPTS.saturating_sub(st.pin_failures),
            })
        }
    }

    fn check_bio_counted(&mut self, req: &Request) -> Result<(), AuthError> {
        let mut st = self.store.load()?;
        if st.pin_hash.is_none() {
            return Err(AuthError::NoPin); // la biometría no sustituye al PIN: sin PIN no hay nada
        }
        if !self.bio_allowed(&st, req) {
            return Err(AuthError::BiometricNotAllowed);
        }
        st.bio_failures = st.bio_failures.saturating_add(1);
        self.store.save(&st)?;
        match self.bio.verify(self.uid) {
            Ok(true) => {
                st.bio_failures = 0;
                self.store.save(&st)?;
                Ok(())
            }
            _ => Err(AuthError::BiometricFailed),
        }
    }
}
