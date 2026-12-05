//! El broker: de una solicitud a un `LaunchSpec`, o a un rechazo.

use crate::exe::{ExeError, ExeResolver};
use crate::identity::{Directory, Identity};
use cosmic_authtoken::{request_hash, Method, Verifier};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use sudo_conf::{Config, Profile};

pub const MAX_ARGC: usize = 256;
pub const MAX_ARG_BYTES: usize = 32 * 1024;
pub const MAX_TOTAL_BYTES: usize = 128 * 1024;
/// Segundos que vive un desafío sin respuesta.
pub const CHALLENGE_TTL: u64 = 60;
pub const MAX_PENDING_PER_UID: usize = 4;
pub const MAX_PENDING_TOTAL: usize = 64;
/// Respuestas (PIN o biometría) admitidas por desafío.
pub const MAX_ANSWERS: u32 = 10;

/// Quién habla, según el kernel (`SO_PEERCRED`), nunca según el mensaje.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
}

pub enum Cred {
    Pin(String),
    Biometric,
}

impl fmt::Debug for Cred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cred::Pin(_) => f.write_str("Pin(***)"),
            Cred::Biometric => f.write_str("Biometric"),
        }
    }
}

/// Lo que el autenticador necesita saber de la solicitud.
#[derive(Debug, Clone)]
pub struct AuthQuery {
    pub uid: u32,
    pub request_hash: [u8; 32],
    pub require_pin: bool,
    pub biometric_max_failures: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthOffer {
    pub method: Method,
    pub pin_locked_for: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    WrongPin { free_attempts: u32 },
    Locked { retry_after: u64 },
    BiometricFailed,
    BiometricNotAllowed,
    NoPin,
    Unavailable(String),
}

/// El autenticador (`cauthd`). `cprivd` no confía en él: verifica el token.
pub trait AuthBackend {
    fn offer(&mut self, q: &AuthQuery, now: u64) -> Result<AuthOffer, AuthFailure>;
    fn submit(&mut self, q: &AuthQuery, cred: Cred, now: u64) -> Result<Vec<u8>, AuthFailure>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    UnknownUser,
    NotAllowed,
    BadRequest(String),
    Exe(ExeError),
    TooManyPending,
    NoSuchChallenge,
    ChallengeExpired,
    TooManyAnswers,
    NoPinSet,
    AuthUnavailable(String),
    TokenRejected(String),
}

impl DenyReason {
    /// Texto para el cliente: no revela rutas ni detalles internos.
    pub fn public(&self) -> &'static str {
        match self {
            DenyReason::UnknownUser | DenyReason::NotAllowed => "no permitido",
            DenyReason::BadRequest(_) => "solicitud no válida",
            DenyReason::Exe(_) => "ejecutable no válido o no confiable",
            DenyReason::TooManyPending => "demasiadas solicitudes pendientes",
            DenyReason::NoSuchChallenge | DenyReason::ChallengeExpired => "desafío inexistente o caducado",
            DenyReason::TooManyAnswers => "demasiados intentos en este desafío",
            DenyReason::NoPinSet => "no hay PIN configurado",
            DenyReason::AuthUnavailable(_) => "autenticación no disponible",
            DenyReason::TokenRejected(_) => "aprobación rechazada",
        }
    }
}

impl fmt::Display for DenyReason {
    /// Detalle completo, para el registro de auditoría.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::UnknownUser => f.write_str("uid sin usuario"),
            DenyReason::NotAllowed => f.write_str("ninguna regla coincide"),
            DenyReason::BadRequest(m) => write!(f, "solicitud no válida: {m}"),
            DenyReason::Exe(e) => write!(f, "{e}"),
            DenyReason::TooManyPending => f.write_str("demasiados desafíos pendientes"),
            DenyReason::NoSuchChallenge => f.write_str("desafío inexistente o de otro usuario"),
            DenyReason::ChallengeExpired => f.write_str("desafío caducado"),
            DenyReason::TooManyAnswers => f.write_str("demasiadas respuestas"),
            DenyReason::NoPinSet => f.write_str("sin PIN"),
            DenyReason::AuthUnavailable(m) => write!(f, "autenticador no disponible: {m}"),
            DenyReason::TokenRejected(m) => write!(f, "token rechazado: {m}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeInfo {
    pub id: u64,
    pub method: Method,
    pub pin_locked_for: u64,
    /// Lo que de verdad se va a ejecutar, para mostrarlo al usuario.
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub profile: String,
    pub require_pin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryInfo {
    pub failure: AuthFailure,
    /// Qué conviene pedir ahora (puede haber cambiado a PIN).
    pub method: Method,
    pub pin_locked_for: u64,
}

/// Todo lo que el lanzador necesita; nada de esto lo elige el cliente salvo
/// `argv` (y `TERM`, validado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Archivo REAL a ejecutar (el lanzador debe usar `execveat` sobre un
    /// descriptor abierto de él).
    pub exe: PathBuf,
    /// `argv` tal cual lo pidió el usuario: los binarios multillamada
    /// (coreutils) dependen de `argv[0]`.
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub profile: Profile,
    pub requested_by_uid: u32,
    pub requested_by_user: String,
    pub rule_index: usize,
    pub auth_method: Method,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Challenge(ChallengeInfo),
    Retry(RetryInfo),
    Launch(LaunchSpec),
    Denied(DenyReason),
}

struct Pending {
    peer_uid: u32,
    identity: Identity,
    exe: PathBuf,
    argv: Vec<String>,
    term: Option<String>,
    profile: Profile,
    rule_index: usize,
    query: AuthQuery,
    expires: u64,
    answers: u32,
}

pub struct Broker<A: AuthBackend, D: Directory> {
    cfg: Config,
    verifier: Verifier,
    auth: A,
    dir: D,
    exes: ExeResolver,
    pending: HashMap<u64, Pending>,
}

fn valid_term(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 32
        && t.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

impl<A: AuthBackend, D: Directory> Broker<A, D> {
    pub fn new(cfg: Config, verifier: Verifier, auth: A, dir: D, exes: ExeResolver) -> Self {
        Broker { cfg, verifier, auth, dir, exes, pending: HashMap::new() }
    }

    pub fn auth_mut(&mut self) -> &mut A {
        &mut self.auth
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn validate_argv(argv: &[String]) -> Result<(), DenyReason> {
        let bad = |m: &str| Err(DenyReason::BadRequest(m.into()));
        if argv.is_empty() {
            return bad("argv vacío");
        }
        if argv.len() > MAX_ARGC {
            return bad("demasiados argumentos");
        }
        let mut total = 0usize;
        for a in argv {
            if a.len() > MAX_ARG_BYTES || a.contains('\0') {
                return bad("argumento demasiado largo o con NUL");
            }
            total += a.len() + 1;
        }
        if total > MAX_TOTAL_BYTES {
            return bad("solicitud demasiado grande");
        }
        Ok(())
    }

    /// Paso 1: ¿se puede, con qué perfil y cómo se autentica?
    pub fn begin(&mut self, peer: &Peer, argv: &[String], term: Option<&str>, now: u64) -> Outcome {
        self.pending.retain(|_, p| p.expires > now);
        if let Err(r) = Self::validate_argv(argv) {
            return Outcome::Denied(r);
        }
        let Some(identity) = self.dir.identity(peer.uid) else {
            return Outcome::Denied(DenyReason::UnknownUser);
        };
        let exe = match self.exes.resolve(&argv[0]) {
            Ok(p) => p,
            Err(e) => return Outcome::Denied(DenyReason::Exe(e)),
        };
        let Some(exe_str) = exe.to_str() else {
            return Outcome::Denied(DenyReason::Exe(ExeError::Invalid("ruta no UTF-8".into())));
        };
        let groups: Vec<&str> = identity.groups.iter().map(String::as_str).collect();
        let Some(decision) = self.cfg.decide(&identity.user, &groups, exe_str) else {
            return Outcome::Denied(DenyReason::NotAllowed);
        };

        let mine = self.pending.values().filter(|p| p.peer_uid == peer.uid).count();
        if mine >= MAX_PENDING_PER_UID || self.pending.len() >= MAX_PENDING_TOTAL {
            return Outcome::Denied(DenyReason::TooManyPending);
        }

        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let hash = request_hash(peer.uid, &decision.profile.name, exe_str, &args);
        let bio_max = if self.cfg.auth.methods.contains(&sudo_conf::Method::Biometric) {
            self.cfg.auth.biometric_max_failures
        } else {
            0
        };
        let query = AuthQuery {
            uid: peer.uid,
            request_hash: hash,
            require_pin: decision.require_pin,
            biometric_max_failures: bio_max,
        };
        let offer = match self.auth.offer(&query, now) {
            Ok(o) => o,
            Err(AuthFailure::NoPin) => return Outcome::Denied(DenyReason::NoPinSet),
            Err(f) => return Outcome::Denied(DenyReason::AuthUnavailable(format!("{f:?}"))),
        };

        let id = loop {
            let c = OsRng.next_u64();
            if c != 0 && !self.pending.contains_key(&c) {
                break c;
            }
        };
        let info = ChallengeInfo {
            id,
            method: offer.method,
            pin_locked_for: offer.pin_locked_for,
            exe: exe.clone(),
            args: argv[1..].to_vec(),
            profile: decision.profile.name.clone(),
            require_pin: decision.require_pin,
        };
        self.pending.insert(
            id,
            Pending {
                peer_uid: peer.uid,
                identity,
                exe,
                argv: argv.to_vec(),
                term: term.filter(|t| valid_term(t)).map(str::to_string),
                profile: decision.profile.clone(),
                rule_index: decision.rule_index,
                query,
                expires: now.saturating_add(CHALLENGE_TTL),
                answers: 0,
            },
        );
        Outcome::Challenge(info)
    }

    /// Paso 2: una credencial para un desafío abierto.
    pub fn answer(&mut self, peer: &Peer, id: u64, cred: Cred, now: u64) -> Outcome {
        // un desafío ajeno es indistinguible de uno inexistente
        match self.pending.get(&id) {
            Some(p) if p.peer_uid == peer.uid => {}
            _ => return Outcome::Denied(DenyReason::NoSuchChallenge),
        }
        let mut p = self.pending.remove(&id).expect("comprobado arriba");
        if now >= p.expires {
            return Outcome::Denied(DenyReason::ChallengeExpired);
        }
        p.answers += 1;
        if p.answers > MAX_ANSWERS {
            return Outcome::Denied(DenyReason::TooManyAnswers);
        }

        let token = match self.auth.submit(&p.query, cred, now) {
            Ok(t) => t,
            Err(AuthFailure::NoPin) => return Outcome::Denied(DenyReason::NoPinSet),
            Err(AuthFailure::Unavailable(m)) => return Outcome::Denied(DenyReason::AuthUnavailable(m)),
            Err(failure) => {
                let (method, locked) = match self.auth.offer(&p.query, now) {
                    Ok(o) => (o.method, o.pin_locked_for),
                    Err(_) => (Method::Pin, 0),
                };
                self.pending.insert(id, p);
                return Outcome::Retry(RetryInfo { failure, method, pin_locked_for: locked });
            }
        };

        // No se confía en el autenticador: se verifica el token aquí.
        let claims = match self.verifier.verify(&token, &p.query.request_hash, now) {
            Ok(c) => c,
            Err(e) => return Outcome::Denied(DenyReason::TokenRejected(e.to_string())),
        };
        if claims.uid != p.peer_uid {
            return Outcome::Denied(DenyReason::TokenRejected("token de otro usuario".into()));
        }
        if p.query.require_pin && claims.method != Method::Pin {
            return Outcome::Denied(DenyReason::TokenRejected("la regla exige PIN".into()));
        }
        let configured = match claims.method {
            Method::Pin => self.cfg.auth.methods.contains(&sudo_conf::Method::Pin),
            Method::Biometric => self.cfg.auth.methods.contains(&sudo_conf::Method::Biometric),
        };
        if !configured {
            return Outcome::Denied(DenyReason::TokenRejected("método no configurado".into()));
        }

        let mut env = vec![
            ("PATH".to_string(), self.exes.path_env()),
            ("HOME".to_string(), "/root".to_string()),
            ("USER".to_string(), "root".to_string()),
            ("LOGNAME".to_string(), "root".to_string()),
            ("SUDO_USER".to_string(), p.identity.user.clone()),
            ("SUDO_UID".to_string(), p.identity.uid.to_string()),
        ];
        if let Some(t) = &p.term {
            env.push(("TERM".to_string(), t.clone()));
        }
        Outcome::Launch(LaunchSpec {
            exe: p.exe,
            argv: p.argv,
            env,
            profile: p.profile,
            requested_by_uid: p.identity.uid,
            requested_by_user: p.identity.user,
            rule_index: p.rule_index,
            auth_method: claims.method,
        })
    }

    pub fn cancel(&mut self, peer: &Peer, id: u64) {
        if matches!(self.pending.get(&id), Some(p) if p.peer_uid == peer.uid) {
            self.pending.remove(&id);
        }
    }
}
