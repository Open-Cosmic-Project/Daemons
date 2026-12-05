use cauthd::{Authenticator, Biometric, Credential, PinParams, Request, Store};
use cosmic_authtoken::{request_hash, Method, Signer, Verifier};
use cprivd::broker::*;
use cprivd::{Directory, ExeError, ExeResolver, Identity, SystemDirectory};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use sudo_conf::Config;

const NOW: u64 = 1_000_000;
const PIN: &str = "482913";
const ANGE: Peer = Peer { uid: 1000, pid: 4242 };
const GUEST: Peer = Peer { uid: 1001, pid: 4343 };

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

// ------------------------------------------------------------------ directorio

struct Dir;
impl Directory for Dir {
    fn identity(&self, uid: u32) -> Option<Identity> {
        match uid {
            1000 => Some(Identity { uid, user: "ange".into(), groups: s(&["admin", "users"]) }),
            1001 => Some(Identity { uid, user: "guest".into(), groups: s(&["users"]) }),
            _ => None,
        }
    }
}

// ------------------------------------------------------------ biometría simulada

struct Bio {
    available: bool,
    answer: bool,
}
impl Biometric for Bio {
    fn available(&self, _: u32) -> bool {
        self.available
    }
    fn verify(&mut self, _: u32) -> Result<bool, String> {
        Ok(self.answer)
    }
}

// ----------------------------------------------------- adaptador a cauthd real

struct Real(Authenticator<Bio>);

fn to_req(q: &AuthQuery) -> Request {
    Request {
        uid: q.uid,
        request_hash: q.request_hash,
        require_pin: q.require_pin,
        biometric_max_failures: q.biometric_max_failures,
    }
}

fn map_err(e: cauthd::AuthError) -> AuthFailure {
    use cauthd::AuthError as E;
    match e {
        E::WrongPin { free_attempts } => AuthFailure::WrongPin { free_attempts },
        E::Locked { retry_after } => AuthFailure::Locked { retry_after },
        E::BiometricFailed => AuthFailure::BiometricFailed,
        E::BiometricNotAllowed => AuthFailure::BiometricNotAllowed,
        E::NoPin => AuthFailure::NoPin,
        other => AuthFailure::Unavailable(other.to_string()),
    }
}

impl AuthBackend for Real {
    fn offer(&mut self, q: &AuthQuery, now: u64) -> Result<AuthOffer, AuthFailure> {
        self.0
            .offer(&to_req(q), now)
            .map(|o| AuthOffer { method: o.method, pin_locked_for: o.pin_locked_for })
            .map_err(map_err)
    }
    fn submit(&mut self, q: &AuthQuery, cred: Cred, now: u64) -> Result<Vec<u8>, AuthFailure> {
        let r = to_req(q);
        match cred {
            Cred::Pin(p) => self.0.submit(&r, Credential::Pin(&p), now),
            Cred::Biometric => self.0.submit(&r, Credential::Biometric, now),
        }
        .map_err(map_err)
    }
}

// --------------------------------------------------- autenticador tramposo

/// Devuelve tokens firmados con la clave buena pero mal formados a propósito.
struct Liar {
    signer: Signer,
    offer_method: Method,
    issue_method: Method,
    hash_override: Option<[u8; 32]>,
    uid_override: Option<u32>,
    cache: Option<Vec<u8>>,
    reuse: bool,
    backdate: u64,
}

impl Liar {
    fn new(signer: Signer) -> Liar {
        Liar {
            signer,
            offer_method: Method::Pin,
            issue_method: Method::Pin,
            hash_override: None,
            uid_override: None,
            cache: None,
            reuse: false,
            backdate: 0,
        }
    }
}

impl AuthBackend for Liar {
    fn offer(&mut self, _: &AuthQuery, _: u64) -> Result<AuthOffer, AuthFailure> {
        Ok(AuthOffer { method: self.offer_method, pin_locked_for: 0 })
    }
    fn submit(&mut self, q: &AuthQuery, _: Cred, now: u64) -> Result<Vec<u8>, AuthFailure> {
        if self.reuse
            && let Some(t) = &self.cache
        {
            return Ok(t.clone());
        }
        let t = self
            .signer
            .issue(
                self.uid_override.unwrap_or(q.uid),
                self.issue_method,
                self.hash_override.unwrap_or(q.request_hash),
                now.saturating_sub(self.backdate),
                30,
            )
            .unwrap();
        self.cache = Some(t.clone());
        Ok(t)
    }
}

// ------------------------------------------------------------------ fixtures

struct Files {
    _t: tempfile::TempDir,
    dir: PathBuf,
}

fn files() -> Files {
    let t = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(t.path()).unwrap();
    chmod(&dir, 0o755);
    for name in ["sps", "danger", "multi", "other"] {
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        chmod(&p, 0o755);
    }
    symlink(dir.join("multi"), dir.join("ls")).unwrap();
    Files { _t: t, dir }
}

const CAPS: &str = r#"["SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "MAC_ADMIN", "MAC_OVERRIDE"]"#;

fn config(dir: &Path, methods: &str) -> Config {
    let d = dir.display();
    Config::parse(&format!(
        r#"
version = 1
[auth]
methods = {methods}
biometric_max_failures = 3

[profile.admin]
domain = "sudo_t"
caps_drop = {CAPS}
hide = ["/home/*/.var/capps"]

[profile.sps]
domain = "sps_t"
caps_drop = {CAPS}
fs_write = ["/usr/apps"]

[[rule]]
group = "admin"
run = "{d}/sps"
profile = "sps"

[[rule]]
group = "admin"
run = "{d}/danger"
profile = "admin"
require_pin = true

[[rule]]
group = "admin"
run = "*"
profile = "admin"
"#
    ))
    .unwrap()
}

fn resolver(dir: &Path) -> ExeResolver {
    ExeResolver::new(&[dir.to_str().unwrap()], uid()).with_anchor(dir)
}

struct Fx {
    f: Files,
    _state: tempfile::TempDir,
}

fn real_broker(methods: &str, bio_available: bool, bio_answer: bool) -> (Fx, Broker<Real, Dir>) {
    let f = files();
    let state = tempfile::tempdir().unwrap();
    chmod(state.path(), 0o700);
    let store = Store::new(state.path().join("1000.json"), uid());
    let mut a = Authenticator::new(
        1000,
        store,
        Signer::from_seed(&[3u8; 32]),
        Bio { available: bio_available, answer: bio_answer },
        PinParams::new(8, 1, 1).unwrap(),
    );
    a.set_initial_pin(PIN).unwrap();
    let verifier = Verifier::new(&a.public_key()).unwrap();
    let broker = Broker::new(config(&f.dir, methods), verifier, Real(a), Dir, resolver(&f.dir));
    (Fx { f, _state: state }, broker)
}

fn liar_broker(methods: &str, liar: Liar, signer_seed: u8) -> (Files, Broker<Liar, Dir>) {
    let _ = signer_seed;
    let f = files();
    let verifier = Verifier::new(&liar.signer.public()).unwrap();
    let b = Broker::new(config(&f.dir, methods), verifier, liar, Dir, resolver(&f.dir));
    (f, b)
}

const BOTH: &str = r#"["biometric", "pin"]"#;
const PIN_ONLY: &str = r#"["pin"]"#;

fn challenge(o: Outcome) -> ChallengeInfo {
    match o {
        Outcome::Challenge(c) => c,
        other => panic!("se esperaba Challenge, salió {other:?}"),
    }
}

fn launch(o: Outcome) -> LaunchSpec {
    match o {
        Outcome::Launch(l) => l,
        other => panic!("se esperaba Launch, salió {other:?}"),
    }
}

fn denied(o: Outcome) -> DenyReason {
    match o {
        Outcome::Denied(d) => d,
        other => panic!("se esperaba Denied, salió {other:?}"),
    }
}

fn retry(o: Outcome) -> RetryInfo {
    match o {
        Outcome::Retry(r) => r,
        other => panic!("se esperaba Retry, salió {other:?}"),
    }
}

fn pin(p: &str) -> Cred {
    Cred::Pin(p.to_string())
}

// ================================================================== camino feliz

#[test]
fn happy_path_with_pin_produces_a_launch_spec() {
    let (fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps", "-Syu"]), Some("xterm-256color"), NOW));
    assert_eq!(c.method, Method::Pin);
    assert_eq!(c.profile, "sps");
    assert_eq!(c.exe, fx.f.dir.join("sps"));
    assert_eq!(c.args, s(&["-Syu"]));
    assert!(!c.require_pin);

    let l = launch(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
    assert_eq!(l.exe, fx.f.dir.join("sps"));
    assert_eq!(l.argv, s(&["sps", "-Syu"]));
    assert_eq!(l.profile.name, "sps");
    assert_eq!(l.profile.domain, "sps_t");
    assert!(l.profile.caps_drop.contains("SYS_ADMIN") && l.profile.caps_drop.contains("MAC_ADMIN"));
    assert_eq!(l.requested_by_uid, 1000);
    assert_eq!(l.requested_by_user, "ange");
    assert_eq!(l.rule_index, 0);
    assert_eq!(l.auth_method, Method::Pin);
    assert_eq!(b.pending_count(), 0, "el desafío se consume");
}

#[test]
fn environment_is_built_by_the_broker_not_the_client() {
    let (fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), Some("xterm-256color"), NOW));
    let l = launch(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
    let get = |k: &str| l.env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("PATH"), Some(fx.f.dir.to_str().unwrap()));
    assert_eq!(get("HOME"), Some("/root"));
    assert_eq!(get("USER"), Some("root"));
    assert_eq!(get("LOGNAME"), Some("root"));
    assert_eq!(get("SUDO_USER"), Some("ange"));
    assert_eq!(get("SUDO_UID"), Some("1000"));
    assert_eq!(get("TERM"), Some("xterm-256color"));
    assert_eq!(l.env.len(), 7, "nada más: {:?}", l.env);
    assert!(l.env.iter().all(|(k, _)| !k.starts_with("LD_")));

    // un TERM raro se descarta en vez de pasarlo
    for bad in ["xterm;rm -rf /", "", "x y", &"a".repeat(33), "ñ"] {
        let c = challenge(b.begin(&ANGE, &s(&["sps"]), Some(bad), NOW));
        let l = launch(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
        assert!(!l.env.iter().any(|(k, _)| k == "TERM"), "{bad:?}");
    }
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let l = launch(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
    assert!(!l.env.iter().any(|(k, _)| k == "TERM"));
}

#[test]
fn multicall_binaries_keep_their_argv0_but_run_the_real_file() {
    let (fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["ls", "-l", "/"]), None, NOW));
    assert_eq!(c.exe, fx.f.dir.join("multi"));
    assert_eq!(c.profile, "admin");
    let l = launch(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
    assert_eq!(l.exe, fx.f.dir.join("multi"));
    assert_eq!(l.argv[0], "ls");
}

// ============================================================== rechazos previos

#[test]
fn unknown_user_and_no_matching_rule_are_denied() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    assert_eq!(denied(b.begin(&Peer { uid: 4000, pid: 1 }, &s(&["sps"]), None, NOW)), DenyReason::UnknownUser);
    // guest no está en el grupo admin: ninguna regla
    assert_eq!(denied(b.begin(&GUEST, &s(&["sps"]), None, NOW)), DenyReason::NotAllowed);
    assert_eq!(denied(b.begin(&GUEST, &s(&["ls"]), None, NOW)), DenyReason::NotAllowed);
    assert_eq!(b.pending_count(), 0);
}

#[test]
fn bad_executables_are_denied_before_any_challenge() {
    let (fx, mut b) = real_broker(BOTH, false, false);
    for (argv0, want) in [
        ("./sps", ExeError::RelativePath),
        ("../sps", ExeError::RelativePath),
        ("nope", ExeError::NotFound),
        ("", ExeError::Invalid("nombre vacío, demasiado largo o con NUL".into())),
    ] {
        let d = denied(b.begin(&ANGE, &s(&[argv0]), None, NOW));
        assert_eq!(d, DenyReason::Exe(want), "{argv0:?}");
    }
    // un binario escribible por otros no se acepta aunque la regla `*` lo permitiría
    chmod(&fx.f.dir.join("other"), 0o777);
    assert!(matches!(denied(b.begin(&ANGE, &s(&["other"]), None, NOW)), DenyReason::Exe(ExeError::Untrusted(_))));
    assert_eq!(b.pending_count(), 0);
}

#[test]
fn argv_is_validated() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let mut bad = |argv: Vec<String>| matches!(denied_at(&mut b, argv), DenyReason::BadRequest(_));
    fn denied_at(b: &mut Broker<Real, Dir>, argv: Vec<String>) -> DenyReason {
        denied(b.begin(&ANGE, &argv, None, NOW))
    }
    assert!(bad(vec![]));
    assert!(bad(vec!["sps".into(); 257]));
    assert!(bad(s(&["sps", "a\0b"])));
    assert!(bad(vec!["sps".into(), "x".repeat(MAX_ARG_BYTES + 1)]));
    // cada uno cabe, pero juntos pasan del total
    assert!(bad(vec!["sps".into(), "x".repeat(32_000), "x".repeat(32_000), "x".repeat(32_000), "x".repeat(32_000), "x".repeat(32_000)]));
    // y el límite exacto sí pasa
    assert!(matches!(b.begin(&ANGE, &vec!["sps".to_string(); MAX_ARGC], None, NOW), Outcome::Challenge(_)));
}

// ========================================================== reintentos y bloqueo

#[test]
fn wrong_pin_keeps_the_challenge_open() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps", "-Syu"]), None, NOW));
    let r = retry(b.answer(&ANGE, c.id, pin("000000"), NOW + 1));
    assert_eq!(r.failure, AuthFailure::WrongPin { free_attempts: 4 });
    assert_eq!(r.method, Method::Pin);
    assert_eq!(b.pending_count(), 1);
    assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + 2), Outcome::Launch(_)));
}

#[test]
fn lockout_and_per_challenge_answer_cap() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    for _ in 0..5 {
        assert!(matches!(b.answer(&ANGE, c.id, pin("000000"), NOW + 1), Outcome::Retry(_)));
    }
    // bloqueado: ni el PIN correcto vale, y se informa de la espera
    let r = retry(b.answer(&ANGE, c.id, pin(PIN), NOW + 1));
    assert_eq!(r.failure, AuthFailure::Locked { retry_after: 30 });
    assert_eq!(r.pin_locked_for, 30);
    // 6 respuestas hasta aquí; el desafío admite 10 y la 11.ª lo cierra
    for _ in 0..4 {
        assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + 1), Outcome::Retry(_)));
    }
    assert_eq!(denied(b.answer(&ANGE, c.id, pin(PIN), NOW + 1)), DenyReason::TooManyAnswers);
    assert_eq!(b.pending_count(), 0);
    // pasado el bloqueo, una solicitud nueva funciona
    let c2 = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW + 40));
    assert!(matches!(b.answer(&ANGE, c2.id, pin(PIN), NOW + 41), Outcome::Launch(_)));
}

// ========================================================== exigir PIN y biometría

#[test]
fn biometric_is_offered_first_and_works() {
    let (_fx, mut b) = real_broker(BOTH, true, true);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    assert_eq!(c.method, Method::Biometric);
    let l = launch(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1));
    assert_eq!(l.auth_method, Method::Biometric);
}

#[test]
fn biometric_failures_fall_back_to_pin() {
    let (_fx, mut b) = real_broker(BOTH, true, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    for i in 0..3 {
        let r = retry(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1));
        assert_eq!(r.failure, AuthFailure::BiometricFailed);
        assert_eq!(r.method, if i < 2 { Method::Biometric } else { Method::Pin }, "fallo {i}");
    }
    assert_eq!(retry(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1)).failure, AuthFailure::BiometricNotAllowed);
    assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + 2), Outcome::Launch(_)));
}

#[test]
fn a_rule_that_requires_pin_never_gets_biometrics() {
    let (_fx, mut b) = real_broker(BOTH, true, true);
    let c = challenge(b.begin(&ANGE, &s(&["danger"]), None, NOW));
    assert_eq!(c.method, Method::Pin);
    assert!(c.require_pin);
    let r = retry(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1));
    assert_eq!(r.failure, AuthFailure::BiometricNotAllowed);
    assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + 2), Outcome::Launch(_)));
}

#[test]
fn pin_only_config_never_offers_biometrics() {
    let (_fx, mut b) = real_broker(PIN_ONLY, true, true);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    assert_eq!(c.method, Method::Pin);
    assert_eq!(retry(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1)).failure, AuthFailure::BiometricNotAllowed);
}

#[test]
fn no_pin_set_is_reported() {
    let f = files();
    let state = tempfile::tempdir().unwrap();
    chmod(state.path(), 0o700);
    let a = Authenticator::new(
        1000,
        Store::new(state.path().join("1000.json"), uid()),
        Signer::generate(),
        Bio { available: false, answer: false },
        PinParams::new(8, 1, 1).unwrap(),
    );
    let verifier = Verifier::new(&a.public_key()).unwrap();
    let mut b = Broker::new(config(&f.dir, BOTH), verifier, Real(a), Dir, resolver(&f.dir));
    assert_eq!(denied(b.begin(&ANGE, &s(&["sps"]), None, NOW)), DenyReason::NoPinSet);
}

// ====================================== cprivd NO se fía del autenticador (Liar)

fn liar() -> Liar {
    Liar::new(Signer::from_seed(&[9u8; 32]))
}

#[test]
fn honest_token_from_a_liar_backend_is_accepted_sanity() {
    let (_f, mut b) = liar_broker(BOTH, liar(), 9);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    assert!(matches!(b.answer(&ANGE, c.id, pin("x"), NOW + 1), Outcome::Launch(_)));
}

#[test]
fn biometric_token_is_rejected_when_the_rule_requires_pin() {
    let mut l = liar();
    l.issue_method = Method::Biometric;
    let (_f, mut b) = liar_broker(BOTH, l, 9);
    let c = challenge(b.begin(&ANGE, &s(&["danger"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("exige PIN")), "{d:?}");
    assert_eq!(b.pending_count(), 0);
}

#[test]
fn biometric_token_is_rejected_when_config_is_pin_only() {
    let mut l = liar();
    l.issue_method = Method::Biometric;
    let (_f, mut b) = liar_broker(PIN_ONLY, l, 9);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, Cred::Biometric, NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("no configurado")), "{d:?}");
}

#[test]
fn token_for_another_request_is_rejected() {
    let mut l = liar();
    // aprobación legítima de otra cosa: `sps -R base`
    l.hash_override = Some(request_hash(1000, "sps", "/ruta/otra", &["-R", "base"]));
    let (_f, mut b) = liar_broker(BOTH, l, 9);
    let c = challenge(b.begin(&ANGE, &s(&["sps", "-Syu"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, pin("x"), NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("no corresponde")), "{d:?}");
}

#[test]
fn token_for_another_user_is_rejected() {
    let mut l = liar();
    l.uid_override = Some(0);
    let (_f, mut b) = liar_broker(BOTH, l, 9);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, pin("x"), NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("otro usuario")), "{d:?}");
}

#[test]
fn token_signed_with_another_key_is_rejected() {
    // el broker verifica con la clave de `trusted`, pero el autenticador firma con otra
    let f = files();
    let trusted = Signer::from_seed(&[1u8; 32]);
    let b_liar = Liar::new(Signer::from_seed(&[2u8; 32]));
    let mut b = Broker::new(
        config(&f.dir, BOTH),
        Verifier::new(&trusted.public()).unwrap(),
        b_liar,
        Dir,
        resolver(&f.dir),
    );
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, pin("x"), NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("firma")), "{d:?}");
}

#[test]
fn a_token_cannot_be_reused_across_challenges() {
    let mut l = liar();
    l.reuse = true;
    let (_f, mut b) = liar_broker(BOTH, l, 9);
    let c1 = challenge(b.begin(&ANGE, &s(&["sps", "-Syu"]), None, NOW));
    assert!(matches!(b.answer(&ANGE, c1.id, pin("x"), NOW + 1), Outcome::Launch(_)));
    // misma solicitud, desafío nuevo; el autenticador devuelve el MISMO token
    let c2 = challenge(b.begin(&ANGE, &s(&["sps", "-Syu"]), None, NOW + 2));
    let d = denied(b.answer(&ANGE, c2.id, pin("x"), NOW + 3));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("ya usado")), "{d:?}");
}

#[test]
fn expired_token_is_rejected() {
    // un autenticador lento o con el reloj atrasado: el token ya nace caducado
    let mut l = liar();
    l.backdate = 100;
    let (_f, mut b) = liar_broker(BOTH, l, 9);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let d = denied(b.answer(&ANGE, c.id, pin("x"), NOW + 1));
    assert!(matches!(&d, DenyReason::TokenRejected(m) if m.contains("caducado")), "{d:?}");
}

// ================================================= desafíos: dueño, caducidad, tope

#[test]
fn a_challenge_belongs_to_the_user_that_opened_it() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    // otro usuario no puede responder ni cancelar, y no distingue "ajeno" de "inexistente"
    assert_eq!(denied(b.answer(&GUEST, c.id, pin(PIN), NOW + 1)), DenyReason::NoSuchChallenge);
    b.cancel(&GUEST, c.id);
    assert_eq!(b.pending_count(), 1);
    assert_eq!(denied(b.answer(&ANGE, c.id ^ 1, pin(PIN), NOW + 1)), DenyReason::NoSuchChallenge);
    assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + 2), Outcome::Launch(_)));
    // consumido: no se puede usar dos veces
    assert_eq!(denied(b.answer(&ANGE, c.id, pin(PIN), NOW + 3)), DenyReason::NoSuchChallenge);
}

#[test]
fn challenges_expire() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    assert_eq!(denied(b.answer(&ANGE, c.id, pin(PIN), NOW + CHALLENGE_TTL)), DenyReason::ChallengeExpired);
    assert_eq!(b.pending_count(), 0);
    // el último segundo todavía vale
    let c = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    assert!(matches!(b.answer(&ANGE, c.id, pin(PIN), NOW + CHALLENGE_TTL - 1), Outcome::Launch(_)));
    // y los caducados se limpian al abrir otro
    let _ = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW));
    let _ = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW + 1));
    assert_eq!(b.pending_count(), 2);
    let _ = challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW + 1000));
    assert_eq!(b.pending_count(), 1);
}

#[test]
fn pending_challenges_are_capped_per_user() {
    let (_fx, mut b) = real_broker(BOTH, false, false);
    let ids: Vec<u64> = (0..MAX_PENDING_PER_UID)
        .map(|_| challenge(b.begin(&ANGE, &s(&["sps"]), None, NOW)).id)
        .collect();
    assert_eq!(denied(b.begin(&ANGE, &s(&["sps"]), None, NOW)), DenyReason::TooManyPending);
    b.cancel(&ANGE, ids[0]);
    assert!(matches!(b.begin(&ANGE, &s(&["sps"]), None, NOW), Outcome::Challenge(_)));
}

// ================================================================ pequeños

#[test]
fn system_directory_resolves_real_users() {
    let d = SystemDirectory;
    let root = d.identity(0).expect("root debe existir");
    assert_eq!(root.user, "root");
    assert!(root.groups.contains(&"root".to_string()), "{:?}", root.groups);
    assert!(d.identity(4_000_000_000).is_none());
    let mut sorted = root.groups.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, root.groups, "grupos ordenados y sin repetir");
}
