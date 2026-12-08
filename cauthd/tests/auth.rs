use cauthd::*;
use cosmic_authtoken::{request_hash, Error as TokErr, Signer, Verifier};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const NOW: u64 = 1_000_000;
const PIN: &str = "482913";

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

/// Biometría simulada: respuesta fija y contador de llamadas.
struct Mock {
    available: bool,
    answer: Result<bool, String>,
    calls: u32,
}

impl Mock {
    fn ok() -> Mock {
        Mock { available: true, answer: Ok(true), calls: 0 }
    }
}

impl Biometric for Mock {
    fn available(&self, _: u32) -> bool {
        self.available
    }
    fn verify(&mut self, _: u32) -> Result<bool, String> {
        self.calls += 1;
        self.answer.clone()
    }
}

/// Directorio temporal PRIVADO (tempfile lo crea 0755 según la umask).
fn tmp() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn fast() -> PinParams {
    PinParams::new(8, 1, 1).unwrap()
}

fn store(dir: &Path) -> Store {
    Store::new(dir.join(format!("{}.json", uid())), uid())
}

fn auth_in(dir: &Path, bio: Mock) -> Authenticator<Mock> {
    let mut a = Authenticator::new(uid(), store(dir), Signer::from_seed(&[5u8; 32]), bio, fast());
    if !a.has_pin().unwrap() {
        a.set_initial_pin(PIN).unwrap();
    }
    a
}

fn req() -> Request {
    Request {
        uid: uid(),
        request_hash: request_hash(uid(), "admin", "/usr/bin/sps", &["-Syu"]),
        require_pin: false,
        biometric_max_failures: 3,
    }
}

// ------------------------------------------------------------------ política

#[test]
fn pin_policy() {
    for bad in ["", "12345", "a\0bcdef"] {
        assert!(matches!(validate_pin(bad), Err(AuthError::PinInvalid(_))), "{bad:?}");
    }
    assert!(validate_pin(&"x".repeat(PIN_MAX_LEN + 1)).is_err());
    assert!(validate_pin("123456").is_ok());
    assert!(validate_pin(&"x".repeat(PIN_MAX_LEN)).is_ok());
    assert!(validate_pin("contraseña larga con ñ").is_ok());
}

#[test]
fn hash_is_argon2id_salted_and_verifies() {
    let a = hash_pin(PIN, fast()).unwrap();
    let b = hash_pin(PIN, fast()).unwrap();
    assert!(a.starts_with("$argon2id$"), "{a}");
    assert_ne!(a, b, "la sal debe ser distinta");
    assert!(verify_pin(PIN, &a));
    assert!(!verify_pin("482914", &a));
    assert!(!verify_pin("", &a));
    assert!(!verify_pin(&"x".repeat(PIN_MAX_LEN + 1), &a));
}

#[test]
fn verify_rejects_garbage() {
    assert!(!verify_pin(PIN, ""));
    assert!(!verify_pin(PIN, "no es un hash"));
    assert!(!phc_is_acceptable(""));
    assert!(!phc_is_acceptable("no es un hash"));
}

#[test]
fn only_argon2id_is_accepted() {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = SaltString::encode_b64(&[1u8; 16]).unwrap();
    let p = Params::new(8, 1, 1, None).unwrap();
    for (alg, prefix, ok) in [
        (Algorithm::Argon2id, "$", true),
        (Algorithm::Argon2i, "$", false),
        (Algorithm::Argon2d, "$", false),
    ] {
        let phc = Argon2::new(alg, Version::V0x13, p.clone())
            .hash_password(PIN.as_bytes(), &salt)
            .unwrap()
            .to_string();
        assert!(phc.starts_with(prefix), "{phc}");
        assert_eq!(phc_is_acceptable(&phc), ok, "{prefix}");
        // el hash es correcto para ese PIN: solo la política decide
        assert_eq!(verify_pin(PIN, &phc), ok, "{prefix}");
    }
}

#[test]
fn hash_parameters_are_capped() {
    let id = hash_pin(PIN, fast()).unwrap();
    assert!(phc_is_acceptable(&id));
    let with = |from: &str, to: &str| {
        let s = id.replacen(from, to, 1);
        assert_ne!(s, id, "no se aplicó {from} -> {to}");
        s
    };
    assert!(phc_is_acceptable(&with("m=8,", "m=262144,"))); // justo el tope
    assert!(!phc_is_acceptable(&with("m=8,", "m=262145,")));
    assert!(!phc_is_acceptable(&with("m=8,", "m=4000000,")));
    assert!(phc_is_acceptable(&with("t=1,", "t=10,")));
    assert!(!phc_is_acceptable(&with("t=1,", "t=11,")));
    // argon2 exige m >= 8*p, así que se cambian juntos
    assert!(phc_is_acceptable(&with("m=8,t=1,p=1$", "m=64,t=1,p=8$")));
    assert!(!phc_is_acceptable(&with("m=8,t=1,p=1$", "m=72,t=1,p=9$")));
    // y verify_pin ni lo intenta
    assert!(!verify_pin(PIN, &with("m=8,", "m=4000000,")));
}

#[test]
fn lock_delay_schedule() {
    for n in 0..5 {
        assert_eq!(lock_delay(n), 0);
    }
    assert_eq!(lock_delay(5), 30);
    assert_eq!(lock_delay(6), 60);
    assert_eq!(lock_delay(7), 120);
    assert_eq!(lock_delay(8), 240);
    assert_eq!(lock_delay(11), 1920);
    assert_eq!(lock_delay(12), 3600);
    assert_eq!(lock_delay(1000), 3600);
    assert_eq!(lock_delay(u32::MAX), 3600);
}

// -------------------------------------------------------------------- PIN

#[test]
fn correct_pin_issues_a_valid_token() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    let t = a.submit(&r, Credential::Pin(PIN), NOW).unwrap();
    let mut v = Verifier::new(&a.public_key()).unwrap();
    let c = v.verify(&t, &r.request_hash, NOW + 1).unwrap();
    assert_eq!(c.uid, uid());
    assert_eq!(c.method, Method::Pin);
    assert_eq!(c.expires, NOW + DEFAULT_TOKEN_TTL);
    // y solo vale para ESA solicitud
    let other = request_hash(uid(), "admin", "/usr/bin/rm", &["-rf", "/"]);
    let t2 = a.submit(&r, Credential::Pin(PIN), NOW + 1).unwrap();
    assert_eq!(v.verify(&t2, &other, NOW + 2), Err(TokErr::WrongRequest));
}

#[test]
fn wrong_pin_counts_down_and_persists() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    for expected in [4, 3, 2, 1, 0] {
        let e = a.submit(&r, Credential::Pin("000000"), NOW).unwrap_err();
        assert_eq!(e, AuthError::WrongPin { free_attempts: expected });
    }
    // un autenticador nuevo sobre el mismo directorio (≈ reinicio del daemon) lo sigue sabiendo
    let mut b = auth_in(d.path(), Mock::ok());
    let e = b.submit(&r, Credential::Pin(PIN), NOW).unwrap_err();
    assert_eq!(e, AuthError::Locked { retry_after: 30 });
}

#[test]
fn lockout_blocks_even_the_correct_pin_until_it_expires() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    for _ in 0..5 {
        let _ = a.submit(&r, Credential::Pin("000000"), NOW);
    }
    assert_eq!(a.submit(&r, Credential::Pin(PIN), NOW).unwrap_err(), AuthError::Locked { retry_after: 30 });
    assert_eq!(a.submit(&r, Credential::Pin(PIN), NOW + 29).unwrap_err(), AuthError::Locked { retry_after: 1 });
    // un intento bloqueado NO añade penalización
    assert!(a.submit(&r, Credential::Pin(PIN), NOW + 30).is_ok());
}

#[test]
fn lockout_escalates_and_success_resets() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    let mut t = NOW;
    for _ in 0..5 {
        let _ = a.submit(&r, Credential::Pin("000000"), t);
    }
    t += 30; // sexto intento, vuelve a fallar → 60 s
    assert!(matches!(a.submit(&r, Credential::Pin("000000"), t), Err(AuthError::WrongPin { .. })));
    assert_eq!(a.submit(&r, Credential::Pin(PIN), t + 59).unwrap_err(), AuthError::Locked { retry_after: 1 });
    t += 60;
    assert!(a.submit(&r, Credential::Pin(PIN), t).is_ok());
    // tras acertar, contadores a cero: 5 intentos libres otra vez
    let e = a.submit(&r, Credential::Pin("000000"), t + 1).unwrap_err();
    assert_eq!(e, AuthError::WrongPin { free_attempts: 4 });
}

#[test]
fn clock_going_backwards_waits_the_streak_delay_never_less_never_more() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    for _ in 0..5 {
        let _ = a.submit(&r, Credential::Pin("000000"), NOW);
    }
    // con el reloj atrasado la espera es la de la racha (30 s tras 5 fallos): nunca
    // menos (atrasar el reloj no regala intentos) y nunca más (no hay bloqueos de décadas)
    let e = a.submit(&r, Credential::Pin(PIN), NOW - 1000).unwrap_err();
    assert_eq!(e, AuthError::Locked { retry_after: lock_delay(5) });
    let e = a.submit(&r, Credential::Pin(PIN), 0).unwrap_err();
    assert_eq!(e, AuthError::Locked { retry_after: lock_delay(5) });
}

#[test]
fn no_pin_set() {
    let d = tmp();
    let mut a = Authenticator::new(uid(), store(d.path()), Signer::generate(), Mock::ok(), fast());
    assert_eq!(a.submit(&req(), Credential::Pin(PIN), NOW).unwrap_err(), AuthError::NoPin);
    assert_eq!(a.submit(&req(), Credential::Biometric, NOW).unwrap_err(), AuthError::NoPin, "la biometría no sustituye al PIN");
    assert_eq!(a.biometric_mut().calls, 0, "ni se consulta el sensor");
    assert_eq!(a.offer(&req(), NOW).unwrap_err(), AuthError::NoPin, "sin PIN no se ofrece ni biometría");
    assert!(!a.has_pin().unwrap());
    a.set_initial_pin(PIN).unwrap();
    assert!(a.has_pin().unwrap());
    assert_eq!(a.set_initial_pin("999999").unwrap_err(), AuthError::PinAlreadySet);
    assert!(a.submit(&req(), Credential::Pin(PIN), NOW).is_ok());
}

#[test]
fn wrong_user_is_refused() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let mut r = req();
    r.uid = uid() + 1;
    assert_eq!(a.submit(&r, Credential::Pin(PIN), NOW).unwrap_err(), AuthError::WrongUser);
    assert_eq!(a.offer(&r, NOW).unwrap_err(), AuthError::WrongUser);
}

#[test]
fn change_pin_needs_the_old_one_and_counts_attempts() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    assert!(matches!(a.change_pin("000000", "654321", NOW), Err(AuthError::WrongPin { .. })));
    assert!(matches!(a.change_pin(PIN, "123", NOW), Err(AuthError::PinInvalid(_))));
    a.change_pin(PIN, "654321", NOW).unwrap();
    let r = req();
    assert!(matches!(a.submit(&r, Credential::Pin(PIN), NOW + 1), Err(AuthError::WrongPin { .. })));
    assert!(a.submit(&r, Credential::Pin("654321"), NOW + 2).is_ok());
    // intentos fallidos de cambio también bloquean
    for _ in 0..5 {
        let _ = a.change_pin("000000", "111111", NOW + 3);
    }
    assert!(matches!(a.change_pin("654321", "111111", NOW + 3), Err(AuthError::Locked { .. })));
}

// --------------------------------------------------------------- biometría

#[test]
fn offer_matrix() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    assert_eq!(a.offer(&r, NOW).unwrap(), Offer { method: Method::Biometric, pin_locked_for: 0 });
    // regla peligrosa: PIN
    let strict = Request { require_pin: true, ..r.clone() };
    assert_eq!(a.offer(&strict, NOW).unwrap().method, Method::Pin);
    // sin sensor: PIN
    a.biometric_mut().available = false;
    assert_eq!(a.offer(&r, NOW).unwrap().method, Method::Pin);
    // max_failures = 0 en la regla ⇒ nunca biometría
    a.biometric_mut().available = true;
    let zero = Request { biometric_max_failures: 0, ..r.clone() };
    assert_eq!(a.offer(&zero, NOW).unwrap().method, Method::Pin);
}

#[test]
fn biometric_success_issues_token_with_that_method() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    let t = a.submit(&r, Credential::Biometric, NOW).unwrap();
    let mut v = Verifier::new(&a.public_key()).unwrap();
    assert_eq!(v.verify(&t, &r.request_hash, NOW + 1).unwrap().method, Method::Biometric);
    assert_eq!(a.biometric_mut().calls, 1);
}

#[test]
fn biometric_never_used_when_not_allowed() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let strict = Request { require_pin: true, ..req() };
    assert_eq!(a.submit(&strict, Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricNotAllowed);
    a.biometric_mut().available = false;
    assert_eq!(a.submit(&req(), Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricNotAllowed);
    assert_eq!(a.biometric_mut().calls, 0, "ni se debe consultar al sensor");
}

#[test]
fn biometric_failures_fall_back_to_pin_until_pin_succeeds() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock { available: true, answer: Ok(false), calls: 0 });
    let r = req(); // máximo 3
    for _ in 0..3 {
        assert_eq!(a.submit(&r, Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricFailed);
    }
    // agotados: ya no se ofrece ni se acepta, aunque el sensor ahora acertara
    a.biometric_mut().answer = Ok(true);
    assert_eq!(a.offer(&r, NOW).unwrap().method, Method::Pin);
    assert_eq!(a.submit(&r, Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricNotAllowed);
    // el PIN siempre funciona y rehabilita la biometría
    assert!(a.submit(&r, Credential::Pin(PIN), NOW).is_ok());
    assert_eq!(a.offer(&r, NOW).unwrap().method, Method::Biometric);
    assert!(a.submit(&r, Credential::Biometric, NOW).is_ok());
}

#[test]
fn biometric_success_resets_its_counter_but_errors_count_as_failures() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock { available: true, answer: Ok(false), calls: 0 });
    let r = req();
    for _ in 0..2 {
        let _ = a.submit(&r, Credential::Biometric, NOW);
    }
    a.biometric_mut().answer = Ok(true);
    assert!(a.submit(&r, Credential::Biometric, NOW).is_ok());
    // contador a cero: otra vez 3 fallos antes de agotar; ahora con errores del sensor
    a.biometric_mut().answer = Err("sensor desconectado".into());
    for _ in 0..3 {
        assert_eq!(a.submit(&r, Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricFailed);
    }
    assert_eq!(a.offer(&r, NOW).unwrap().method, Method::Pin);
}

#[test]
fn biometric_failures_persist_across_restarts() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock { available: true, answer: Ok(false), calls: 0 });
    let r = req();
    for _ in 0..3 {
        let _ = a.submit(&r, Credential::Biometric, NOW);
    }
    let b = auth_in(d.path(), Mock::ok());
    assert_eq!(b.offer(&r, NOW).unwrap().method, Method::Pin);
}

#[test]
fn locked_pin_does_not_block_biometric() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let r = req();
    for _ in 0..5 {
        let _ = a.submit(&r, Credential::Pin("000000"), NOW);
    }
    let o = a.offer(&r, NOW).unwrap();
    assert_eq!(o.method, Method::Biometric);
    assert_eq!(o.pin_locked_for, 30);
    assert!(a.submit(&r, Credential::Biometric, NOW).is_ok());
}

// ------------------------------------------------------------- almacenamiento

#[test]
fn state_file_is_private_and_roundtrips() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let _ = a.submit(&req(), Credential::Pin("000000"), NOW);
    let p = d.path().join(format!("{}.json", uid()));
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(!d.path().join(format!("{}.tmp", uid())).exists(), "no deben quedar temporales");
    let st = store(d.path()).load().unwrap();
    assert_eq!(st.pin_failures, 1);
    assert_eq!(st.last_failure, NOW);
    assert!(st.pin_hash.unwrap().starts_with("$argon2id$"));
}

#[test]
fn corrupt_state_is_an_error_not_a_reset() {
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let p = d.path().join(format!("{}.json", uid()));
    for junk in ["", "{", "null", "{\"pin_hash\":null,\"pin_failures\":0,\"last_failure\":0,\"bio_failures\":0,\"extra\":1}"] {
        std::fs::write(&p, junk).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let e = a.submit(&req(), Credential::Pin(PIN), NOW).unwrap_err();
        assert!(matches!(e, AuthError::Storage(_)), "{junk:?}: {e}");
    }
}

#[test]
fn state_checks_permissions_owner_and_symlinks() {
    let d = tmp();
    let a = auth_in(d.path(), Mock::ok());
    drop(a);
    let p = d.path().join(format!("{}.json", uid()));

    // archivo abierto a otros
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(store(d.path()).load(), Err(AuthError::Storage(m)) if m.contains("permisos")));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();

    // propietario no confiable
    let other = Store::new(&p, uid() + 1);
    assert!(matches!(other.load(), Err(AuthError::Storage(m)) if m.contains("propietario")));

    // directorio abierto a otros
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(store(d.path()).load(), Err(AuthError::Storage(m)) if m.contains("accesible")));
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    // enlace simbólico
    let real = d.path().join("real.json");
    std::fs::rename(&p, &real).unwrap();
    symlink(&real, &p).unwrap();
    assert!(matches!(store(d.path()).load(), Err(AuthError::Storage(_))));
}

#[test]
fn if_the_attempt_cannot_be_recorded_nothing_is_granted() {
    let d = tmp();
    let dir = d.path().join("priv");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut a = auth_in(&dir, Mock::ok());
    // el directorio desaparece: no se puede persistir → ni con el PIN correcto
    std::fs::remove_dir_all(&dir).unwrap();
    let e = a.submit(&req(), Credential::Pin(PIN), NOW).unwrap_err();
    assert!(matches!(e, AuthError::Storage(_)), "{e}");
    let e = a.submit(&req(), Credential::Biometric, NOW).unwrap_err();
    assert!(matches!(e, AuthError::Storage(_)), "{e}");
}

#[test]
fn no_biometric_backend_is_pin_only() {
    let d = tmp();
    let mut a = Authenticator::new(uid(), store(d.path()), Signer::generate(), NoBiometric, fast());
    a.set_initial_pin(PIN).unwrap();
    assert_eq!(a.offer(&req(), NOW).unwrap().method, Method::Pin);
    assert_eq!(a.submit(&req(), Credential::Biometric, NOW).unwrap_err(), AuthError::BiometricNotAllowed);
}


#[test]
fn a_clock_that_goes_backwards_never_locks_for_more_than_the_streak_delay() {
    // fallos guardados con fecha real y un arranque con el reloj en 1970 (sin RTC)
    let d = tmp();
    let mut a = auth_in(d.path(), Mock::ok());
    let real_now = 1_800_000_000u64;
    for _ in 0..6 {
        let _ = a.submit(&req(), Credential::Pin("000000"), real_now);
    }
    let max = lock_delay(6);
    match a.submit(&req(), Credential::Pin(PIN), 0) {
        Err(AuthError::Locked { retry_after }) => assert!(retry_after > 0 && retry_after <= max, "{retry_after}"),
        other => panic!("{other:?}"),
    }
    let o = a.offer(&req(), 0).unwrap();
    assert!(o.pin_locked_for > 0 && o.pin_locked_for <= max, "{}", o.pin_locked_for);
    // y cuando el reloj llega a una hora real posterior, el bloqueo expira de verdad
    assert_eq!(a.offer(&req(), real_now + max + 1).unwrap().pin_locked_for, 0);
}
