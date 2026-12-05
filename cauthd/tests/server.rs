use cauthd::client::{Client, ClientError};
use cauthd::keys::{ensure_state_dir, load_or_create_seed};
use cauthd::server::{bind_socket, Role, Server, ServerConfig};
use cauthd::wire::*;
use cauthd::{NoBiometric, PinParams};
use cosmic_authtoken::{request_hash, Method, Verifier};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PIN: &str = "482913";

fn uid() -> u32 {
    unsafe { libc::getuid() }
}
fn chmod(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

struct Fx {
    _state: tempfile::TempDir,
    _socks: tempfile::TempDir,
    state: PathBuf,
    broker: Client,
    user: Client,
    broker_path: PathBuf,
    server: Arc<Server<NoBiometric>>,
}

fn fixture_with(cfg: ServerConfig) -> Fx {
    let st = tempfile::tempdir().unwrap();
    chmod(st.path(), 0o700);
    let socks = tempfile::tempdir().unwrap();
    let state = st.path().to_path_buf();
    let seed = load_or_create_seed(&state, uid()).unwrap();
    let server = Server::new(&state, seed, PinParams::new(8, 1, 1).unwrap(), |_| NoBiometric, cfg).unwrap();
    let bp = socks.path().join("b.sock");
    let up = socks.path().join("u.sock");
    let (bl, ul) = (bind_socket(&bp, 0o600).unwrap(), bind_socket(&up, 0o666).unwrap());
    let (s1, s2) = (server.clone(), server.clone());
    std::thread::spawn(move || {
        let _ = s1.serve(bl, Role::Broker);
    });
    std::thread::spawn(move || {
        let _ = s2.serve(ul, Role::User);
    });
    Fx {
        _state: st,
        _socks: socks,
        state,
        broker: Client::new(&bp, uid()),
        user: Client::new(&up, uid()),
        broker_path: bp,
        server,
    }
}

fn fixture() -> Fx {
    fixture_with(ServerConfig { broker_uid: uid(), ..Default::default() })
}

fn query(h: [u8; 32], require_pin: bool) -> Query {
    Query { uid: uid(), request_hash: hex(&h), require_pin, biometric_max_failures: 3 }
}

fn remote(r: Result<impl std::fmt::Debug, ClientError>) -> (ErrKind, Option<u32>, Option<u64>) {
    match r {
        Err(ClientError::Remote { kind, free_attempts, retry_after, .. }) => (kind, free_attempts, retry_after),
        other => panic!("se esperaba un error remoto, salió {other:?}"),
    }
}

fn raw_call(path: &Path, body: &[u8]) -> Resp {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write_frame(&mut s, body).unwrap();
    serde_json::from_slice(&read_frame(&mut s).unwrap()).unwrap()
}

#[test]
fn pin_lifecycle_and_tokens_that_the_broker_can_verify() {
    let fx = fixture();
    let h = request_hash(uid(), "admin", "/usr/bin/id", &[]);
    let q = query(h, false);

    // sin PIN no se ofrece nada
    assert_eq!(remote(fx.broker.offer(&q)).0, ErrKind::NoPin);
    assert!(!fx.user.has_pin().unwrap());

    // PIN corto: no cumple la política
    assert_eq!(remote(fx.user.set_initial_pin("123")).0, ErrKind::PinInvalid);
    fx.user.set_initial_pin(PIN).unwrap();
    assert!(fx.user.has_pin().unwrap());
    assert_eq!(remote(fx.user.set_initial_pin("999999")).0, ErrKind::PinAlreadySet);

    let (m, locked) = fx.broker.offer(&q).unwrap();
    assert_eq!((m, locked), (Method::Pin, 0));

    // token real, verificable con la clave pública que da el daemon
    let token = fx.broker.submit_pin(&q, PIN).unwrap();
    let public = fx.broker.public_key().unwrap();
    assert_eq!(public, fx.server.public_key());
    let mut v = Verifier::new(&public).unwrap();
    let claims = v.verify(&token, &h, now()).unwrap();
    assert_eq!((claims.uid, claims.method), (uid(), Method::Pin));
    // y no vale para otra solicitud
    let mut v2 = Verifier::new(&public).unwrap();
    assert!(v2.verify(&token, &request_hash(uid(), "admin", "/usr/bin/id", &["-u"]), now()).is_err());
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

#[test]
fn wrong_pins_count_down_and_lock_and_the_daemon_keeps_the_count() {
    let fx = fixture();
    fx.user.set_initial_pin(PIN).unwrap();
    let q = query([1u8; 32], false);
    for left in (0..5).rev() {
        let (k, free, _) = remote(fx.broker.submit_pin(&q, "000000"));
        assert_eq!((k, free), (ErrKind::WrongPin, Some(left)));
    }
    let (k, _, retry) = remote(fx.broker.submit_pin(&q, PIN));
    assert_eq!(k, ErrKind::Locked, "con el PIN bueno también, mientras dure el bloqueo");
    assert!(retry.unwrap() > 0);
    // el bloqueo se ve al ofrecer
    let (_, locked) = fx.broker.offer(&q).unwrap();
    assert!(locked > 0);
    // y sobrevive al reinicio del daemon (el estado está en disco)
    let seed = load_or_create_seed(&fx.state, uid()).unwrap();
    let again = Server::new(&fx.state, seed, PinParams::new(8, 1, 1).unwrap(), |_| NoBiometric, ServerConfig::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("b2.sock");
    let l = bind_socket(&p, 0o600).unwrap();
    let a2 = again.clone();
    std::thread::spawn(move || {
        let _ = a2.serve(l, Role::Broker);
    });
    // (broker_uid = 0 por defecto: si no somos root, el daemon nuevo nos rechazaría; basta con root)
    if uid() == 0 {
        let (_, locked) = Client::new(&p, 0).offer(&q).unwrap();
        assert!(locked > 0, "el bloqueo se perdió al reiniciar");
    }
}

#[test]
fn change_pin_needs_the_old_one_and_counts_attempts() {
    let fx = fixture();
    assert_eq!(remote(fx.user.change_pin(PIN, "654321")).0, ErrKind::NoPin);
    fx.user.set_initial_pin(PIN).unwrap();
    let (k, free, _) = remote(fx.user.change_pin("000000", "654321"));
    assert_eq!((k, free), (ErrKind::WrongPin, Some(4)));
    assert_eq!(remote(fx.user.change_pin(PIN, "12")).0, ErrKind::PinInvalid);
    fx.user.change_pin(PIN, "654321").unwrap();
    let q = query([2u8; 32], false);
    assert_eq!(remote(fx.broker.submit_pin(&q, PIN)).0, ErrKind::WrongPin, "el viejo ya no vale");
    fx.broker.submit_pin(&q, "654321").unwrap();
}

#[test]
fn each_socket_only_does_its_own_job() {
    let fx = fixture();
    fx.user.set_initial_pin(PIN).unwrap();
    // en el socket de usuarios no se emiten tokens ni se pide la clave
    let q = serde_json::to_vec(&Req::SubmitPin { query: query([3u8; 32], false), pin: Secret::new(PIN) }).unwrap();
    let ub = fx.broker_path.with_file_name("u.sock");
    assert!(matches!(raw_call(&ub, &q), Resp::Err { kind: ErrKind::Forbidden, .. }));
    assert!(matches!(raw_call(&ub, br#"{"op":"public_key"}"#), Resp::Err { kind: ErrKind::Forbidden, .. }));
    // y en el del broker no se toca el PIN
    assert!(matches!(
        raw_call(&fx.broker_path, br#"{"op":"set_initial_pin","pin":"111111"}"#),
        Resp::Err { kind: ErrKind::Forbidden, .. }
    ));
    assert!(matches!(raw_call(&fx.broker_path, br#"{"op":"status"}"#), Resp::Err { kind: ErrKind::Forbidden, .. }));
}

#[test]
fn only_the_broker_uid_may_use_the_broker_socket() {
    let fx = fixture_with(ServerConfig { broker_uid: uid() + 1, ..Default::default() });
    let q = query([4u8; 32], false);
    assert_eq!(remote(fx.broker.public_key()).0, ErrKind::Forbidden);
    assert_eq!(remote(fx.broker.offer(&q)).0, ErrKind::Forbidden);
    assert_eq!(remote(fx.broker.submit_pin(&q, PIN)).0, ErrKind::Forbidden);
    // el socket de usuarios sigue funcionando
    fx.user.set_initial_pin(PIN).unwrap();
}

#[test]
fn malformed_requests_are_rejected_without_side_effects() {
    let fx = fixture();
    fx.user.set_initial_pin(PIN).unwrap();
    let bad_hex = serde_json::to_vec(&Req::Offer {
        query: Query { uid: uid(), request_hash: "zz".repeat(32), require_pin: false, biometric_max_failures: 3 },
    })
    .unwrap();
    let short = serde_json::to_vec(&Req::Offer {
        query: Query { uid: uid(), request_hash: "ab".repeat(16), require_pin: false, biometric_max_failures: 3 },
    })
    .unwrap();
    for body in [&bad_hex[..], &short[..]] {
        assert!(matches!(raw_call(&fx.broker_path, body), Resp::Err { kind: ErrKind::BadRequest, .. }));
    }
    for body in [&b"{"[..], br#"{"op":"nada"}"#, br#"{"op":"public_key","extra":1}"#, b"\xff\xfe"] {
        assert!(matches!(raw_call(&fx.broker_path, body), Resp::Err { kind: ErrKind::BadRequest, .. }));
    }
    // marco gigante: se rechaza sin reservar memoria
    let mut s = UnixStream::connect(&fx.broker_path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&(50_000_000u32).to_be_bytes()).unwrap();
    let r: Resp = serde_json::from_slice(&read_frame(&mut s).unwrap()).unwrap();
    assert!(matches!(r, Resp::Err { kind: ErrKind::BadRequest, .. }));
    // nada de eso gastó intentos de PIN
    let (k, free, _) = remote(fx.broker.submit_pin(&query([5u8; 32], false), "000000"));
    assert_eq!((k, free), (ErrKind::WrongPin, Some(4)));
}

#[test]
fn a_corrupt_state_denies_and_the_details_do_not_leak() {
    let fx = fixture();
    fx.user.set_initial_pin(PIN).unwrap();
    std::fs::write(fx.state.join(format!("{}.json", uid())), "no es json").unwrap();
    let q = query([6u8; 32], false);
    match fx.broker.submit_pin(&q, PIN) {
        Err(ClientError::Remote { kind: ErrKind::Internal, message, .. }) => {
            assert_eq!(message, "error interno");
            assert!(!message.contains(&fx.state.display().to_string()));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_client_refuses_a_socket_served_by_someone_else() {
    let fx = fixture();
    let c = Client::new(&fx.broker_path, uid() + 1);
    assert!(matches!(c.public_key(), Err(ClientError::WrongServer(_))));
    assert!(matches!(c.submit_pin(&query([7u8; 32], false), PIN), Err(ClientError::WrongServer(_))));
}

#[test]
fn connection_limit_and_idle_timeout() {
    let fx = fixture_with(ServerConfig { max_connections: 1, idle_timeout: Duration::from_millis(300), broker_uid: uid() });
    let _a = UnixStream::connect(&fx.broker_path).unwrap(); // se queda callada
    let t = Instant::now();
    while fx.server.active_connections() < 1 && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut b = UnixStream::connect(&fx.broker_path).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let r: Resp = serde_json::from_slice(&read_frame(&mut b).unwrap()).unwrap();
    assert!(matches!(r, Resp::Err { message, .. } if message == "servicio ocupado"));
    let t = Instant::now();
    while fx.server.active_connections() > 0 && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fx.server.active_connections(), 0, "el tiempo de espera libera la conexión");
    assert!(fx.broker.public_key().is_ok());
}

// -------------------------------------------------------------------- claves

#[test]
fn seed_is_created_private_and_reloaded_identically() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("estado");
    let a = load_or_create_seed(&dir, uid()).unwrap();
    let b = load_or_create_seed(&dir, uid()).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, [0u8; 32]);
    let md = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(md(&dir), 0o700);
    assert_eq!(md(&dir.join("signing.key")), 0o600);
}

#[test]
fn a_suspicious_key_file_or_directory_is_an_error_never_regenerated() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("estado");
    let original = load_or_create_seed(&dir, uid()).unwrap();
    let key = dir.join("signing.key");

    chmod(&key, 0o640);
    assert!(load_or_create_seed(&dir, uid()).is_err(), "permisos de grupo");
    chmod(&key, 0o600);

    std::fs::write(&key, [1u8; 31]).unwrap();
    chmod(&key, 0o600);
    assert!(load_or_create_seed(&dir, uid()).is_err(), "tamaño incorrecto");

    std::fs::remove_file(&key).unwrap();
    let other = t.path().join("otra");
    std::fs::write(&other, original).unwrap();
    chmod(&other, 0o600);
    symlink(&other, &key).unwrap();
    assert!(load_or_create_seed(&dir, uid()).is_err(), "enlace simbólico");
    std::fs::remove_file(&key).unwrap();

    chmod(&dir, 0o755);
    assert!(load_or_create_seed(&dir, uid()).is_err(), "directorio abierto");
    assert!(ensure_state_dir(&dir, uid()).is_err());
    chmod(&dir, 0o700);
    assert!(ensure_state_dir(&dir, uid() + 1).is_err(), "dueño distinto");
}
