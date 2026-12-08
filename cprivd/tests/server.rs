//! Servidor + cliente de punta a punta, con el `cauthd` real y procesos reales.
//! Las pruebas que lanzan el programa necesitan root (capabilities, mount ns).

use cauthd::{Authenticator, NoBiometric, PinParams, Store, Credential, Request};
use cosmic_authtoken::{Signer, Verifier};
use cprivd::broker::*;
use cprivd::client::{connect_and_run, converse, send_stdio, ClientError, Prompter};
use cprivd::launch::{Launcher, LauncherConfig, SelinuxMode};
use cprivd::proto::{read_frame, write_frame, ServerMsg};
use cprivd::server::{bind, Server, ServerConfig};
use cprivd::{Directory, ExeResolver, Identity};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sudo_conf::Config;

const PIN: &str = "482913";

fn uid() -> u32 {
    unsafe { libc::getuid() }
}
fn is_root() -> bool {
    uid() == 0
}
macro_rules! need_root {
    () => {
        if !is_root() {
            eprintln!("(omitida: requiere root)");
            return;
        }
    };
}
fn chmod(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

struct Dir(&'static [&'static str]);
impl Directory for Dir {
    fn identity(&self, u: u32) -> Option<Identity> {
        Some(Identity { uid: u, user: "ange".into(), groups: self.0.iter().map(|s| s.to_string()).collect() })
    }
}

struct Real(Authenticator<NoBiometric>);
fn to_req(q: &AuthQuery) -> Request {
    Request { uid: q.uid, request_hash: q.request_hash, require_pin: q.require_pin, biometric_max_failures: q.biometric_max_failures }
}
impl AuthBackend for Real {
    fn offer(&mut self, q: &AuthQuery, now: u64) -> Result<AuthOffer, AuthFailure> {
        self.0.offer(&to_req(q), now).map(|o| AuthOffer { method: o.method, pin_locked_for: o.pin_locked_for }).map_err(map)
    }
    fn submit(&mut self, q: &AuthQuery, c: Cred, now: u64) -> Result<Vec<u8>, AuthFailure> {
        let r = to_req(q);
        match c {
            Cred::Pin(p) => self.0.submit(&r, Credential::Pin(&p), now),
            Cred::Biometric => self.0.submit(&r, Credential::Biometric, now),
        }
        .map_err(map)
    }
}
fn map(e: cauthd::AuthError) -> AuthFailure {
    use cauthd::AuthError as E;
    match e {
        E::WrongPin { free_attempts } => AuthFailure::WrongPin { free_attempts },
        E::Locked { retry_after } => AuthFailure::Locked { retry_after },
        E::BiometricFailed => AuthFailure::BiometricFailed,
        E::BiometricNotAllowed => AuthFailure::BiometricNotAllowed,
        E::NoPin => AuthFailure::NoPin,
        o => AuthFailure::Unavailable(o.to_string()),
    }
}

struct Fx {
    _t: tempfile::TempDir,
    _state: tempfile::TempDir,
    dir: PathBuf,
    sock: PathBuf,
    server: Arc<Server<Real, Dir>>,
}

const CAPS: &str = r#"["SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "MAC_ADMIN", "MAC_OVERRIDE"]"#;

fn fixture(groups: &'static [&'static str], cfg: ServerConfig) -> Fx {
    let t = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(t.path()).unwrap();
    chmod(&dir, 0o755);
    for (name, body) in [
        ("hola", "#!/bin/sh\necho hola \"$1\"\n/usr/bin/id -u\necho err >&2\nexit 3\n"),
        ("secreto", "#!/bin/sh\necho no-debe-correr\n"),
        ("leer", "#!/bin/sh\nread x\necho leido:$x\n"),
    ] {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        chmod(&p, 0o755);
    }
    let d = dir.display();
    let conf = Config::parse(&format!(
        r#"
version = 1
[auth]
methods = ["pin"]
[profile.t]
domain = "sudo_t"
caps_drop = {CAPS}
[[rule]]
group = "admin"
run = "{d}/secreto"
profile = "t"
require_pin = true
[[rule]]
group = "admin"
run = "*"
profile = "t"
"#
    ))
    .unwrap();
    let state = tempfile::tempdir().unwrap();
    chmod(state.path(), 0o700);
    let mut a = Authenticator::new(
        uid(),
        Store::new(state.path().join("u.json"), uid()),
        Signer::from_seed(&[5u8; 32]),
        NoBiometric,
        PinParams::new(8, 1, 1).unwrap(),
    );
    a.set_initial_pin(PIN).unwrap();
    let verifier = Verifier::new(&a.public_key()).unwrap();
    let broker = Broker::new(
        conf,
        verifier,
        Real(a),
        Dir(groups),
        ExeResolver::new(&[dir.to_str().unwrap()], uid()).with_anchor(&dir),
    );
    let launcher = Launcher::new(LauncherConfig {
        selinux: SelinuxMode::IfAvailable,
        cgroup_root: None,
        ..Default::default()
    });
    let server = Server::new(broker, launcher, cfg);
    let sock = dir.join("cprivd.sock");
    let l = bind(&sock, 0o666).unwrap();
    let s2 = Arc::clone(&server);
    std::thread::spawn(move || {
        let _ = s2.serve(l);
    });
    Fx { _t: t, _state: state, dir, sock, server }
}

fn admin() -> Fx {
    fixture(&["admin", "users"], ServerConfig::default())
}

struct Pins {
    pins: Vec<String>,
    said: Vec<String>,
}
impl Pins {
    fn new(p: &[&str]) -> Pins {
        Pins { pins: p.iter().rev().map(|s| s.to_string()).collect(), said: vec![] }
    }
}
impl Prompter for Pins {
    fn info(&mut self, m: &str) {
        self.said.push(m.to_string());
    }
    fn pin(&mut self, _: &str) -> std::io::Result<String> {
        self.pins.pop().ok_or_else(|| std::io::Error::other("sin más PIN"))
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Ejecuta el cliente con stdin/stdout/stderr en tuberías y devuelve lo capturado.
fn run_client(fx: &Fx, argv: &[&str], p: &mut Pins, stdin_data: &str) -> (Result<i32, ClientError>, String, String) {
    let (mut in_r, mut in_w) = std::io::pipe().unwrap();
    let (mut out_r, out_w) = std::io::pipe().unwrap();
    let (mut err_r, err_w) = std::io::pipe().unwrap();
    in_w.write_all(stdin_data.as_bytes()).unwrap();
    drop(in_w);
    let fds = [in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()];
    let r = connect_and_run(&fx.sock, uid(), &s(argv), Some("xterm"), fds, p);
    drop((out_w, err_w));
    let (mut o, mut e) = (String::new(), String::new());
    out_r.read_to_string(&mut o).unwrap();
    err_r.read_to_string(&mut e).unwrap();
    let _ = in_r.read(&mut []);
    (r, o, e)
}

fn denied(r: Result<i32, ClientError>) -> String {
    match r {
        Err(ClientError::Denied(m)) => m,
        other => panic!("se esperaba Denied, salió {other:?}"),
    }
}

/// Conexión cruda con los descriptores ya enviados.
fn raw(fx: &Fx) -> UnixStream {
    let st = UnixStream::connect(&fx.sock).unwrap();
    let null = std::fs::File::open("/dev/null").unwrap();
    let fd = null.as_raw_fd();
    send_stdio(&st, [fd, fd, fd]).unwrap();
    st.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    st
}

fn recv_msg(st: &mut UnixStream) -> Result<ServerMsg, String> {
    let b = read_frame(st).map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}

fn wait_until(f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

// ------------------------------------------------------------------ pruebas

#[test]
fn full_round_trip_runs_the_program_with_the_clients_descriptors() {
    need_root!();
    let fx = admin();
    let exe = format!("{}/hola", fx.dir.display());
    let mut p = Pins::new(&[PIN]);
    let (r, out, err) = run_client(&fx, &["hola", "mundo"], &mut p, "");
    assert_eq!(r.unwrap(), 3, "código de salida del programa");
    assert_eq!(out, "hola mundo\n0\n", "ejecutado como root");
    assert_eq!(err, "err\n");
    assert!(p.said.iter().any(|m| m.contains(&exe) && m.contains("mundo")), "{:?}", p.said);

    // stdin del cliente llega al programa
    let mut p = Pins::new(&[PIN]);
    let (r, out, _) = run_client(&fx, &["leer"], &mut p, "dato\n");
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "leido:dato\n");
    assert_eq!(fx.server.pending_count(), 0);
    assert!(wait_until(|| fx.server.active_connections() == 0));
}

#[test]
fn wrong_pin_is_retried_and_then_accepted() {
    need_root!();
    let fx = admin();
    let mut p = Pins::new(&["000000", PIN]);
    let (r, out, _) = run_client(&fx, &["hola", "x"], &mut p, "");
    assert_eq!(r.unwrap(), 3);
    assert_eq!(out, "hola x\n0\n");
    assert!(p.said.iter().any(|m| m.contains("PIN incorrecto") && m.contains("4 intentos")), "{:?}", p.said);
}

#[test]
fn wrong_pins_never_run_the_program_and_the_lockout_reaches_the_client() {
    let fx = admin(); // no lanza nada: sirve sin root
    let marker = fx.dir.join("corrio");
    let mut p = Pins::new(&["1", "2", "3", "4", "5", "6"]);
    let (r, _, _) = run_client(&fx, &["hola", "x"], &mut p, "");
    // 5 fallos libres y a la sexta el PIN está bloqueado: el cliente se rinde sin más intentos
    match r {
        Err(ClientError::Aborted(m)) => assert!(m.contains("bloqueado"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!marker.exists());
    assert!(wait_until(|| fx.server.pending_count() == 0), "el desafío se cancela");
}

#[test]
fn require_pin_rule_is_announced() {
    need_root!();
    let fx = admin();
    let mut p = Pins::new(&[PIN]);
    let (r, out, _) = run_client(&fx, &["secreto"], &mut p, "");
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "no-debe-correr\n"); // con el PIN correcto sí corre: el nombre es de la regla
    assert!(p.said.iter().any(|m| m.contains("exige el PIN")), "{:?}", p.said);
}

#[test]
fn users_without_a_rule_are_denied_with_a_public_reason() {
    let fx = fixture(&["users"], ServerConfig::default());
    let mut p = Pins::new(&[PIN]);
    let (r, out, _) = run_client(&fx, &["hola"], &mut p, "");
    assert_eq!(denied(r), "no permitido");
    assert!(out.is_empty());
    assert!(p.said.is_empty(), "nunca se llega a pedir el PIN");
    // ni una ruta inventada
    let mut p = Pins::new(&[PIN]);
    let (r, _, _) = run_client(&fx, &["/etc/passwd"], &mut p, "");
    assert!(matches!(r, Err(ClientError::Denied(_))));
}

#[test]
fn an_executable_outside_the_trusted_dirs_is_denied() {
    let fx = admin();
    let mut p = Pins::new(&[PIN]);
    let (r, _, _) = run_client(&fx, &["/bin/sh", "-c", "id"], &mut p, "");
    assert_eq!(denied(r), "ejecutable no válido o no confiable");
}

#[test]
fn the_client_refuses_a_server_run_by_someone_else() {
    let fx = admin();
    let mut p = Pins::new(&[PIN]);
    let null = std::fs::File::open("/dev/null").unwrap();
    let fd = null.as_raw_fd();
    let other = uid() + 1; // el socket lo atiende uid(), así que "otro" no coincide
    let r = connect_and_run(&fx.sock, other, &s(&["hola"]), None, [fd, fd, fd], &mut p);
    assert!(matches!(r, Err(ClientError::WrongServer(_))), "{r:?}");
    assert!(p.said.is_empty() && p.pins.len() == 1, "no se mostró nada ni se pidió el PIN");
}

#[test]
fn protocol_abuse_is_rejected_and_leaves_nothing_behind() {
    let fx = admin();

    // sin descriptores primero
    let mut st = UnixStream::connect(&fx.sock).unwrap();
    st.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write_frame(&mut st, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })));

    // JSON roto, campo desconocido, versión incorrecta
    for body in [&br#"{"op":"run""#[..], br#"{"op":"run","v":1,"argv":["hola"],"uid":0}"#, br#"{"op":"run","v":2,"argv":["hola"]}"#, br#"{"op":"nada"}"#] {
        let mut st = raw(&fx);
        write_frame(&mut st, body).unwrap();
        assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })), "{}", String::from_utf8_lossy(body));
    }

    // marco gigante: se cierra sin reservar memoria
    let mut st = raw(&fx);
    st.write_all(&(10_000_000u32).to_be_bytes()).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. }) | Err(_)));

    // PIN sin desafío, y desafío ajeno
    let mut st = raw(&fx);
    write_frame(&mut st, br#"{"op":"pin","challenge":7,"pin":"482913"}"#).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })));

    // dos Run en la misma conexión
    let mut st = raw(&fx);
    write_frame(&mut st, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Challenge { .. })));
    write_frame(&mut st, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })));

    assert!(wait_until(|| fx.server.pending_count() == 0 && fx.server.active_connections() == 0));
}

#[test]
fn a_challenge_answered_with_another_id_is_denied() {
    let fx = admin();
    let mut st = raw(&fx);
    write_frame(&mut st, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    let id = match recv_msg(&mut st).unwrap() {
        ServerMsg::Challenge { challenge, .. } => challenge,
        o => panic!("{o:?}"),
    };
    let wrong = format!(r#"{{"op":"pin","challenge":{},"pin":"{PIN}"}}"#, id ^ 1);
    write_frame(&mut st, wrong.as_bytes()).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })));
    assert!(wait_until(|| fx.server.pending_count() == 0), "el desafío abierto se cancela al cerrar");
}

#[test]
fn dropping_the_connection_cancels_the_pending_challenge() {
    let fx = admin();
    let mut st = raw(&fx);
    write_frame(&mut st, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Challenge { .. })));
    assert_eq!(fx.server.pending_count(), 1);
    drop(st);
    assert!(wait_until(|| fx.server.pending_count() == 0 && fx.server.active_connections() == 0));
}

#[test]
fn connection_limit_and_idle_timeout() {
    let fx = fixture(
        &["admin"],
        ServerConfig { max_connections: 1, idle_timeout: Duration::from_millis(300) },
    );
    let a = raw(&fx);
    assert!(wait_until(|| fx.server.active_connections() == 1));
    // la segunda no cabe
    let mut b = UnixStream::connect(&fx.sock).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    match recv_msg(&mut b) {
        Ok(ServerMsg::Denied { reason }) => assert_eq!(reason, "servicio ocupado"),
        o => panic!("{o:?}"),
    }
    // la primera, callada, se suelta sola
    assert!(wait_until(|| fx.server.active_connections() == 0), "el tiempo de espera libera el hilo");
    drop(a);
    // y ya hay sitio otra vez
    let mut c = raw(&fx);
    write_frame(&mut c, br#"{"op":"run","v":1,"argv":["hola"]}"#).unwrap();
    assert!(matches!(recv_msg(&mut c), Ok(ServerMsg::Challenge { .. })));
}

#[test]
fn wrong_number_of_descriptors_is_rejected() {
    let fx = admin();
    let st = UnixStream::connect(&fx.sock).unwrap();
    st.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let null = std::fs::File::open("/dev/null").unwrap();
    let fd = null.as_raw_fd();
    // dos en lugar de tres
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    sendmsg::<()>(st.as_raw_fd(), &[std::io::IoSlice::new(b"F")], &[ControlMessage::ScmRights(&[fd, fd])], MsgFlags::empty(), None).unwrap();
    let mut st = st;
    assert!(matches!(recv_msg(&mut st), Ok(ServerMsg::Denied { .. })));
}

#[test]
fn stale_socket_is_replaced_but_a_live_one_or_a_regular_file_is_not() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("s.sock");
    let l = bind(&path, 0o666).unwrap();
    assert!(bind(&path, 0o666).is_err(), "hay alguien atendiendo");
    drop(l); // el archivo queda, pero ya nadie escucha
    let l2 = bind(&path, 0o660).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o660);
    drop(l2);
    let f = t.path().join("archivo");
    std::fs::write(&f, "x").unwrap();
    assert!(bind(&f, 0o666).is_err(), "no se borra lo que no es un socket");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "x");
}

#[test]
fn converse_works_over_any_stream_and_reports_a_dead_server() {
    // un servidor que cuelga tras el primer mensaje
    let (mut a, b) = UnixStream::pair().unwrap();
    drop(b);
    let mut p = Pins::new(&[PIN]);
    let r = converse(&mut a, &s(&["x"]), None, &mut p);
    assert!(r.is_err());
}

// --------------------------------------------------------- PIN sin eco (pty)

#[test]
fn the_pin_is_read_without_echo_and_the_terminal_is_restored() {
    use cprivd::client::TtyPrompter;
    let (mut master, mut slave_fd) = (0, 0);
    let mut name = [0 as libc::c_char; 128];
    let rc = unsafe { libc::openpty(&mut master, &mut slave_fd, name.as_mut_ptr(), std::ptr::null(), std::ptr::null()) };
    assert_eq!(rc, 0);
    let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_str().unwrap().to_string();

    let echo_on = |fd: i32| -> bool {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
        t.c_lflag & libc::ECHO != 0
    };
    assert!(echo_on(slave_fd), "la terminal de prueba arranca con eco");

    let p2 = path.clone();
    let h = std::thread::spawn(move || TtyPrompter::at(p2).pin("PIN: "));
    assert!(wait_until(|| !echo_on(slave_fd)), "durante la lectura el eco está apagado");

    let pin = format!("{PIN}\n");
    let n = unsafe { libc::write(master, pin.as_ptr().cast(), pin.len()) };
    assert_eq!(n as usize, pin.len());
    assert_eq!(h.join().unwrap().unwrap(), PIN);
    assert!(wait_until(|| echo_on(slave_fd)), "al terminar se restaura");

    // lo que salió por la terminal: el prompt y el salto de línea, nunca el PIN
    unsafe { libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK) };
    let mut buf = [0u8; 256];
    let r = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
    let shown = String::from_utf8_lossy(&buf[..r.max(0) as usize]).to_string();
    assert!(shown.contains("PIN: "), "{shown:?}");
    assert!(!shown.contains(PIN), "el PIN se mostró: {shown:?}");
    unsafe {
        libc::close(master);
        libc::close(slave_fd);
    }

    // y algo que no es una terminal se rechaza (no se lee un PIN a la vista)
    let t = tempfile::NamedTempFile::new().unwrap();
    assert!(TtyPrompter::at(t.path()).pin("PIN: ").is_err());
}

#[test]
fn a_missing_daemon_gives_a_clear_message() {
    let mut p = Pins::new(&[PIN]);
    let null = std::fs::File::open("/dev/null").unwrap();
    let fd = null.as_raw_fd();
    let r = connect_and_run(Path::new("/no/hay/cprivd.sock"), 0, &s(&["id"]), None, [fd, fd, fd], &mut p);
    match r {
        Err(ClientError::Unavailable(m)) => {
            assert!(m.contains("cprivd no responde") && m.contains("/no/hay/cprivd.sock"), "{m}")
        }
        other => panic!("{other:?}"),
    }
    assert!(p.pins.len() == 1, "no se pidió el PIN");
}

#[test]
fn the_challenge_shows_what_was_typed_and_the_real_file() {
    need_root!();
    let fx = admin();
    let exe = format!("{}/hola", fx.dir.display());
    let mut p = Pins::new(&[PIN]);
    let (r, _, _) = run_client(&fx, &["hola", "mundo"], &mut p, "");
    assert_eq!(r.unwrap(), 3);
    assert!(
        p.said.iter().any(|m| m.contains("root: hola mundo") && m.contains(&format!("archivo real: {exe}"))),
        "{:?}",
        p.said
    );
}

#[test]
fn the_client_aborts_if_the_server_changes_the_arguments() {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let h = std::thread::spawn(move || {
        let _ = read_frame(&mut b); // el Run del cliente
        let c = ServerMsg::Challenge {
            challenge: 9,
            method: "pin".into(),
            pin_locked_for: 0,
            exe: "/usr/bin/id".into(),
            args: vec!["-u".into(), "--otra-cosa".into()],
            profile: "admin".into(),
            require_pin: false,
        };
        write_frame(&mut b, &c.to_bytes()).unwrap();
        read_frame(&mut b).ok() // el Cancel
    });
    let mut p = Pins::new(&[PIN]);
    let r = converse(&mut a, &s(&["id", "-u"]), None, &mut p);
    assert!(matches!(r, Err(ClientError::Proto(m)) if m.contains("cambió los argumentos")));
    assert_eq!(p.pins.len(), 1, "no se pidió el PIN");
    assert!(h.join().unwrap().is_some(), "se envió Cancel");
}
