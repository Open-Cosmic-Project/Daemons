//! Servidor: el socket Unix de `cprivd`.
//!
//! - Quién habla lo dice el kernel (`SO_PEERCRED`), nunca el mensaje.
//! - Lo primero que envía el cliente son sus tres descriptores estándar
//!   (stdin, stdout, stderr) por `SCM_RIGHTS`, con un byte `F`. El programa
//!   elevado trabaja con ESOS descriptores; el servidor no retiene copias.
//! - Una conexión = una solicitud (`Run`), con sus reintentos de PIN.
//! - Un hilo por conexión, con tope de conexiones y de espera por mensaje.
//!   El broker va tras un `Mutex`: se suelta antes de lanzar y esperar al
//!   programa. (Mientras una biometría espera al dedo, el broker está tomado;
//!   habrá que pasar eso a un hilo propio cuando haya hardware real.)
//!
//! Límite conocido: no se reenvían señales (Ctrl-C) ni la terminal de control
//! al programa; si el cliente se va, el programa sigue hasta terminar.

use crate::broker::{AuthBackend, Broker, Cred, Outcome, Peer};
use crate::identity::Directory;
use crate::launch::Launcher;
use crate::proto::{read_frame, write_frame, ClientMsg, ProtoError, ServerMsg};
use nix::cmsg_space;
use nix::sys::socket::{getsockopt, recvmsg, sockopt::PeerCredentials, ControlMessageOwned, MsgFlags, UnixAddr};
use std::io::{self, IoSliceMut};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub max_connections: usize,
    /// Espera máxima por un mensaje del cliente (y por escribirle uno).
    pub idle_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig { max_connections: 32, idle_timeout: Duration::from_secs(120) }
    }
}

pub struct Server<A: AuthBackend + Send, D: Directory + Send> {
    broker: Mutex<Broker<A, D>>,
    launcher: Launcher,
    active: AtomicUsize,
    cfg: ServerConfig,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn send(stream: &mut UnixStream, m: &ServerMsg) -> io::Result<()> {
    write_frame(stream, &m.to_bytes())
}

fn deny(stream: &mut UnixStream, reason: &str) {
    let _ = send(stream, &ServerMsg::Denied { reason: reason.to_string() });
}

/// Crea el socket. Si queda uno viejo de una ejecución anterior se borra,
/// pero solo si nadie lo atiende y si de verdad es un socket.
pub fn bind(path: &Path, mode: u32) -> io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "la ruta existe y no es un socket"));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "ya hay un cprivd atendiendo"));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

/// Recibe los tres descriptores estándar del cliente.
fn recv_stdio(stream: &UnixStream) -> Result<[OwnedFd; 3], String> {
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut space = cmsg_space!([RawFd; 4]);
    let msg = recvmsg::<UnixAddr>(stream.as_raw_fd(), &mut iov, Some(&mut space), MsgFlags::MSG_CMSG_CLOEXEC)
        .map_err(|e| format!("recvmsg: {e}"))?;
    let mut fds: Vec<OwnedFd> = Vec::new();
    for c in msg.cmsgs().map_err(|e| format!("cmsg: {e}"))? {
        if let ControlMessageOwned::ScmRights(v) = c {
            for fd in v {
                // desde aquí son nuestros: se cierran solos si algo falla
                fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    let truncated = msg.flags.contains(MsgFlags::MSG_CTRUNC);
    let bytes = msg.bytes;
    if truncated {
        return Err("demasiados descriptores".into());
    }
    if bytes != 1 || byte[0] != b'F' {
        return Err("el primer mensaje debe llevar los descriptores".into());
    }
    let n = fds.len();
    <[OwnedFd; 3]>::try_from(fds).map_err(|_| format!("se esperaban 3 descriptores y llegaron {n}"))
}

impl<A: AuthBackend + Send + 'static, D: Directory + Send + 'static> Server<A, D> {
    pub fn new(broker: Broker<A, D>, launcher: Launcher, cfg: ServerConfig) -> Arc<Self> {
        Arc::new(Server { broker: Mutex::new(broker), launcher, active: AtomicUsize::new(0), cfg })
    }

    fn broker(&self) -> MutexGuard<'_, Broker<A, D>> {
        // Si un hilo murió con el candado, el estado del broker sigue siendo
        // coherente (un desafío a medias se pierde, que es lo seguro).
        self.broker.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn pending_count(&self) -> usize {
        self.broker().pending_count()
    }

    pub fn active_connections(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Acepta conexiones para siempre.
    pub fn serve(self: &Arc<Self>, listener: UnixListener) -> io::Result<()> {
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("accept: {e}");
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if self.active.fetch_add(1, Ordering::SeqCst) >= self.cfg.max_connections {
                self.active.fetch_sub(1, Ordering::SeqCst);
                let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                deny(&mut stream, "servicio ocupado");
                continue;
            }
            let me = Arc::clone(self);
            let spawned = std::thread::Builder::new().name("cprivd-conn".into()).spawn(move || {
                me.handle(stream);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if let Err(e) = spawned {
                log::error!("no se pudo crear el hilo: {e}");
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Atiende una conexión hasta el final.
    pub fn handle(&self, mut stream: UnixStream) {
        let peer = match getsockopt(&stream, PeerCredentials) {
            Ok(c) => Peer { uid: c.uid(), pid: c.pid() },
            Err(e) => {
                log::warn!("SO_PEERCRED: {e}");
                return;
            }
        };
        let _ = stream.set_read_timeout(Some(self.cfg.idle_timeout));
        let _ = stream.set_write_timeout(Some(self.cfg.idle_timeout));

        let stdio = match recv_stdio(&stream) {
            Ok(s) => s,
            Err(m) => {
                log::warn!("uid={} pid={}: protocolo: {m}", peer.uid, peer.pid);
                deny(&mut stream, "protocolo no válido");
                return;
            }
        };
        let mut stdio = Some(stdio);
        let mut challenge: Option<u64> = None;
        let mut started = false;

        loop {
            let bytes = match read_frame(&mut stream) {
                Ok(b) => b,
                Err(ProtoError::Eof) => break,
                Err(e) => {
                    log::warn!("uid={} pid={}: {e}", peer.uid, peer.pid);
                    if !matches!(e, ProtoError::Io(_)) {
                        deny(&mut stream, "protocolo no válido");
                    }
                    break;
                }
            };
            let msg = match ClientMsg::parse(&bytes) {
                Ok(m) => m,
                Err(e) => {
                    log::warn!("uid={} pid={}: {e}", peer.uid, peer.pid);
                    deny(&mut stream, "protocolo no válido");
                    break;
                }
            };
            let t = now();
            let outcome = match msg {
                ClientMsg::Run { argv, term, .. } => {
                    if started {
                        deny(&mut stream, "protocolo no válido");
                        break;
                    }
                    started = true;
                    self.broker().begin(&peer, &argv, term.as_deref(), t)
                }
                ClientMsg::Pin { challenge: id, pin } => {
                    if challenge != Some(id) {
                        deny(&mut stream, "desafío inexistente o caducado");
                        break;
                    }
                    self.broker().answer(&peer, id, Cred::Pin(pin.expose().to_string()), t)
                }
                ClientMsg::Biometric { challenge: id } => {
                    if challenge != Some(id) {
                        deny(&mut stream, "desafío inexistente o caducado");
                        break;
                    }
                    self.broker().answer(&peer, id, Cred::Biometric, t)
                }
                ClientMsg::Cancel { .. } => break, // el desafío abierto se cancela abajo
            };
            match outcome {
                Outcome::Challenge(ref c) => challenge = Some(c.id),
                Outcome::Retry(_) => {}
                Outcome::Denied(ref d) => {
                    log::warn!("denegado uid={} pid={}: {d}", peer.uid, peer.pid);
                    challenge = None;
                    let _ = send(&mut stream, &ServerMsg::from_outcome(&outcome));
                    break;
                }
                Outcome::Launch(spec) => {
                    if let Some(s) = stdio.take() {
                        self.launch(&mut stream, &peer, &spec, s);
                    }
                    return;
                }
            }
            if send(&mut stream, &ServerMsg::from_outcome(&outcome)).is_err() {
                break;
            }
        }
        if let Some(id) = challenge {
            self.broker().cancel(&peer, id);
        }
    }

    fn launch(&self, stream: &mut UnixStream, peer: &Peer, spec: &crate::broker::LaunchSpec, stdio: [OwnedFd; 3]) {
        let [i, o, e] = stdio;
        match self.launcher.spawn(spec, [Stdio::from(i), Stdio::from(o), Stdio::from(e)]) {
            Err(err) => {
                log::error!(
                    "uid={} pid={}: no se pudo lanzar {}: {err}",
                    peer.uid,
                    peer.pid,
                    spec.exe.display()
                );
                deny(stream, "no se pudo lanzar el programa");
            }
            Ok(launched) => {
                log::info!(
                    "concedido uid={} pid={} exe={} perfil={} método={:?} regla={}",
                    peer.uid,
                    peer.pid,
                    spec.exe.display(),
                    spec.profile.name,
                    spec.auth_method,
                    spec.rule_index
                );
                let _ = send(stream, &ServerMsg::Granted);
                let status = launched.wait();
                use std::os::unix::process::ExitStatusExt;
                let code = match status {
                    Ok(s) => s.code().or(s.signal().map(|n| 128 + n)).unwrap_or(-1),
                    Err(e) => {
                        log::error!("wait: {e}");
                        -1
                    }
                };
                log::info!("terminó uid={} exe={} código={code}", peer.uid, spec.exe.display());
                let _ = send(stream, &ServerMsg::Exit { code });
            }
        }
    }
}
