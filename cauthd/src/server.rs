//! Servidor de `cauthd`: dos sockets Unix con funciones separadas.
//!
//! - socket del BROKER (`/run/cauthd.sock`, 0600): solo `cprivd` (uid de
//!   confianza, root). Ofrecer método, comprobar credencial y emitir tokens.
//! - socket de USUARIOS (`/run/cauthd-user.sock`, 0666): cada uno puede ver
//!   si tiene PIN, fijarlo la primera vez y cambiarlo (con el actual). El
//!   usuario destino siempre es el del `SO_PEERCRED`, nunca el del mensaje.
//!
//! Una petición por conexión, con tope de conexiones y de espera.

use crate::auth::{Authenticator, Biometric, Credential, Request};
use crate::error::AuthError;
use crate::pin::PinParams;
use crate::state::Store;
use crate::wire::*;
use cosmic_authtoken::{Method, Signer};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::collections::HashMap;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Broker,
    User,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub max_connections: usize,
    pub idle_timeout: Duration,
    /// Único uid que puede hablar por el socket del broker.
    pub broker_uid: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig { max_connections: 32, idle_timeout: Duration::from_secs(60), broker_uid: 0 }
    }
}

type Shared<B> = Arc<Mutex<Authenticator<B>>>;

pub struct Server<B: Biometric + Send + 'static> {
    dir: PathBuf,
    owner_uid: u32,
    seed: [u8; 32],
    params: PinParams,
    make_bio: Box<dyn Fn(u32) -> B + Send + Sync>,
    users: Mutex<HashMap<u32, Shared<B>>>,
    active: AtomicUsize,
    cfg: ServerConfig,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Igual que en `cprivd`: borra un socket viejo solo si nadie lo atiende.
pub fn bind_socket(path: &Path, mode: u32) -> io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "la ruta existe y no es un socket"));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "ya hay un cauthd atendiendo"));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

fn query_to_request(q: &Query) -> Result<Request, Resp> {
    let bad = |m: &str| Resp::err(ErrKind::BadRequest, m);
    let h = unhex(&q.request_hash).ok_or_else(|| bad("hash no es hexadecimal"))?;
    let request_hash: [u8; 32] = h.try_into().map_err(|_| bad("el hash debe tener 32 bytes"))?;
    Ok(Request {
        uid: q.uid,
        request_hash,
        require_pin: q.require_pin,
        biometric_max_failures: q.biometric_max_failures,
    })
}

fn method_name(m: Method) -> &'static str {
    match m {
        Method::Pin => "pin",
        Method::Biometric => "biometric",
    }
}

impl<B: Biometric + Send + 'static> Server<B> {
    pub fn new(
        dir: impl Into<PathBuf>,
        seed: [u8; 32],
        params: PinParams,
        make_bio: impl Fn(u32) -> B + Send + Sync + 'static,
        cfg: ServerConfig,
    ) -> Result<Arc<Self>, AuthError> {
        let dir = dir.into();
        let owner_uid = unsafe { libc::geteuid() };
        crate::keys::ensure_state_dir(&dir, owner_uid)?;
        Ok(Arc::new(Server {
            dir,
            owner_uid,
            seed,
            params,
            make_bio: Box::new(make_bio),
            users: Mutex::new(HashMap::new()),
            active: AtomicUsize::new(0),
            cfg,
        }))
    }

    pub fn public_key(&self) -> [u8; 32] {
        Signer::from_seed(&self.seed).public()
    }

    pub fn active_connections(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    fn auth_for(&self, uid: u32) -> Shared<B> {
        let mut map = self.users.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(uid)
            .or_insert_with(|| {
                let store = Store::new(self.dir.join(format!("{uid}.json")), self.owner_uid);
                Arc::new(Mutex::new(Authenticator::new(
                    uid,
                    store,
                    Signer::from_seed(&self.seed),
                    (self.make_bio)(uid),
                    self.params,
                )))
            })
            .clone()
    }

    pub fn serve(self: &Arc<Self>, listener: UnixListener, role: Role) -> io::Result<()> {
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
                let _ = write_frame(&mut stream, &Resp::err(ErrKind::Internal, "servicio ocupado").to_bytes());
                continue;
            }
            let me = Arc::clone(self);
            let spawned = std::thread::Builder::new().name("cauthd-conn".into()).spawn(move || {
                me.handle(stream, role);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if let Err(e) = spawned {
                log::error!("no se pudo crear el hilo: {e}");
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    pub fn handle(&self, mut stream: UnixStream, role: Role) {
        let peer_uid = match getsockopt(&stream, PeerCredentials) {
            Ok(c) => c.uid(),
            Err(e) => {
                log::warn!("SO_PEERCRED: {e}");
                return;
            }
        };
        let _ = stream.set_read_timeout(Some(self.cfg.idle_timeout));
        let _ = stream.set_write_timeout(Some(self.cfg.idle_timeout));
        let resp = match read_frame(&mut stream) {
            Err(WireError::Eof) => return,
            Err(e) => {
                log::warn!("uid={peer_uid}: {e}");
                Resp::err(ErrKind::BadRequest, "mensaje no válido")
            }
            Ok(bytes) => match serde_json::from_slice::<Req>(&bytes) {
                Err(e) => {
                    log::warn!("uid={peer_uid}: {e}");
                    Resp::err(ErrKind::BadRequest, "mensaje no válido")
                }
                Ok(req) => self.dispatch(role, peer_uid, req),
            },
        };
        let _ = write_frame(&mut stream, &resp.to_bytes());
    }

    fn dispatch(&self, role: Role, peer_uid: u32, req: Req) -> Resp {
        let forbidden = || {
            log::warn!("prohibido: uid={peer_uid} rol={role:?}");
            Resp::err(ErrKind::Forbidden, "no permitido")
        };
        match (role, req) {
            (Role::Broker, req) if peer_uid != self.cfg.broker_uid => {
                let _ = req;
                forbidden()
            }
            (Role::Broker, Req::PublicKey {}) => Resp::PublicKey { key: hex(&self.public_key()) },
            (Role::Broker, Req::Offer { query }) => {
                let r = match query_to_request(&query) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                let a = self.auth_for(r.uid);
                let a = a.lock().unwrap_or_else(|e| e.into_inner());
                match a.offer(&r, now()) {
                    Ok(o) => Resp::Offer { method: method_name(o.method).into(), pin_locked_for: o.pin_locked_for },
                    Err(e) => Resp::from_auth_error(&e),
                }
            }
            (Role::Broker, Req::SubmitPin { query, pin }) => self.submit(&query, Credential::Pin(pin.expose())),
            (Role::Broker, Req::SubmitBiometric { query }) => self.submit(&query, Credential::Biometric),
            (Role::User, Req::Status {}) => {
                let a = self.auth_for(peer_uid);
                let a = a.lock().unwrap_or_else(|e| e.into_inner());
                match a.has_pin() {
                    Ok(has_pin) => Resp::Status { has_pin },
                    Err(e) => Resp::from_auth_error(&e),
                }
            }
            (Role::User, Req::SetInitialPin { pin }) => {
                let a = self.auth_for(peer_uid);
                let mut a = a.lock().unwrap_or_else(|e| e.into_inner());
                match a.set_initial_pin(pin.expose()) {
                    Ok(()) => {
                        log::info!("uid={peer_uid}: PIN inicial fijado");
                        Resp::Done
                    }
                    Err(e) => Resp::from_auth_error(&e),
                }
            }
            (Role::User, Req::ChangePin { old, new }) => {
                let a = self.auth_for(peer_uid);
                let mut a = a.lock().unwrap_or_else(|e| e.into_inner());
                match a.change_pin(old.expose(), new.expose(), now()) {
                    Ok(()) => {
                        log::info!("uid={peer_uid}: PIN cambiado");
                        Resp::Done
                    }
                    Err(e) => Resp::from_auth_error(&e),
                }
            }
            _ => forbidden(),
        }
    }

    fn submit(&self, query: &Query, cred: Credential<'_>) -> Resp {
        let r = match query_to_request(query) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let a = self.auth_for(r.uid);
        let mut a = a.lock().unwrap_or_else(|e| e.into_inner());
        match a.submit(&r, cred, now()) {
            Ok(token) => Resp::Token { token: hex(&token) },
            Err(e) => Resp::from_auth_error(&e),
        }
    }
}
