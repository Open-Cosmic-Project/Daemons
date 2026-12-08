//! Cliente de `cprivd`: la parte que usa el binario `sudo`.
//!
//! Antes de mandar nada (sobre todo el PIN) comprueba, con `SO_PEERCRED`, que
//! quien atiende el socket es el usuario esperado (root en producción): un
//! socket falso puesto por otro usuario no recibe el PIN. La ruta del socket
//! NO se toma del entorno.

use crate::proto::{read_frame, write_frame, ClientMsg, ProtoError, Secret, ServerMsg, PROTOCOL_VERSION};
use nix::sys::socket::{getsockopt, sendmsg, sockopt::PeerCredentials, ControlMessage, MsgFlags};
use std::fmt;
use std::io::{self, IoSlice, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Cómo habla el cliente con la persona.
pub trait Prompter {
    fn info(&mut self, msg: &str);
    /// Pide el PIN sin mostrarlo.
    fn pin(&mut self, prompt: &str) -> io::Result<String>;
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Proto(String),
    /// El servicio no es quien debe.
    WrongServer(String),
    /// No hay nadie escuchando en el socket (cprivd no está en marcha).
    Unavailable(String),
    /// Denegado, con el texto público del servidor.
    Denied(String),
    /// La persona no quiso o no pudo continuar (PIN bloqueado, sin terminal…).
    Aborted(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "E/S: {e}"),
            ClientError::Proto(m) => write!(f, "protocolo: {m}"),
            ClientError::WrongServer(m) => write!(f, "servicio no confiable: {m}"),
            ClientError::Unavailable(m) => f.write_str(m),
            ClientError::Denied(m) => f.write_str(m),
            ClientError::Aborted(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}
impl From<ProtoError> for ClientError {
    fn from(e: ProtoError) -> Self {
        match e {
            ProtoError::Io(e) => ClientError::Io(e),
            other => ClientError::Proto(other.to_string()),
        }
    }
}

/// Envía stdin, stdout y stderr al servidor.
pub fn send_stdio(stream: &UnixStream, fds: [RawFd; 3]) -> io::Result<()> {
    let iov = [IoSlice::new(b"F")];
    let n = sendmsg::<()>(stream.as_raw_fd(), &iov, &[ControlMessage::ScmRights(&fds)], MsgFlags::empty(), None)
        .map_err(io::Error::from)?;
    if n != 1 {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "no se envió el byte inicial"));
    }
    Ok(())
}

fn send<W: Write>(w: &mut W, m: &ClientMsg) -> Result<(), ClientError> {
    let bytes = serde_json::to_vec(m).map_err(|e| ClientError::Proto(e.to_string()))?;
    write_frame(w, &bytes)?;
    Ok(())
}

fn recv<R: Read>(r: &mut R) -> Result<ServerMsg, ClientError> {
    let b = read_frame(r)?;
    serde_json::from_slice(&b).map_err(|e| ClientError::Proto(format!("mensaje no válido: {e}")))
}

/// Conversación completa tras haber enviado los descriptores. Devuelve el
/// código de salida del programa.
pub fn converse<S: Read + Write, P: Prompter>(
    s: &mut S,
    argv: &[String],
    term: Option<&str>,
    p: &mut P,
) -> Result<i32, ClientError> {
    send(s, &ClientMsg::Run { v: PROTOCOL_VERSION, argv: argv.to_vec(), term: term.map(str::to_string) })?;
    let mut challenge: Option<u64> = None;
    loop {
        match recv(s)? {
            ServerMsg::Challenge { challenge: id, method, pin_locked_for, exe, args, profile, require_pin } => {
                challenge = Some(id);
                // Los argumentos que aprobaría el servidor deben ser los que se enviaron.
                if args.as_slice() != &argv[1..] {
                    let _ = send(s, &ClientMsg::Cancel { challenge: id });
                    return Err(ClientError::Proto("el servidor cambió los argumentos".into()));
                }
                p.info(&format!(
                    "sudo: se ejecutará como root: {}  [archivo real: {exe} · perfil {profile}]",
                    argv.join(" ")
                ));
                if require_pin {
                    p.info("sudo: esta operación exige el PIN.");
                }
                answer(s, p, id, &method, pin_locked_for)?;
            }
            ServerMsg::Retry { reason, method, free_attempts, retry_after, pin_locked_for } => {
                let id = challenge.ok_or_else(|| ClientError::Proto("reintento sin desafío".into()))?;
                let mut m = format!("sudo: {reason}");
                if let Some(n) = free_attempts {
                    m.push_str(&format!(" ({n} intentos antes del bloqueo)"));
                }
                if let Some(t) = retry_after {
                    m.push_str(&format!(" (espera {t} s)"));
                }
                p.info(&m);
                answer(s, p, id, &method, pin_locked_for)?;
            }
            ServerMsg::Granted => {}
            ServerMsg::Exit { code } => return Ok(code),
            ServerMsg::Denied { reason } => return Err(ClientError::Denied(reason)),
        }
    }
}

fn answer<S: Read + Write, P: Prompter>(
    s: &mut S,
    p: &mut P,
    id: u64,
    method: &str,
    pin_locked_for: u64,
) -> Result<(), ClientError> {
    match method {
        "biometric" => {
            p.info("sudo: confirma con tu biometría.");
            send(s, &ClientMsg::Biometric { challenge: id })
        }
        "pin" => {
            if pin_locked_for > 0 {
                let _ = send(s, &ClientMsg::Cancel { challenge: id });
                return Err(ClientError::Aborted(format!("PIN bloqueado; intenta de nuevo en {pin_locked_for} s")));
            }
            let pin = p.pin("[sudo] PIN: ").map_err(|e| ClientError::Aborted(format!("no se pudo leer el PIN: {e}")))?;
            send(s, &ClientMsg::Pin { challenge: id, pin: Secret::new(pin) })
        }
        other => Err(ClientError::Proto(format!("método desconocido: {other}"))),
    }
}

/// Conecta, verifica al servidor, envía los descriptores y conversa.
pub fn connect_and_run<P: Prompter>(
    socket: &Path,
    expected_server_uid: u32,
    argv: &[String],
    term: Option<&str>,
    fds: [RawFd; 3],
    p: &mut P,
) -> Result<i32, ClientError> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        ClientError::Unavailable(format!(
            "cprivd no responde en {} ({e}); ¿está en marcha?",
            socket.display()
        ))
    })?;
    let cred = getsockopt(&stream, PeerCredentials).map_err(|e| ClientError::Io(e.into()))?;
    if cred.uid() != expected_server_uid {
        return Err(ClientError::WrongServer(format!(
            "el socket lo atiende el uid {}, no el {}",
            cred.uid(),
            expected_server_uid
        )));
    }
    send_stdio(&stream, fds)?;
    converse(&mut stream, argv, term, p)
}

/// Lee el PIN de una terminal sin mostrarlo. Siempre restaura la terminal.
pub struct TtyPrompter {
    path: Option<std::path::PathBuf>,
}

impl TtyPrompter {
    /// `/dev/tty`: la terminal de control, aunque stdin esté redirigido.
    pub fn controlling() -> TtyPrompter {
        TtyPrompter { path: None }
    }
    pub fn at(path: impl Into<std::path::PathBuf>) -> TtyPrompter {
        TtyPrompter { path: Some(path.into()) }
    }
}

impl Prompter for TtyPrompter {
    fn info(&mut self, msg: &str) {
        eprintln!("{msg}");
    }

    fn pin(&mut self, prompt: &str) -> io::Result<String> {
        match &self.path {
            Some(p) => cauthd::tty::read_secret(p, prompt),
            None => cauthd::tty::read_secret_controlling(prompt),
        }
    }
}
