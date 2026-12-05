//! Daemon `cauthd`: autenticación y emisión de tokens para `cprivd`.
//!
//! Lo arranca init como root. Estado y clave de firma en `/var/lib/cauthd`
//! (0700). Dos sockets: `/run/cauthd.sock` (0600, solo `cprivd`) y
//! `/run/cauthd-user.sock` (0666, cada usuario gestiona su propio PIN).

use cauthd::keys::load_or_create_seed;
use cauthd::server::{bind_socket, Role, Server, ServerConfig};
use cauthd::{NoBiometric, PinParams};
use std::path::Path;

const STATE_DIR: &str = "/var/lib/cauthd";
const BROKER_SOCK: &str = "/run/cauthd.sock";
const USER_SOCK: &str = "/run/cauthd-user.sock";

fn run() -> Result<(), String> {
    let uid = unsafe { libc::geteuid() };
    let seed = load_or_create_seed(Path::new(STATE_DIR), uid).map_err(|e| e.to_string())?;
    // Biometría: sin backend hasta que haya dispositivos compatibles.
    let server = Server::new(STATE_DIR, seed, PinParams::default(), |_| NoBiometric, ServerConfig::default())
        .map_err(|e| e.to_string())?;
    let broker = bind_socket(Path::new(BROKER_SOCK), 0o600).map_err(|e| format!("{BROKER_SOCK}: {e}"))?;
    let users = bind_socket(Path::new(USER_SOCK), 0o666).map_err(|e| format!("{USER_SOCK}: {e}"))?;
    log::info!("cauthd listo (uid {uid})");
    let s2 = server.clone();
    std::thread::Builder::new()
        .name("cauthd-users".into())
        .spawn(move || {
            let _ = s2.serve(users, Role::User);
        })
        .map_err(|e| e.to_string())?;
    server.serve(broker, Role::Broker).map_err(|e| e.to_string())
}

fn main() {
    env_logger::init();
    if let Err(e) = run() {
        eprintln!("cauthd: {e}");
        std::process::exit(1);
    }
}
