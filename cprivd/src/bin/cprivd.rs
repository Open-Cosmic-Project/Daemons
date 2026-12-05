//! Daemon `cprivd`: el broker de elevación de privilegios (sudo sin setuid).
//!
//! Lo arranca init como root, DESPUÉS de `cauthd`. Lee la política de
//! `/etc/sudo.d/sudo.conf` (debe ser de root y no escribible por otros),
//! pide a `cauthd` la clave pública de verificación y atiende
//! `/run/cprivd.sock`.
//!
//! `--dev`: para el QEMU sin política SELinux todavía (el dominio no se
//! aplica si SELinux no está activo). En producción, sin `--dev`, no se lanza
//! nada sin SELinux activo.

use cosmic_authtoken::Verifier;
use cprivd::launch::{prepare_cgroup_root, Launcher, LauncherConfig, SelinuxMode};
use cprivd::server::{bind, Server, ServerConfig};
use cprivd::{Broker, CauthdBackend, ExeResolver, SystemDirectory};
use std::path::Path;
use std::time::Duration;

const CONF: &str = "/etc/sudo.d/sudo.conf";
const SOCKET: &str = "/run/cprivd.sock";
const CAUTHD_SOCKET: &str = "/run/cauthd.sock";

fn run() -> Result<(), String> {
    let dev = std::env::args().skip(1).any(|a| a == "--dev");
    if unsafe { libc::geteuid() } != 0 {
        return Err("debe correr como root".into());
    }
    let conf = sudo_conf::load_checked(Path::new(CONF), 0).map_err(|e| format!("{CONF}: {e}"))?;

    // cauthd puede tardar un poco en tener su socket
    let backend = CauthdBackend::new(CAUTHD_SOCKET, 0);
    let mut public = None;
    for _ in 0..50 {
        match backend.public_key() {
            Ok(k) => {
                public = Some(k);
                break;
            }
            Err(e) => {
                log::info!("esperando a cauthd: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    let public = public.ok_or("cauthd no responde")?;
    let verifier = Verifier::new(&public).map_err(|e| e.to_string())?;

    let cg_root = LauncherConfig::default().cgroup_root;
    let cgroup_root = match cg_root {
        Some(root) => match prepare_cgroup_root(&root) {
            Ok(()) => Some(root),
            Err(e) if dev => {
                log::warn!("sin cgroups ({e}): los perfiles con límites no podrán lanzarse");
                None
            }
            Err(e) => return Err(format!("cgroups: {e}")),
        },
        None => None,
    };
    let launcher = Launcher::new(LauncherConfig {
        selinux: if dev { SelinuxMode::IfAvailable } else { SelinuxMode::Require },
        cgroup_root,
        ..Default::default()
    });

    let broker = Broker::new(conf, verifier, backend, SystemDirectory, ExeResolver::system());
    let server = Server::new(broker, launcher, ServerConfig::default());
    let listener = bind(Path::new(SOCKET), 0o666).map_err(|e| format!("{SOCKET}: {e}"))?;
    log::info!("cprivd listo{}", if dev { " (--dev)" } else { "" });
    server.serve(listener).map_err(|e| e.to_string())
}

fn main() {
    env_logger::init();
    if let Err(e) = run() {
        eprintln!("cprivd: {e}");
        std::process::exit(1);
    }
}
