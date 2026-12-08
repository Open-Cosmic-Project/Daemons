//! `sudo`: cliente sin privilegios (NO es setuid) que habla con `cprivd`.
//!
//! Uso: `sudo [--] programa [argumentos...]`
//!
//! La ruta del socket está fija: si saliera del entorno, un usuario podría
//! apuntar a un servidor falso y quedarse con el PIN. Además el cliente
//! comprueba que quien atiende el socket sea root antes de enviar nada.

use cprivd::client::{connect_and_run, ClientError, TtyPrompter};
use std::path::Path;

const SOCKET: &str = "/run/cprivd.sock";

/// El sermón, una sola vez por usuario (como el sudo de siempre).
const LECTURE: &str = "\
Esto es sudo de CosmicOS. Te lo decimos una vez, y solo una:

    #1) Piensa antes de pulsar Enter: root no pregunta dos veces.
    #2) Todo queda en el registro de cprivd, con tu uid.
    #3) Lo volátil y las apps <bancario> siguen fuera de tu alcance, ni con sudo.
";

/// Muestra el sermón si es la primera vez y hay una terminal. Solo es cosmético:
/// cualquier fallo con el marcador se ignora.
fn lecture_once() {
    // SAFETY: isatty sobre un descriptor estándar.
    if unsafe { libc::isatty(2) } != 1 {
        return;
    }
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from).filter(|h| h.is_absolute()) else {
        return;
    };
    let dir = home.join(".var/sudo");
    let marker = dir.join("lectured");
    if marker.exists() {
        return;
    }
    eprintln!("{LECTURE}");
    let _ = std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&marker, b""));
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let had_dashdash = args.first().map(String::as_str) == Some("--");
    if had_dashdash {
        args.remove(0);
    }
    if args.is_empty() || (!had_dashdash && (args[0] == "-h" || args[0] == "--help")) {
        eprintln!("uso: sudo [--] programa [argumentos...]");
        std::process::exit(2);
    }
    // sudo no tiene opciones: algo como `sudo -i` se leería como un programa llamado "-i".
    if !had_dashdash && args[0].starts_with('-') {
        eprintln!("sudo: no hay opciones ({:?}); uso: sudo [--] programa [argumentos...]", args[0]);
        eprintln!("sudo: para una shell de root: sudo csh");
        std::process::exit(2);
    }
    lecture_once();
    let term = std::env::var("TERM").ok();
    let mut prompter = TtyPrompter::controlling();
    match connect_and_run(Path::new(SOCKET), 0, &args, term.as_deref(), [0, 1, 2], &mut prompter) {
        Ok(code) => std::process::exit(code),
        Err(ClientError::Denied(m)) | Err(ClientError::Aborted(m)) => {
            eprintln!("sudo: {m}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("sudo: {e}");
            std::process::exit(1);
        }
    }
}
