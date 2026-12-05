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

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!("uso: sudo [--] programa [argumentos...]");
        std::process::exit(2);
    }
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
