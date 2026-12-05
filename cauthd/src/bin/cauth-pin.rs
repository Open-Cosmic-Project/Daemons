//! `cauth-pin`: cada usuario fija o cambia su propio PIN.
//!
//! Uso: `cauth-pin status | set | change`

use cauthd::client::{Client, ClientError};
use cauthd::tty::read_secret_controlling;
use cauthd::wire::ErrKind;

const USER_SOCK: &str = "/run/cauthd-user.sock";

fn ask(prompt: &str) -> Result<String, String> {
    read_secret_controlling(prompt).map_err(|e| format!("no se pudo leer de la terminal: {e}"))
}

fn ask_new() -> Result<String, String> {
    let a = ask("PIN nuevo: ")?;
    let b = ask("Repite el PIN: ")?;
    if a != b {
        return Err("los PIN no coinciden".into());
    }
    Ok(a)
}

fn explain(e: ClientError) -> String {
    match e {
        ClientError::Remote { kind: ErrKind::WrongPin, free_attempts, .. } => {
            format!("PIN actual incorrecto ({} intentos antes del bloqueo)", free_attempts.unwrap_or(0))
        }
        ClientError::Remote { kind: ErrKind::Locked, retry_after, .. } => {
            format!("PIN bloqueado; reintenta en {} s", retry_after.unwrap_or(0))
        }
        ClientError::Remote { kind: ErrKind::PinAlreadySet, .. } => {
            "ya tienes un PIN; usa «cauth-pin change»".into()
        }
        ClientError::Remote { kind: ErrKind::NoPin, .. } => "todavía no tienes PIN; usa «cauth-pin set»".into(),
        other => other.to_string(),
    }
}

fn run() -> Result<(), String> {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    let c = Client::new(USER_SOCK, 0);
    match cmd.as_str() {
        "status" => {
            let has = c.has_pin().map_err(explain)?;
            println!("{}", if has { "PIN configurado" } else { "sin PIN" });
            Ok(())
        }
        "set" => {
            let pin = ask_new()?;
            c.set_initial_pin(&pin).map_err(explain)?;
            println!("PIN configurado.");
            Ok(())
        }
        "change" => {
            let old = ask("PIN actual: ")?;
            let new = ask_new()?;
            c.change_pin(&old, &new).map_err(explain)?;
            println!("PIN cambiado.");
            Ok(())
        }
        _ => Err("uso: cauth-pin status | set | change".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("cauth-pin: {e}");
        std::process::exit(1);
    }
}
