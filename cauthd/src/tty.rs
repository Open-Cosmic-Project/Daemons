//! Lectura de secretos en una terminal, sin eco.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

/// Muestra `prompt` y lee una línea sin mostrarla. Siempre restaura la
/// terminal. Si `path` no es una terminal, falla (nunca se lee un secreto "a
/// la vista").
pub fn read_secret(path: &Path, prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open(path)?;
    let fd = tty.as_raw_fd();
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut quiet = old;
    quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        tty.write_all(prompt.as_bytes())?;
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            if tty.read(&mut b)? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "terminal cerrada"));
            }
            if b[0] == b'\n' || b[0] == b'\r' {
                break;
            }
            line.push(b[0]);
            if line.len() > 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "entrada demasiado larga"));
            }
        }
        String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "no es UTF-8"))
    })();
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
    let _ = tty.write_all(b"\n");
    result
}

/// Como `read_secret` sobre `/dev/tty`; si el proceso no tiene terminal de
/// control (p. ej. una consola que `init` abrió sin `setsid`) pero su stdin SÍ
/// es una terminal, usa esa. Si stdin no es una terminal, falla: nunca se lee
/// un secreto de un archivo ni de una tubería.
pub fn read_secret_controlling(prompt: &str) -> io::Result<String> {
    match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(_) => read_secret(Path::new("/dev/tty"), prompt),
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::ENOENT))
                && unsafe { libc::isatty(0) } == 1 =>
        {
            read_secret(Path::new("/proc/self/fd/0"), prompt)
        }
        Err(e) => Err(e),
    }
}
