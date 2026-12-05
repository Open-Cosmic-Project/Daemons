//! Un solo test en su propio proceso: redirige el fd 0 a una terminal de
//! prueba. Se omite si el proceso tiene terminal de control (entonces
//! `/dev/tty` abre y leería la terminal real de quien corre las pruebas).

use cauthd::tty::read_secret_controlling;

#[test]
fn without_a_controlling_tty_it_falls_back_to_stdin_if_that_is_a_terminal() {
    if std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok() {
        eprintln!("(omitida: el proceso tiene terminal de control)");
        return;
    }
    // sin terminal en stdin: se rechaza, no se lee de otro sitio
    let null = std::fs::File::open("/dev/null").unwrap();
    use std::os::fd::AsRawFd;
    assert!(read_secret_controlling("PIN: ").is_err() || unsafe { libc::isatty(0) } == 1);
    let _ = null.as_raw_fd();

    let (mut master, mut slave) = (0, 0);
    assert_eq!(unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) }, 0);
    let saved = unsafe { libc::dup(0) };
    assert!(unsafe { libc::dup2(slave, 0) } == 0);

    let h = std::thread::spawn(|| read_secret_controlling("PIN: "));
    let echo_on = || {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(slave, &mut t) }, 0);
        t.c_lflag & libc::ECHO != 0
    };
    let t = std::time::Instant::now();
    while echo_on() && t.elapsed().as_secs() < 5 {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!echo_on(), "durante la lectura el eco debe estar apagado");
    let pin = b"482913\n";
    unsafe { libc::write(master, pin.as_ptr().cast(), pin.len()) };
    assert_eq!(h.join().unwrap().unwrap(), "482913");

    unsafe {
        libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        let mut buf = [0u8; 128];
        let r = libc::read(master, buf.as_mut_ptr().cast(), buf.len());
        let shown = String::from_utf8_lossy(&buf[..r.max(0) as usize]).to_string();
        assert!(!shown.contains("482913"), "el PIN se mostró: {shown:?}");
        libc::dup2(saved, 0);
    }
    // con stdin devuelto a algo que no es terminal, vuelve a rechazarse
    if unsafe { libc::isatty(0) } == 0 {
        assert!(read_secret_controlling("PIN: ").is_err());
    }
}
