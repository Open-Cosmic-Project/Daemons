//! Lanzador: toma un `LaunchSpec` aprobado y ejecuta el programa confinado.
//!
//! Todo lo que necesita memoria dinámica (expandir comodines, abrir el
//! ejecutable, construir `argv`/`envp`, convertir rutas a `CString`) se hace en
//! el padre ANTES de `fork`. El hijo solo hace llamadas al sistema
//! (`pre_exec`), porque tras un `fork` en un proceso con hilos no es seguro
//! reservar memoria.
//!
//! Orden en el hijo (cada paso falla cerrado):
//!  1. entrar al cgroup (límites de memoria y procesos)
//!  2. vaciar grupos suplementarios
//!  3. mount namespace privado
//!  4. tapar rutas (`hide`) con tmpfs vacío de solo lectura
//!  5. quitar capabilities del conjunto límite y vaciar ambient/inheritable
//!  6. `no_new_privs`
//!  7. dominio SELinux para el próximo `exec` (antes de Landlock, que podría
//!     impedir escribir en /proc)
//!  8. Landlock (listas blancas de rutas + scope)
//!  9. marcar todo fd >= 3 como cierre-en-exec
//! 10. `execveat` sobre el descriptor ya abierto (scripts `#!`: `execve` por
//!     la ruta real, porque `execveat` sobre un fd con cierre-en-exec no puede
//!     abrir el intérprete)
//!
//! Con `no_new_privs` la transición SELinux del paso 7 necesita que la
//! política conceda `nnp_transition` a `cprivd_t` hacia los dominios de los
//! perfiles. Va en la política (fase SELinux), no aquí.
//!
//! Por defecto el programa arranca como uid 0 (para eso existe sudo); lo que
//! lo limita es el perfil.

use crate::broker::LaunchSpec;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use sudo_conf::{Profile, MANDATORY_DROPS};

// ------------------------------------------------------------------ errores

#[derive(Debug)]
pub enum LaunchError {
    /// El perfil o la solicitud no se pueden convertir en un plan seguro.
    Plan(String),
    Io(io::Error),
    /// Falló un paso en el hijo, antes del `exec`.
    Child { step: &'static str, errno: i32 },
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LaunchError::Plan(m) => write!(f, "plan no válido: {m}"),
            LaunchError::Io(e) => write!(f, "E/S: {e}"),
            LaunchError::Child { step, errno } => {
                write!(f, "falló el paso «{step}»: {}", io::Error::from_raw_os_error(*errno))
            }
        }
    }
}
impl std::error::Error for LaunchError {}

impl From<io::Error> for LaunchError {
    fn from(e: io::Error) -> Self {
        LaunchError::Io(e)
    }
}

const STEPS: [&str; 11] = [
    "?", "cgroup", "grupos", "mount-ns", "hide", "caps", "no-new-privs", "selinux", "landlock",
    "cierre-fds", "exec",
];
const S_CGROUP: i32 = 1;
const S_GROUPS: i32 = 2;
const S_MOUNTNS: i32 = 3;
const S_HIDE: i32 = 4;
const S_CAPS: i32 = 5;
const S_NNP: i32 = 6;
const S_SELINUX: i32 = 7;
const S_LANDLOCK: i32 = 8;
const S_CLOEXEC: i32 = 9;
const S_EXEC: i32 = 10;
const STEP_BASE: i32 = 10_000;

fn step_err(step: i32) -> io::Error {
    let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
    io::Error::from_raw_os_error(step * STEP_BASE + e)
}

fn decode_child_error(e: io::Error) -> LaunchError {
    match e.raw_os_error() {
        Some(raw) if raw >= STEP_BASE => {
            let step = (raw / STEP_BASE) as usize;
            LaunchError::Child { step: STEPS.get(step).copied().unwrap_or("?"), errno: raw % STEP_BASE }
        }
        _ => LaunchError::Io(e),
    }
}

// ------------------------------------------------------- partes puras (plan)

/// Expande los comodines `*` (componente completo) de `hide` con lo que existe
/// ahora mismo. Las rutas inexistentes se omiten (no hay nada que tapar).
/// Una ruta con enlaces simbólicos o `..` se rechaza: `mount` seguiría el
/// enlace y taparía otra cosa. Resultado sin duplicados, padres antes que hijos.
pub fn expand_hide(patterns: &[String]) -> Result<Vec<PathBuf>, LaunchError> {
    const MAX: usize = 4096;
    let mut out: BTreeSet<PathBuf> = BTreeSet::new();
    for pat in patterns {
        let mut cur: Vec<PathBuf> = vec![PathBuf::from("/")];
        for comp in pat.split('/').filter(|c| !c.is_empty()) {
            let mut next = Vec::new();
            for base in &cur {
                if comp == "*" {
                    let rd = match std::fs::read_dir(base) {
                        Ok(rd) => rd,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => continue,
                        Err(e) => return Err(e.into()),
                    };
                    for ent in rd {
                        next.push(ent?.path());
                        if next.len() > MAX {
                            return Err(LaunchError::Plan("hide: demasiadas coincidencias".into()));
                        }
                    }
                } else {
                    next.push(base.join(comp));
                }
            }
            cur = next;
        }
        for p in cur {
            match std::fs::symlink_metadata(&p) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => continue,
                Err(e) => return Err(e.into()),
            }
            match std::fs::canonicalize(&p) {
                Ok(real) if real == p => {
                    out.insert(p);
                }
                _ => {
                    return Err(LaunchError::Plan(format!(
                        "hide: {} contiene un enlace simbólico",
                        p.display()
                    )));
                }
            }
        }
        if out.len() > MAX {
            return Err(LaunchError::Plan("hide: demasiadas rutas".into()));
        }
    }
    let mut v: Vec<PathBuf> = out.into_iter().collect();
    v.sort_by_key(|p| p.components().count());
    Ok(v)
}

const CAPS: &[(&str, u32)] = &[
    ("CHOWN", 0), ("DAC_OVERRIDE", 1), ("DAC_READ_SEARCH", 2), ("FOWNER", 3), ("FSETID", 4),
    ("KILL", 5), ("SETGID", 6), ("SETUID", 7), ("SETPCAP", 8), ("LINUX_IMMUTABLE", 9),
    ("NET_BIND_SERVICE", 10), ("NET_BROADCAST", 11), ("NET_ADMIN", 12), ("NET_RAW", 13),
    ("IPC_LOCK", 14), ("IPC_OWNER", 15), ("SYS_MODULE", 16), ("SYS_RAWIO", 17),
    ("SYS_CHROOT", 18), ("SYS_PTRACE", 19), ("SYS_PACCT", 20), ("SYS_ADMIN", 21),
    ("SYS_BOOT", 22), ("SYS_NICE", 23), ("SYS_RESOURCE", 24), ("SYS_TIME", 25),
    ("SYS_TTY_CONFIG", 26), ("MKNOD", 27), ("LEASE", 28), ("AUDIT_WRITE", 29),
    ("AUDIT_CONTROL", 30), ("SETFCAP", 31), ("MAC_OVERRIDE", 32), ("MAC_ADMIN", 33),
    ("SYSLOG", 34), ("WAKE_ALARM", 35), ("BLOCK_SUSPEND", 36), ("AUDIT_READ", 37),
    ("PERFMON", 38), ("BPF", 39), ("CHECKPOINT_RESTORE", 40),
];
const CAP_SETPCAP: u32 = 8;

pub fn cap_number(name: &str) -> Option<u32> {
    CAPS.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// Números de capability a quitar. `SETPCAP` va la última: sin ella no se
/// puede seguir quitando del conjunto límite.
pub fn caps_to_drop(p: &Profile) -> Result<Vec<u32>, LaunchError> {
    for m in MANDATORY_DROPS {
        if !p.caps_drop.contains(*m) {
            return Err(LaunchError::Plan(format!("el perfil no quita {m}")));
        }
    }
    let mut v = Vec::new();
    for name in &p.caps_drop {
        v.push(cap_number(name).ok_or_else(|| LaunchError::Plan(format!("capability desconocida {name}")))?);
    }
    v.sort_by_key(|n| (*n == CAP_SETPCAP, *n));
    Ok(v)
}

// Landlock
const LL_EXECUTE: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_REMOVE_DIR: u64 = 1 << 4;
const LL_REMOVE_FILE: u64 = 1 << 5;
const LL_MAKE_CHAR: u64 = 1 << 6;
const LL_MAKE_DIR: u64 = 1 << 7;
const LL_MAKE_REG: u64 = 1 << 8;
const LL_MAKE_SOCK: u64 = 1 << 9;
const LL_MAKE_FIFO: u64 = 1 << 10;
const LL_MAKE_BLOCK: u64 = 1 << 11;
const LL_MAKE_SYM: u64 = 1 << 12;
const LL_REFER: u64 = 1 << 13; // ABI 2
const LL_TRUNCATE: u64 = 1 << 14; // ABI 3
const LL_SCOPE_ABSTRACT_UNIX: u64 = 1 << 0; // ABI 6
const LL_SCOPE_SIGNAL: u64 = 1 << 1; // ABI 6

const LL_READ: u64 = LL_EXECUTE | LL_READ_FILE | LL_READ_DIR;
const LL_FILE_ONLY: u64 = LL_EXECUTE | LL_WRITE_FILE | LL_READ_FILE | LL_TRUNCATE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlPlan {
    pub handled_fs: u64,
    pub scoped: u64,
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub read_access: u64,
    pub write_access: u64,
}

/// Versión de Landlock del kernel (0 = no disponible).
pub fn landlock_abi() -> u32 {
    let r = unsafe { libc::syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) };
    if r < 0 { 0 } else { r as u32 }
}

/// Qué pedirle a Landlock según el perfil y la versión del kernel. `None` =
/// el perfil no pide nada de Landlock. Si lo pide y el kernel no puede darlo,
/// es un error (nunca se lanza con menos confinamiento del configurado).
/// `IOCTL_DEV` no se maneja: de los dispositivos se encarga SELinux.
pub fn landlock_plan(p: &Profile, abi: u32) -> Result<Option<LlPlan>, LaunchError> {
    if p.fs_read.is_none() && p.fs_write.is_none() && !p.scope {
        return Ok(None);
    }
    if abi == 0 {
        return Err(LaunchError::Plan("el perfil usa Landlock y el kernel no lo ofrece".into()));
    }
    let mut write_access = LL_WRITE_FILE
        | LL_REMOVE_DIR | LL_REMOVE_FILE | LL_MAKE_CHAR | LL_MAKE_DIR | LL_MAKE_REG
        | LL_MAKE_SOCK | LL_MAKE_FIFO | LL_MAKE_BLOCK | LL_MAKE_SYM;
    if abi >= 2 {
        write_access |= LL_REFER;
    }
    if abi >= 3 {
        write_access |= LL_TRUNCATE;
    }
    let mut handled = 0;
    if p.fs_read.is_some() {
        handled |= LL_READ;
    }
    if p.fs_write.is_some() {
        handled |= write_access;
    }
    let mut scoped = 0;
    if p.scope {
        if abi < 6 {
            return Err(LaunchError::Plan("el perfil pide scope y el kernel no lo ofrece (Landlock < 6)".into()));
        }
        scoped = LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL;
    }
    Ok(Some(LlPlan {
        handled_fs: handled,
        scoped,
        read_paths: p.fs_read.clone().unwrap_or_default(),
        write_paths: p.fs_write.clone().unwrap_or_default(),
        read_access: LL_READ,
        write_access,
    }))
}

/// Archivos de cgroup v2 y valor a escribir.
pub fn cgroup_limits(p: &Profile) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    if let Some(m) = p.mem_max {
        v.push(("memory.max", m.to_string()));
        v.push(("memory.swap.max", "0".to_string())); // sin swap, el límite no se esquiva
    }
    if let Some(n) = p.pids_max {
        v.push(("pids.max", n.to_string()));
    }
    v
}

/// Contexto para `/proc/self/attr/exec`.
pub fn selinux_context(domain: &str) -> Result<String, LaunchError> {
    let ok = domain.len() >= 3
        && domain.len() <= 64
        && domain.ends_with("_t")
        && domain.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
    if !ok {
        return Err(LaunchError::Plan(format!("dominio SELinux no válido: {domain:?}")));
    }
    Ok(format!("system_u:system_r:{domain}:s0"))
}

// ------------------------------------------------------------------- cgroup

#[derive(Debug)]
pub struct Cgroup {
    dir: PathBuf,
}

impl Cgroup {
    pub fn create(root: &Path, name: &str, limits: &[(&str, String)]) -> io::Result<Cgroup> {
        if name.is_empty() || name.contains('/') || name.starts_with('.') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "nombre de cgroup no válido"));
        }
        let dir = root.join(name);
        std::fs::create_dir(&dir)?;
        let cg = Cgroup { dir };
        for (file, val) in limits {
            if let Err(e) = std::fs::write(cg.dir.join(file), val) {
                cg.remove();
                return Err(e);
            }
        }
        Ok(cg)
    }
    pub fn procs_file(&self) -> PathBuf {
        self.dir.join("cgroup.procs")
    }
    /// Solo funciona cuando el cgroup ya no tiene procesos.
    pub fn remove(&self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Deja lista la raíz de cgroups de cprivd (cgroup v2): delega `memory` y
/// `pids` desde la raíz del sistema y crea el directorio. Lo llama `cprivd`
/// al arrancar, como root. Sin cgroup v2 montado devuelve error.
pub fn prepare_cgroup_root(root: &Path) -> io::Result<()> {
    let parent = root
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "raíz de cgroup sin directorio padre"))?;
    if !parent.join("cgroup.controllers").exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no hay cgroup v2 montado"));
    }
    std::fs::write(parent.join("cgroup.subtree_control"), "+memory +pids")?;
    match std::fs::create_dir(root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    std::fs::write(root.join("cgroup.subtree_control"), "+memory +pids")
}

// --------------------------------------------------------------- el lanzador

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelinuxMode {
    /// Producción: sin SELinux activo no se lanza nada.
    Require,
    /// Desarrollo (kernel sin política aún): se lanza sin dominio.
    IfAvailable,
}

#[derive(Debug, Clone)]
pub struct LauncherConfig {
    pub selinux: SelinuxMode,
    pub selinux_fs: PathBuf,
    /// Raíz de cgroups de cprivd (v2, con `memory` y `pids` delegados).
    /// `None` = sin cgroup; solo vale si ningún perfil pide límites.
    pub cgroup_root: Option<PathBuf>,
}

impl Default for LauncherConfig {
    fn default() -> Self {
        LauncherConfig {
            selinux: SelinuxMode::Require,
            selinux_fs: PathBuf::from("/sys/fs/selinux"),
            cgroup_root: Some(PathBuf::from("/sys/fs/cgroup/cprivd")),
        }
    }
}

pub struct Launcher {
    cfg: LauncherConfig,
    counter: AtomicU64,
}

pub struct Launched {
    pub child: Child,
    cgroup: Option<Cgroup>,
}

impl Launched {
    pub fn wait(mut self) -> io::Result<ExitStatus> {
        let st = self.child.wait();
        if let Some(cg) = &self.cgroup {
            cg.remove();
        }
        st
    }
}

struct Prepared {
    exe_fd: OwnedFd,
    script: bool,
    exe_path: CString,
    _argv: Vec<CString>, // dueños de la memoria a la que apuntan los punteros
    argv_p: Vec<*const libc::c_char>,
    _envp: Vec<CString>,
    envp_p: Vec<*const libc::c_char>,
    cg_procs: Option<CString>,
    hide: Vec<(CString, bool)>,
    caps: Vec<u32>,
    selinux: Option<CString>,
    ll: Option<LlPrepared>,
}

struct LlPrepared {
    plan: LlPlan,
    abi: u32,
    read: Vec<CString>,
    write: Vec<CString>,
}

// Los punteros apuntan al montón de los CString del propio `Prepared`.
unsafe impl Send for Prepared {}
unsafe impl Sync for Prepared {}

fn cstr(s: &[u8], what: &str) -> Result<CString, LaunchError> {
    CString::new(s).map_err(|_| LaunchError::Plan(format!("{what} contiene un byte nulo")))
}

fn ptr_array(v: &[CString]) -> Vec<*const libc::c_char> {
    let mut p: Vec<*const libc::c_char> = v.iter().map(|c| c.as_ptr()).collect();
    p.push(std::ptr::null());
    p
}

impl Launcher {
    pub fn new(cfg: LauncherConfig) -> Launcher {
        Launcher { cfg, counter: AtomicU64::new(0) }
    }

    fn selinux_active(&self) -> bool {
        self.cfg.selinux_fs.join("enforce").exists()
    }

    pub fn spawn(&self, spec: &LaunchSpec, stdio: [Stdio; 3]) -> Result<Launched, LaunchError> {
        let p = &spec.profile;
        let [i, o, e] = stdio;

        // --- todo lo que reserva memoria, antes del fork
        let file = std::fs::File::open(&spec.exe)?;
        let mut magic = [0u8; 2];
        let n = file.read_at(&mut magic, 0)?;
        let script = n == 2 && &magic == b"#!";
        let exe_fd: OwnedFd = file.into();

        let argv: Vec<CString> =
            spec.argv.iter().map(|a| cstr(a.as_bytes(), "argv")).collect::<Result<_, _>>()?;
        if argv.is_empty() {
            return Err(LaunchError::Plan("argv vacío".into()));
        }
        let envp: Vec<CString> = spec
            .env
            .iter()
            .map(|(k, v)| {
                if k.is_empty() || k.contains('=') {
                    return Err(LaunchError::Plan(format!("variable de entorno no válida: {k:?}")));
                }
                cstr(format!("{k}={v}").as_bytes(), "entorno")
            })
            .collect::<Result<_, _>>()?;

        let caps = caps_to_drop(p)?;
        let hide: Vec<(CString, bool)> = expand_hide(&p.hide)?
            .into_iter()
            .map(|path| {
                let is_dir = std::fs::symlink_metadata(&path).map(|m| m.is_dir()).unwrap_or(true);
                Ok((cstr(path.as_os_str().as_bytes(), "hide")?, is_dir))
            })
            .collect::<Result<_, LaunchError>>()?;

        let selinux = if self.selinux_active() {
            Some(cstr(selinux_context(&p.domain)?.as_bytes(), "contexto")?)
        } else if self.cfg.selinux == SelinuxMode::Require {
            return Err(LaunchError::Plan("SELinux no está activo y la configuración lo exige".into()));
        } else {
            None
        };

        let abi = landlock_abi();
        let ll = match landlock_plan(p, abi)? {
            None => None,
            Some(plan) => {
                let conv = |v: &[String]| -> Result<Vec<CString>, LaunchError> {
                    v.iter().map(|s| cstr(s.as_bytes(), "ruta Landlock")).collect()
                };
                Some(LlPrepared { read: conv(&plan.read_paths)?, write: conv(&plan.write_paths)?, plan, abi })
            }
        };

        let limits = cgroup_limits(p);
        let cgroup = match (&self.cfg.cgroup_root, limits.is_empty()) {
            (_, true) => None,
            (None, false) => {
                return Err(LaunchError::Plan("el perfil pide límites y no hay raíz de cgroup".into()));
            }
            (Some(root), false) => {
                let n = self.counter.fetch_add(1, Ordering::Relaxed);
                let name = format!("run-{}-{}", std::process::id(), n);
                Some(Cgroup::create(root, &name, &limits)?)
            }
        };
        let cg_procs = match &cgroup {
            Some(cg) => Some(cstr(cg.procs_file().as_os_str().as_bytes(), "cgroup")?),
            None => None,
        };

        let argv_p = ptr_array(&argv);
        let envp_p = ptr_array(&envp);
        let exe_path = cstr(spec.exe.as_os_str().as_bytes(), "exe")?;
        let prep = Prepared {
            exe_fd, script, exe_path, _argv: argv, argv_p, _envp: envp, envp_p, cg_procs, hide, caps, selinux, ll,
        };

        let mut cmd = Command::new(&spec.exe);
        cmd.stdin(i).stdout(o).stderr(e).current_dir("/");
        unsafe {
            cmd.pre_exec(move || prep.run());
        }
        match cmd.spawn() {
            Ok(child) => Ok(Launched { child, cgroup }),
            Err(e) => {
                if let Some(cg) = &cgroup {
                    cg.remove();
                }
                Err(decode_child_error(e))
            }
        }
    }
}

// ---------------------------------------------------------------- en el hijo

impl Prepared {
    /// Corre en el hijo, tras `fork` y antes de `exec`: solo llamadas al
    /// sistema, sin reservar memoria.
    fn run(&self) -> io::Result<()> {
        unsafe {
            if let Some(procs) = &self.cg_procs {
                let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(step_err(S_CGROUP));
                }
                let w = libc::write(fd, b"0\n".as_ptr().cast(), 2);
                libc::close(fd);
                if w != 2 {
                    return Err(step_err(S_CGROUP));
                }
            }
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(step_err(S_GROUPS));
            }
            if !self.hide.is_empty() {
                if libc::unshare(libc::CLONE_NEWNS) != 0 {
                    return Err(step_err(S_MOUNTNS));
                }
                if libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(step_err(S_MOUNTNS));
                }
                for (path, is_dir) in &self.hide {
                    let r = if *is_dir {
                        libc::mount(
                            c"tmpfs".as_ptr(),
                            path.as_ptr(),
                            c"tmpfs".as_ptr(),
                            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
                            c"size=4k,nr_inodes=2,mode=0555".as_ptr().cast(),
                        )
                    } else {
                        libc::mount(
                            c"/dev/null".as_ptr(),
                            path.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        )
                    };
                    // un padre ya tapado hace desaparecer a sus hijos: no es un fallo
                    if r != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
                        return Err(step_err(S_HIDE));
                    }
                }
            }
            self.drop_caps()?;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(step_err(S_NNP));
            }
            if let Some(ctx) = &self.selinux {
                let fd = libc::open(c"/proc/self/attr/exec".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(step_err(S_SELINUX));
                }
                let b = ctx.as_bytes();
                let w = libc::write(fd, b.as_ptr().cast(), b.len());
                libc::close(fd);
                if w != b.len() as isize {
                    return Err(step_err(S_SELINUX));
                }
            }
            if let Some(ll) = &self.ll {
                ll.apply()?;
            }
            // 4 = CLOSE_RANGE_CLOEXEC
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(step_err(S_CLOEXEC));
            }
            if self.script {
                libc::execve(self.exe_path.as_ptr(), self.argv_p.as_ptr(), self.envp_p.as_ptr());
            } else {
                libc::syscall(
                    libc::SYS_execveat,
                    self.exe_fd.as_raw_fd(),
                    c"".as_ptr(),
                    self.argv_p.as_ptr(),
                    self.envp_p.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
            }
            Err(step_err(S_EXEC))
        }
    }

    unsafe fn drop_caps(&self) -> io::Result<()> {
        unsafe {
            for &c in &self.caps {
                if libc::prctl(libc::PR_CAPBSET_DROP, c as libc::c_ulong, 0, 0, 0) != 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(step_err(S_CAPS));
                }
                // se comprueba: 0 = ya no está (EINVAL = el kernel no conoce esa capability)
                if libc::prctl(libc::PR_CAPBSET_READ, c as libc::c_ulong, 0, 0, 0) == 1 {
                    *libc::__errno_location() = libc::EPERM;
                    return Err(step_err(S_CAPS));
                }
            }
            // ambient fuera
            if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0) != 0 {
                return Err(step_err(S_CAPS));
            }
            // inheritable a cero (si no, un exec podría devolver capabilities)
            #[repr(C)]
            struct Hdr {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct Data {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let mut hdr = Hdr { version: 0x2008_0522, pid: 0 };
            let mut data = [Data { effective: 0, permitted: 0, inheritable: 0 }; 2];
            if libc::syscall(libc::SYS_capget, &mut hdr as *mut Hdr, data.as_mut_ptr()) != 0 {
                return Err(step_err(S_CAPS));
            }
            data[0].inheritable = 0;
            data[1].inheritable = 0;
            hdr.pid = 0;
            if libc::syscall(libc::SYS_capset, &mut hdr as *mut Hdr, data.as_ptr()) != 0 {
                return Err(step_err(S_CAPS));
            }
            Ok(())
        }
    }
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

impl LlPrepared {
    unsafe fn apply(&self) -> io::Result<()> {
        unsafe {
            let attr = RulesetAttr { handled_access_fs: self.plan.handled_fs, handled_access_net: 0, scoped: self.plan.scoped };
            let size = if self.abi >= 6 { 24usize } else if self.abi >= 4 { 16 } else { 8 };
            let rs = libc::syscall(444, &attr as *const RulesetAttr, size, 0u32);
            if rs < 0 {
                return Err(step_err(S_LANDLOCK));
            }
            let rs = rs as i32;
            let lists: [(&Vec<CString>, u64); 2] =
                [(&self.read, self.plan.read_access), (&self.write, self.plan.write_access)];
            for (paths, access) in lists {
                for path in paths {
                    let fd = libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                    if fd < 0 {
                        // lista BLANCA: lo que no existe simplemente no se concede
                        if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                            continue;
                        }
                        libc::close(rs);
                        return Err(step_err(S_LANDLOCK));
                    }
                    let mut st: libc::stat = std::mem::zeroed();
                    let mut allowed = access;
                    if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        allowed &= LL_FILE_ONLY;
                    }
                    let rule = PathBeneath { allowed_access: allowed & self.plan.handled_fs, parent_fd: fd };
                    let r = libc::syscall(445, rs, 1u32, &rule as *const PathBeneath, 0u32);
                    libc::close(fd);
                    if r != 0 {
                        libc::close(rs);
                        return Err(step_err(S_LANDLOCK));
                    }
                }
            }
            let r = libc::syscall(446, rs, 0u32);
            libc::close(rs);
            if r != 0 {
                return Err(step_err(S_LANDLOCK));
            }
            Ok(())
        }
    }
}
