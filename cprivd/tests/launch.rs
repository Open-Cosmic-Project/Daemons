//! Pruebas del lanzador. Las que crean namespaces o montan necesitan root
//! (cprivd corre como root en producción); como usuario normal se omiten con
//! un aviso. Para correrlas todas: `sudo -E env "PATH=$PATH" cargo test -p cprivd --test launch`.

use cosmic_authtoken::Method;
use cprivd::launch::*;
use cprivd::LaunchSpec;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
use sudo_conf::{Profile, MANDATORY_DROPS};

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

macro_rules! need_root {
    () => {
        if !is_root() {
            eprintln!("(omitida: requiere root)");
            return;
        }
    };
}

fn profile() -> Profile {
    Profile {
        name: "t".into(),
        domain: "sudo_t".into(),
        caps_drop: MANDATORY_DROPS.iter().map(|s| s.to_string()).collect(),
        hide: vec![],
        fs_read: None,
        fs_write: None,
        scope: false,
        mem_max: None,
        pids_max: None,
    }
}

fn cfg() -> LauncherConfig {
    LauncherConfig { selinux: SelinuxMode::IfAvailable, cgroup_root: None, ..Default::default() }
}

fn spec(p: Profile, exe: &str, argv: &[&str], env: &[(&str, &str)]) -> LaunchSpec {
    LaunchSpec {
        exe: PathBuf::from(exe),
        argv: argv.iter().map(|s| s.to_string()).collect(),
        env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        profile: p,
        requested_by_uid: 1000,
        requested_by_user: "ange".into(),
        rule_index: 0,
        auth_method: Method::Pin,
    }
}

/// Lanza, espera y devuelve (código, stdout).
fn run(s: &LaunchSpec) -> Result<(i32, String), LaunchError> {
    let l = Launcher::new(cfg());
    let mut launched = l.spawn(s, [Stdio::null(), Stdio::piped(), Stdio::null()])?;
    let mut out = String::new();
    launched.child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    let st = launched.wait().unwrap();
    Ok((st.code().unwrap_or(-1), out))
}

fn sh(p: Profile, script: &str) -> Result<(i32, String), LaunchError> {
    run(&spec(p, "/bin/sh", &["sh", "-c", script], &[("PATH", "/usr/bin:/bin")]))
}

// ---------------------------------------------------------------- puras

#[test]
fn every_known_cap_has_a_number_and_numbers_are_unique() {
    let names = "AUDIT_CONTROL AUDIT_READ AUDIT_WRITE BLOCK_SUSPEND BPF CHECKPOINT_RESTORE CHOWN \
        DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID IPC_LOCK IPC_OWNER KILL LEASE LINUX_IMMUTABLE \
        MAC_ADMIN MAC_OVERRIDE MKNOD NET_ADMIN NET_BIND_SERVICE NET_BROADCAST NET_RAW PERFMON \
        SETFCAP SETGID SETPCAP SETUID SYSLOG SYS_ADMIN SYS_BOOT SYS_CHROOT SYS_MODULE SYS_NICE \
        SYS_PACCT SYS_PTRACE SYS_RAWIO SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG WAKE_ALARM";
    let mut seen = BTreeSet::new();
    for n in names.split_whitespace() {
        let v = cap_number(n).unwrap_or_else(|| panic!("falta {n}"));
        assert!(seen.insert(v), "número repetido {v}");
    }
    assert_eq!(seen.len(), names.split_whitespace().count());
    assert_eq!(cap_number("SYS_ADMIN"), Some(21));
    assert_eq!(cap_number("MAC_ADMIN"), Some(33));
    assert_eq!(cap_number("NOPE"), None);
}

#[test]
fn caps_to_drop_puts_setpcap_last_and_requires_the_mandatory_set() {
    let mut p = profile();
    p.caps_drop.insert("SETPCAP".into());
    p.caps_drop.insert("CHOWN".into());
    let v = caps_to_drop(&p).unwrap();
    assert_eq!(*v.last().unwrap(), 8);
    assert_eq!(v.len(), MANDATORY_DROPS.len() + 2);

    for m in MANDATORY_DROPS {
        let mut q = profile();
        q.caps_drop.remove(*m);
        assert!(matches!(caps_to_drop(&q), Err(LaunchError::Plan(_))), "sin {m}");
    }
    let mut q = profile();
    q.caps_drop.insert("INVENTADA".into());
    assert!(matches!(caps_to_drop(&q), Err(LaunchError::Plan(_))));
}

#[test]
fn landlock_plan_follows_the_profile_and_the_kernel() {
    let mut p = profile();
    assert_eq!(landlock_plan(&p, 0).unwrap(), None, "sin pedir nada, no hace falta Landlock");

    p.fs_write = Some(vec!["/data".into()]);
    assert!(matches!(landlock_plan(&p, 0), Err(LaunchError::Plan(_))), "pide y no hay: error");
    let v1 = landlock_plan(&p, 1).unwrap().unwrap();
    let v3 = landlock_plan(&p, 3).unwrap().unwrap();
    assert_eq!(v1.handled_fs & (1 << 13), 0, "REFER no existe en la ABI 1");
    assert_ne!(v3.handled_fs & (1 << 13), 0);
    assert_ne!(v3.handled_fs & (1 << 14), 0, "TRUNCATE desde la ABI 3");
    assert_eq!(v3.handled_fs & (1 << 15), 0, "IOCTL_DEV no se maneja");
    assert_eq!(v1.handled_fs & 0b1100, 0, "solo escritura: no se maneja la lectura");
    assert_eq!(v1.scoped, 0);

    p.fs_read = Some(vec!["/usr".into()]);
    let both = landlock_plan(&p, 3).unwrap().unwrap();
    assert_eq!(both.handled_fs & 0b1101, 0b1101, "EXECUTE, READ_FILE y READ_DIR");

    p.scope = true;
    assert!(matches!(landlock_plan(&p, 5), Err(LaunchError::Plan(_))), "scope exige ABI 6");
    assert_eq!(landlock_plan(&p, 6).unwrap().unwrap().scoped, 0b11);

    let only_scope = Profile { scope: true, ..profile() };
    let sc = landlock_plan(&only_scope, 6).unwrap().unwrap();
    assert_eq!(sc.handled_fs, 0);
}

#[test]
fn cgroup_limits_and_selinux_context() {
    assert!(cgroup_limits(&profile()).is_empty());
    let p = Profile { mem_max: Some(1 << 30), pids_max: Some(64), ..profile() };
    assert_eq!(
        cgroup_limits(&p),
        vec![
            ("memory.max", "1073741824".to_string()),
            ("memory.swap.max", "0".to_string()),
            ("pids.max", "64".to_string())
        ]
    );
    assert_eq!(selinux_context("sudo_t").unwrap(), "system_u:system_r:sudo_t:s0");
    for bad in ["", "t", "sudo", "Sudo_t", "a:b_t", "a_t:s0", "a b_t", "a\n_t", &format!("{}_t", "a".repeat(70))] {
        assert!(selinux_context(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn expand_hide_globs_skips_missing_and_rejects_symlinks() {
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    for app in ["bank", "mail"] {
        std::fs::create_dir_all(root.join("apps").join(app).join("secure")).unwrap();
    }
    std::fs::create_dir_all(root.join("apps/game")).unwrap(); // sin "secure"
    let r = root.display();
    let v = expand_hide(&[format!("{r}/apps/*/secure"), format!("{r}/no/existe"), format!("{r}/apps/bank/secure")])
        .unwrap();
    assert_eq!(v, vec![root.join("apps/bank/secure"), root.join("apps/mail/secure")], "sin duplicados");

    // padres antes que hijos
    let v = expand_hide(&[format!("{r}/apps/bank/secure"), format!("{r}/apps")]).unwrap();
    assert_eq!(v[0], root.join("apps"));

    // un enlace simbólico en la ruta: mount seguiría el enlace y taparía otra cosa
    std::os::unix::fs::symlink(root.join("apps"), root.join("link")).unwrap();
    assert!(matches!(expand_hide(&[format!("{r}/link")]), Err(LaunchError::Plan(_))));
    assert!(matches!(expand_hide(&[format!("{r}/link/bank")]), Err(LaunchError::Plan(_))));
    assert!(expand_hide(&[]).unwrap().is_empty());
}

#[test]
fn rejects_bad_requests_before_forking() {
    let l = Launcher::new(cfg());
    let std3 = || [Stdio::null(), Stdio::null(), Stdio::null()];
    let s = spec(profile(), "/bin/sh", &[], &[]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "argv vacío");
    let s = spec(profile(), "/bin/sh", &["sh", "a\0b"], &[]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "NUL en argv");
    let s = spec(profile(), "/bin/sh", &["sh"], &[("A=B", "x")]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "'=' en el nombre");
    let s = spec(profile(), "/bin/sh", &["sh"], &[("", "x")]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "nombre vacío");
    let s = spec(Profile { mem_max: Some(1 << 20), ..profile() }, "/bin/sh", &["sh"], &[]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "límites sin cgroup");
    let strict = Launcher::new(LauncherConfig {
        selinux: SelinuxMode::Require,
        selinux_fs: PathBuf::from("/no/hay/selinux"),
        cgroup_root: None,
    });
    let s = spec(profile(), "/bin/sh", &["sh"], &[]);
    assert!(matches!(strict.spawn(&s, std3()), Err(LaunchError::Plan(_))), "Require sin SELinux");
    let mut weak = profile();
    weak.caps_drop.clear();
    let s = spec(weak, "/bin/sh", &["sh"], &[]);
    assert!(matches!(l.spawn(&s, std3()), Err(LaunchError::Plan(_))), "perfil sin caps obligatorias");
}

// ------------------------------------------------------- con procesos reales

#[test]
fn runs_with_exactly_the_given_environment_and_argv0() {
    need_root!();
    let (code, out) = run(&spec(profile(), "/usr/bin/env", &["env"], &[("A", "1"), ("B", "dos")])).unwrap();
    assert_eq!(code, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort();
    assert_eq!(lines, ["A=1", "B=dos"], "el entorno del padre no se hereda");

    // argv[0] tal cual (binarios multillamada) mientras el archivo es el real
    let (_, out) = sh(profile(), "tr '\\0' ' ' < /proc/$$/cmdline").unwrap();
    assert!(out.starts_with("sh -c "), "{out:?}");
    let (c, out) = run(&spec(profile(), "/bin/sh", &["otro", "-c", "echo $0"], &[])).unwrap();
    assert_eq!((c, out.as_str()), (0, "otro\n"));
}

#[test]
fn runs_as_root_and_starts_in_slash_with_no_extra_fds() {
    need_root!();
    let (_, out) = sh(profile(), "id -u; pwd; ls /proc/self/fd | wc -l").unwrap();
    let v: Vec<_> = out.lines().map(str::trim).collect();
    assert_eq!(v[0], "0");
    assert_eq!(v[1], "/");
    // 0,1,2 y el propio `ls` (fd del directorio): nada heredado del padre
    assert!(v[2].parse::<u32>().unwrap() <= 4, "fds abiertos: {}", v[2]);
}

#[test]
fn exits_codes_and_scripts_work() {
    need_root!();
    let (c, _) = sh(profile(), "exit 7").unwrap();
    assert_eq!(c, 7);

    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("hola.sh");
    std::fs::write(&f, "#!/bin/sh\necho script-$1\n").unwrap();
    std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let (c, out) = run(&spec(profile(), f.to_str().unwrap(), &["hola.sh", "ok"], &[])).unwrap();
    assert_eq!((c, out.as_str()), (0, "script-ok\n"));
}

#[test]
fn a_missing_executable_fails_before_forking() {
    need_root!();
    let l = Launcher::new(cfg());
    let mut s = spec(profile(), "/usr/bin/env", &["env"], &[]);
    s.exe = PathBuf::from("/no/existe");
    assert!(matches!(l.spawn(&s, [Stdio::null(), Stdio::null(), Stdio::null()]), Err(LaunchError::Io(_))));
}

#[test]
fn hide_empties_paths_only_inside_the_child() {
    need_root!();
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    std::fs::create_dir_all(root.join("a/bank/secure")).unwrap();
    std::fs::write(root.join("a/bank/secure/pin.txt"), "1234").unwrap();
    std::fs::write(root.join("a/keep.txt"), "ok\n").unwrap();
    std::fs::write(root.join("file-secret"), "x").unwrap();

    let p = Profile {
        hide: vec![format!("{}/a/*/secure", root.display()), format!("{}/file-secret", root.display())],
        ..profile()
    };
    let script = format!(
        "ls -A {r}/a/bank/secure | wc -l; cat {r}/a/keep.txt; wc -c < {r}/file-secret; touch {r}/a/bank/secure/x 2>&1 | wc -l",
        r = root.display()
    );
    let (c, out) = sh(p, &script).unwrap();
    assert_eq!(c, 0);
    let v: Vec<_> = out.lines().map(str::trim).collect();
    assert_eq!(v[0], "0", "el directorio sale vacío");
    assert_eq!(v[1], "ok", "lo demás sigue visible");
    assert_eq!(v[2], "0", "un archivo tapado se ve como /dev/null");
    assert_ne!(v[3], "0", "tmpfs de solo lectura: no se puede escribir");

    // el padre no se entera: el mount namespace era privado
    assert_eq!(std::fs::read_to_string(root.join("a/bank/secure/pin.txt")).unwrap(), "1234");
    assert_eq!(std::fs::read_to_string(root.join("file-secret")).unwrap(), "x");
}

#[test]
fn caps_are_gone_from_the_bounding_set_of_the_program() {
    need_root!();
    let (_, out) = sh(profile(), "grep -E '^Cap(Bnd|Eff|Prm|Inh|Amb)' /proc/self/status").unwrap();
    let get = |k: &str| -> u64 {
        let l = out.lines().find(|l| l.starts_with(k)).unwrap_or_else(|| panic!("{out}"));
        u64::from_str_radix(l.split_whitespace().nth(1).unwrap(), 16).unwrap()
    };
    for m in MANDATORY_DROPS {
        let bit = 1u64 << cap_number(m).unwrap();
        assert_eq!(get("CapBnd:") & bit, 0, "{m} sigue en el conjunto límite");
        assert_eq!(get("CapEff:") & bit, 0, "{m} sigue efectiva");
        assert_eq!(get("CapPrm:") & bit, 0, "{m} sigue permitida");
    }
    assert_eq!(get("CapInh:"), 0);
    assert_eq!(get("CapAmb:"), 0);
    // sigue siendo root con lo que no se quitó
    assert_ne!(get("CapEff:") & (1 << cap_number("CHOWN").unwrap()), 0);
}

#[test]
fn the_program_cannot_mount_or_change_caps_back() {
    need_root!();
    // SYS_ADMIN fuera: ni mount ni unshare
    let (_, out) = sh(profile(), "mount -t tmpfs x /mnt 2>&1; echo rc=$?").unwrap();
    assert!(!out.contains("rc=0"), "{out}");
    // y no_new_privs queda puesto
    let (_, out) = sh(profile(), "grep NoNewPrivs /proc/self/status").unwrap();
    assert!(out.contains('1'), "{out}");
}

#[test]
fn landlock_write_allowlist_blocks_everything_else() {
    need_root!();
    if landlock_abi() == 0 {
        eprintln!("(omitida: kernel sin Landlock)");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    std::fs::create_dir_all(root.join("ok")).unwrap();
    std::fs::create_dir_all(root.join("no")).unwrap();
    std::fs::write(root.join("no/old"), "viejo").unwrap();
    let p = Profile { fs_write: Some(vec![root.join("ok").display().to_string()]), ..profile() };
    let r = root.display();
    let script = format!(
        "echo a > {r}/ok/f; echo rc_ok=$?; echo b > {r}/no/f 2>/dev/null; echo rc_no=$?; \
         rm {r}/no/old 2>/dev/null; echo rc_rm=$?; cat {r}/no/old"
    );
    let (_, out) = sh(p, &script).unwrap();
    assert!(out.contains("rc_ok=0"), "{out}");
    assert!(!out.contains("rc_no=0"), "{out}");
    assert!(!out.contains("rc_rm=0"), "{out}");
    assert!(out.contains("viejo"), "la lectura no estaba restringida: {out}");
    assert_eq!(std::fs::read_to_string(root.join("ok/f")).unwrap(), "a\n");
    assert!(!root.join("no/f").exists());
}

#[test]
fn landlock_read_allowlist_blocks_reading_and_exec_outside() {
    need_root!();
    if landlock_abi() == 0 {
        eprintln!("(omitida: kernel sin Landlock)");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    std::fs::write(root.join("secreto"), "42").unwrap();
    // se permite lo mínimo para que sh funcione; el directorio de pruebas queda fuera
    let allow: Vec<String> = ["/bin", "/usr", "/lib", "/lib64", "/proc", "/dev"].iter().map(|s| s.to_string()).collect();
    let p = Profile { fs_read: Some(allow), ..profile() };
    let (_, out) = sh(p, &format!("cat {}/secreto 2>&1; echo rc=$?; echo vivo", root.display())).unwrap();
    assert!(!out.contains("42"), "{out}");
    assert!(out.contains("vivo"), "{out}");
}

#[test]
fn landlock_scope_stops_signals_to_processes_outside() {
    need_root!();
    if landlock_abi() < 6 {
        eprintln!("(omitida: Landlock < 6)");
        return;
    }
    let mut victim = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let p = Profile { scope: true, ..profile() };
    let (_, out) = sh(p, &format!("kill -0 {} 2>&1; echo rc=$?", victim.id())).unwrap();
    let alive = victim.try_wait().unwrap().is_none();
    let _ = victim.kill();
    let _ = victim.wait();
    assert!(alive);
    assert!(!out.contains("rc=0"), "el programa pudo señalar a un proceso de fuera: {out}");
}

#[test]
fn a_failing_step_in_the_child_is_reported_with_its_name_and_nothing_runs() {
    need_root!();
    // raíz de cgroup falsa (directorio normal): los límites se escriben como archivos
    // corrientes, pero `cgroup.procs` no existe, así que entrar al cgroup falla en el hijo
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("corrio");
    let l = Launcher::new(LauncherConfig {
        selinux: SelinuxMode::IfAvailable,
        selinux_fs: PathBuf::from("/x"),
        cgroup_root: Some(t.path().to_path_buf()),
    });
    let script = format!("touch {}", marker.display());
    let s = spec(Profile { pids_max: Some(10), ..profile() }, "/bin/sh", &["sh", "-c", &script], &[]);
    match l.spawn(&s, [Stdio::null(), Stdio::null(), Stdio::null()]) {
        Err(LaunchError::Child { step, errno }) => {
            assert_eq!(step, "cgroup");
            assert_eq!(errno, libc::ENOENT);
        }
        Err(e) => panic!("{e}"),
        Ok(mut launched) => panic!("no debió lanzarse: {:?}", launched.child.wait()),
    }
    assert!(!marker.exists(), "el programa llegó a ejecutarse");
}
