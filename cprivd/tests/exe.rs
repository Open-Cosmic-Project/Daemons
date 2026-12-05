use cprivd::{ExeError, ExeResolver};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Directorio de pruebas (ruta canónica, modo 0755) que hace de ancla.
fn sandbox() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(t.path()).unwrap();
    chmod(&dir, 0o755);
    (t, dir)
}

fn mkexe(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    chmod(&p, mode);
    p
}

fn resolver(dir: &Path) -> ExeResolver {
    ExeResolver::new(&[dir.to_str().unwrap()], uid()).with_anchor(dir)
}

fn untrusted(r: Result<PathBuf, ExeError>, needle: &str) {
    match r {
        Err(ExeError::Untrusted(m)) => assert!(m.contains(needle), "{m:?} no contiene {needle:?}"),
        other => panic!("se esperaba Untrusted({needle:?}), salió {other:?}"),
    }
}

#[test]
fn resolves_by_name_and_by_absolute_path() {
    let (_t, dir) = sandbox();
    let tool = mkexe(&dir, "tool", 0o755);
    let r = resolver(&dir);
    assert_eq!(r.resolve("tool").unwrap(), tool);
    assert_eq!(r.resolve(tool.to_str().unwrap()).unwrap(), tool);
    // ".." dentro de una ruta absoluta se normaliza antes de juzgar
    std::fs::create_dir(dir.join("sub")).unwrap();
    chmod(&dir.join("sub"), 0o755);
    let odd = format!("{}/sub/../tool", dir.display());
    assert_eq!(r.resolve(&odd).unwrap(), tool);
}

#[test]
fn only_searches_the_configured_directories_in_order() {
    let (_t, dir) = sandbox();
    let (a, b) = (dir.join("a"), dir.join("b"));
    for d in [&a, &b] {
        std::fs::create_dir(d).unwrap();
        chmod(d, 0o755);
    }
    let in_a = mkexe(&a, "same", 0o755);
    mkexe(&b, "same", 0o755);
    mkexe(&b, "only_b", 0o755);
    let r = ExeResolver::new(&[a.to_str().unwrap(), b.to_str().unwrap()], uid()).with_anchor(&dir);
    assert_eq!(r.resolve("same").unwrap(), in_a);
    assert_eq!(r.resolve("only_b").unwrap(), b.join("only_b"));
    assert_eq!(r.path_env(), format!("{}:{}", a.display(), b.display()));
    // lo que no está en esos directorios no se encuentra, aunque exista en otro sitio
    mkexe(&dir, "elsewhere", 0o755);
    assert_eq!(r.resolve("elsewhere"), Err(ExeError::NotFound));
}

#[test]
fn rejects_relative_paths_and_odd_names() {
    let (_t, dir) = sandbox();
    mkexe(&dir, "tool", 0o755);
    let r = resolver(&dir);
    for p in ["./tool", "../tool", "sub/tool", "bin/x"] {
        assert_eq!(r.resolve(p), Err(ExeError::RelativePath), "{p}");
    }
    for p in ["", ".", "..", "a\0b"] {
        assert!(matches!(r.resolve(p), Err(ExeError::Invalid(_))), "{p:?}");
    }
    assert!(matches!(r.resolve(&"x".repeat(5000)), Err(ExeError::Invalid(_))));
    assert_eq!(r.resolve("missing"), Err(ExeError::NotFound));
    assert_eq!(r.resolve(&format!("{}/missing", dir.display())), Err(ExeError::NotFound));
}

#[test]
fn symlinks_are_followed_and_the_real_file_is_judged() {
    let (_t, dir) = sandbox();
    let multi = mkexe(&dir, "multi", 0o755);
    symlink(&multi, dir.join("ls")).unwrap();
    let r = resolver(&dir);
    assert_eq!(r.resolve("ls").unwrap(), multi, "binario multillamada: gana el archivo real");

    // un enlace hacia fuera de la raíz de confianza no vale
    symlink("/bin/sh", dir.join("sh")).unwrap();
    assert!(matches!(r.resolve("sh"), Err(ExeError::Untrusted(_))));
    // y uno roto es 'no encontrado'
    symlink(dir.join("nada"), dir.join("roto")).unwrap();
    assert_eq!(r.resolve("roto"), Err(ExeError::NotFound));
}

#[test]
fn rejects_files_writable_by_others() {
    let (_t, dir) = sandbox();
    let r = resolver(&dir);
    for mode in [0o775, 0o757, 0o777, 0o722] {
        mkexe(&dir, "w", mode);
        untrusted(r.resolve("w"), "escribible");
    }
}

#[test]
fn rejects_non_executables_and_non_regular_files() {
    let (_t, dir) = sandbox();
    let r = resolver(&dir);
    for mode in [0o644, 0o600, 0o400] {
        mkexe(&dir, "plain", mode);
        untrusted(r.resolve("plain"), "no es ejecutable");
    }
    std::fs::create_dir(dir.join("adir")).unwrap();
    chmod(&dir.join("adir"), 0o755);
    untrusted(r.resolve(&format!("{}/adir", dir.display())), "no es un archivo regular");
}

#[test]
fn rejects_untrusted_owner() {
    let (_t, dir) = sandbox();
    mkexe(&dir, "tool", 0o755);
    let r = ExeResolver::new(&[dir.to_str().unwrap()], uid() + 1).with_anchor(&dir);
    untrusted(r.resolve("tool"), "propietario");
}

#[test]
fn every_directory_up_to_the_anchor_must_be_closed() {
    let (_t, dir) = sandbox();
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    chmod(&sub, 0o755);
    mkexe(&sub, "tool", 0o755);
    let r = resolver(&dir);
    let path = format!("{}/tool", sub.display());
    assert!(r.resolve(&path).is_ok());

    // un directorio intermedio abierto permitiría renombrarlo
    chmod(&sub, 0o777);
    untrusted(r.resolve(&path), "directorio");
    chmod(&sub, 0o775);
    untrusted(r.resolve(&path), "directorio");
    chmod(&sub, 0o755);

    // lo mismo con el propio ancla
    chmod(&dir, 0o775);
    untrusted(r.resolve(&path), "directorio");
    chmod(&dir, 0o755);
    assert!(r.resolve(&path).is_ok());
}

#[test]
fn a_file_outside_the_anchor_is_not_trusted() {
    // /usr/bin/env es de root y toda su cadena de directorios está cerrada:
    // lo único que falla es que el ancla de esta prueba no es ancestro suyo.
    let real = match std::fs::canonicalize("/usr/bin/env") {
        Ok(p) => p,
        Err(_) => return, // sistema sin /usr/bin/env: nada que probar
    };
    let (_t, dir) = sandbox();
    let r = ExeResolver::new(&["/usr/bin"], 0).with_anchor(&dir);
    untrusted(r.resolve(real.to_str().unwrap()), "fuera de la raíz");
    // con el ancla correcta (/) la misma ruta sí se acepta
    let ok = ExeResolver::new(&["/usr/bin"], 0);
    assert_eq!(ok.resolve(real.to_str().unwrap()).unwrap(), real);

    // y un archivo bajo /tmp se rechaza por el DIRECTORIO (/tmp es de escritura abierta, o de otro
    // dueño): aquí el uid de confianza es el del propio proceso, así el archivo en sí pasa y la
    // prueba vale igual como root que como usuario normal
    let (_t2, other) = sandbox();
    mkexe(&other, "tool", 0o755);
    let from_root = ExeResolver::new(&[], uid());
    untrusted(from_root.resolve(&format!("{}/tool", other.display())), "directorio");
}
