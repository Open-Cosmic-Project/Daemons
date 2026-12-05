//! La clave de firma de tokens: 32 bytes en un archivo privado del daemon.

use crate::error::AuthError;
use rand_core::{OsRng, RngCore};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const FILE: &str = "signing.key";

fn st(e: impl std::fmt::Display) -> AuthError {
    AuthError::Storage(e.to_string())
}

/// Crea el directorio de estado (0700) si no existe y comprueba que es del
/// uid de confianza y cerrado.
pub fn ensure_state_dir(dir: &Path, trusted_uid: u32) -> Result<(), AuthError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(st(format!("{}: {e}", dir.display()))),
    }
    let d = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| st(format!("{}: {e}", dir.display())))?;
    let md = d.metadata().map_err(st)?;
    if md.uid() != trusted_uid || md.mode() & 0o077 != 0 {
        return Err(st(format!("{}: propietario o permisos no confiables", dir.display())));
    }
    Ok(())
}

use std::os::unix::fs::DirBuilderExt;

/// Lee la semilla; si no existe todavía la crea (la primera vez que arranca).
/// Un archivo con permisos, dueño o tamaño raros es un error, nunca se
/// regenera en silencio: regenerar invalidaría la clave pública de `cprivd`.
pub fn load_or_create_seed(dir: &Path, trusted_uid: u32) -> Result<[u8; 32], AuthError> {
    ensure_state_dir(dir, trusted_uid)?;
    let path = dir.join(FILE);
    let created = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path);
    match created {
        Ok(mut f) => {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            f.write_all(&seed).map_err(st)?;
            f.sync_all().map_err(st)?;
            Ok(seed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
                .map_err(|e| st(format!("{}: {e}", path.display())))?;
            let md = f.metadata().map_err(st)?;
            if !md.is_file() || md.uid() != trusted_uid || md.mode() & 0o077 != 0 || md.len() != 32 {
                return Err(st(format!("{}: archivo de clave no confiable", path.display())));
            }
            let mut seed = [0u8; 32];
            f.read_exact(&mut seed).map_err(st)?;
            Ok(seed)
        }
        Err(e) => Err(st(format!("{}: {e}", path.display()))),
    }
}
