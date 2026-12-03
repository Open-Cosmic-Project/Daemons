//! Estado persistente por usuario: hash del PIN y contadores de fallos.
//!
//! Un archivo JSON pequeño, escrito de forma atómica (tmp + fsync + rename +
//! fsync del directorio), modo 0600, en un directorio privado. Al leerlo se
//! exige: directorio y archivo del uid de confianza y sin acceso para grupo u
//! otros, archivo regular, sin seguir enlaces simbólicos, tamaño acotado. Un
//! archivo corrupto es un ERROR, nunca un reinicio de contadores.

use crate::error::AuthError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_STATE_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub pin_hash: Option<String>,
    pub pin_failures: u32,
    /// Instante (unix) del último intento de PIN registrado.
    pub last_failure: u64,
    pub bio_failures: u32,
}

#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
    trusted_uid: u32,
}

fn storage(e: impl std::fmt::Display) -> AuthError {
    AuthError::Storage(e.to_string())
}

impl Store {
    pub fn new(path: impl Into<PathBuf>, trusted_uid: u32) -> Self {
        Store { path: path.into(), trusted_uid }
    }

    fn parent(&self) -> Result<&Path, AuthError> {
        match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => Ok(p),
            _ => Err(storage("ruta de estado sin directorio")),
        }
    }

    fn check_dir(&self) -> Result<(), AuthError> {
        let dir = self.parent()?;
        let d = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|e| storage(format!("directorio {}: {e}", dir.display())))?;
        let md = d.metadata().map_err(storage)?;
        if md.uid() != self.trusted_uid {
            return Err(storage(format!("directorio {}: propietario no confiable", dir.display())));
        }
        if md.mode() & 0o077 != 0 {
            return Err(storage(format!("directorio {}: accesible por grupo u otros", dir.display())));
        }
        Ok(())
    }

    /// Estado actual; si el archivo no existe, el estado inicial.
    pub fn load(&self) -> Result<State, AuthError> {
        self.check_dir()?;
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(storage(format!("{}: {e}", self.path.display()))),
        };
        let md = f.metadata().map_err(storage)?;
        if !md.is_file() {
            return Err(storage("el estado no es un archivo regular"));
        }
        if md.uid() != self.trusted_uid {
            return Err(storage("estado: propietario no confiable"));
        }
        if md.mode() & 0o077 != 0 {
            return Err(storage(format!("estado: permisos demasiado abiertos ({:o})", md.mode() & 0o7777)));
        }
        if md.len() > MAX_STATE_BYTES {
            return Err(storage("estado demasiado grande"));
        }
        let mut buf = Vec::new();
        (&mut f).take(MAX_STATE_BYTES + 1).read_to_end(&mut buf).map_err(storage)?;
        serde_json::from_slice(&buf).map_err(|e| storage(format!("estado corrupto: {e}")))
    }

    /// Escritura atómica y durable.
    pub fn save(&self, st: &State) -> Result<(), AuthError> {
        self.check_dir()?;
        let json = serde_json::to_vec(st).map_err(storage)?;
        let tmp = self.path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| storage(format!("{}: {e}", tmp.display())))?;
        f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(storage)?;
        f.write_all(&json).map_err(storage)?;
        f.sync_all().map_err(storage)?;
        drop(f);
        fs::rename(&tmp, &self.path).map_err(storage)?;
        File::open(self.parent()?).and_then(|d| d.sync_all()).map_err(storage)?;
        Ok(())
    }
}
