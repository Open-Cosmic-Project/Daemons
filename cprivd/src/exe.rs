//! Resolución y verificación del ejecutable que se va a lanzar como root.
//!
//! Reglas:
//! - el nombre se busca solo en directorios fijos del sistema, nunca en el
//!   PATH del usuario; una ruta con `/` debe ser absoluta;
//! - se canonicaliza (se siguen los enlaces) y se juzga el archivo REAL: es
//!   lo que las reglas de `sudo.conf` comparan, y lo que se ejecuta;
//! - el archivo y TODOS sus directorios padres, hasta el ancla de confianza,
//!   deben ser del uid de confianza (root) y sin escritura para grupo ni
//!   otros: si un usuario pudiera cambiar el binario o renombrar un
//!   directorio de su camino, tendría root.
//!
//! Queda una ventana entre comprobar y ejecutar; con la cadena de directorios
//! cerrada para los usuarios no es explotable, y el lanzador deberá ejecutar
//! sobre un descriptor ya abierto (execveat) para eliminarla del todo.

use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExeError {
    Invalid(String),
    /// Una ruta con `/` que no es absoluta (`./x`, `../x`, `bin/x`).
    RelativePath,
    NotFound,
    Untrusted(String),
}

impl fmt::Display for ExeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExeError::Invalid(m) => write!(f, "ejecutable no válido: {m}"),
            ExeError::RelativePath => f.write_str("las rutas con '/' deben ser absolutas"),
            ExeError::NotFound => f.write_str("ejecutable no encontrado"),
            ExeError::Untrusted(m) => write!(f, "ejecutable no confiable: {m}"),
        }
    }
}
impl std::error::Error for ExeError {}

pub struct ExeResolver {
    search: Vec<PathBuf>,
    trusted_uid: u32,
    anchor: PathBuf,
}

impl ExeResolver {
    pub fn new(search: &[&str], trusted_uid: u32) -> Self {
        ExeResolver {
            search: search.iter().map(PathBuf::from).collect(),
            trusted_uid,
            anchor: PathBuf::from("/"),
        }
    }

    /// Configuración de producción: directorios del sistema, uid 0, ancla `/`.
    pub fn system() -> Self {
        Self::new(&["/usr/sbin", "/usr/bin", "/sbin", "/bin"], 0)
    }

    /// Hasta qué directorio se exige la cadena de confianza (en producción
    /// `/`; las pruebas usan su directorio temporal).
    pub fn with_anchor(mut self, anchor: impl Into<PathBuf>) -> Self {
        self.anchor = anchor.into();
        self
    }

    /// El `PATH` que verá el proceso lanzado.
    pub fn path_env(&self) -> String {
        self.search.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(":")
    }

    pub fn resolve(&self, argv0: &str) -> Result<PathBuf, ExeError> {
        if argv0.is_empty() || argv0.len() > 4096 || argv0.contains('\0') {
            return Err(ExeError::Invalid("nombre vacío, demasiado largo o con NUL".into()));
        }
        if argv0 == "." || argv0 == ".." {
            return Err(ExeError::Invalid(argv0.into()));
        }
        let candidate = if argv0.contains('/') {
            if !argv0.starts_with('/') {
                return Err(ExeError::RelativePath);
            }
            PathBuf::from(argv0)
        } else {
            self.search
                .iter()
                .map(|d| d.join(argv0))
                .find(|c| fs::metadata(c).is_ok())
                .ok_or(ExeError::NotFound)?
        };
        let real = fs::canonicalize(&candidate).map_err(|_| ExeError::NotFound)?;
        self.check_trusted(&real)?;
        Ok(real)
    }

    fn check_trusted(&self, real: &Path) -> Result<(), ExeError> {
        let untrusted = |m: String| ExeError::Untrusted(m);
        let md = fs::metadata(real).map_err(|_| ExeError::NotFound)?;
        if !md.is_file() {
            return Err(untrusted(format!("{} no es un archivo regular", real.display())));
        }
        if md.uid() != self.trusted_uid {
            return Err(untrusted(format!("{}: propietario uid {}", real.display(), md.uid())));
        }
        if md.mode() & 0o022 != 0 {
            return Err(untrusted(format!("{}: escribible por grupo u otros", real.display())));
        }
        if md.mode() & 0o111 == 0 {
            return Err(untrusted(format!("{}: no es ejecutable", real.display())));
        }
        let mut anchored = false;
        for dir in real.ancestors().skip(1) {
            let dmd = fs::metadata(dir).map_err(|_| ExeError::NotFound)?;
            if dmd.uid() != self.trusted_uid {
                return Err(untrusted(format!("directorio {}: propietario uid {}", dir.display(), dmd.uid())));
            }
            if dmd.mode() & 0o022 != 0 {
                return Err(untrusted(format!("directorio {}: escribible por grupo u otros", dir.display())));
            }
            if dir == self.anchor {
                anchored = true;
                break;
            }
        }
        if !anchored {
            return Err(untrusted(format!("{} queda fuera de la raíz de confianza", real.display())));
        }
        Ok(())
    }
}
