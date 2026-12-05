//! Quién es el que pide: de uid (que da el kernel con `SO_PEERCRED`) a nombre
//! de usuario y grupos. Detrás de un trait para poder probar sin tocar
//! `/etc/passwd`.

use nix::unistd::{getgrouplist, Group, Uid, User};
use std::ffi::CString;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub user: String,
    /// Todos los grupos del usuario (principal y suplementarios), sin repetir.
    pub groups: Vec<String>,
}

pub trait Directory {
    fn identity(&self, uid: u32) -> Option<Identity>;
}

/// Consulta passwd/group del sistema.
pub struct SystemDirectory;

impl Directory for SystemDirectory {
    fn identity(&self, uid: u32) -> Option<Identity> {
        let u = User::from_uid(Uid::from_raw(uid)).ok().flatten()?;
        let name = CString::new(u.name.clone()).ok()?;
        let gids = getgrouplist(&name, u.gid).ok()?;
        let mut groups: Vec<String> = gids
            .iter()
            .filter_map(|g| Group::from_gid(*g).ok().flatten().map(|g| g.name))
            .collect();
        groups.sort();
        groups.dedup();
        Some(Identity { uid, user: u.name, groups })
    }
}
