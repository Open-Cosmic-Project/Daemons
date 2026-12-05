//! cprivd (lógica): el broker que sustituye a `sudo` con setuid.
//!
//! No hay ningún binario setuid. El cliente `sudo` (sin privilegios) habla por
//! un socket Unix con `cprivd`, que corre como root desde init. Esta etapa
//! contiene solo la parte que DECIDE y VERIFICA; lanzar el proceso confinado
//! (mount namespace, Landlock, caps, cgroup, exec) es la etapa siguiente y
//! usará el `LaunchSpec` que sale de aquí.
//!
//! Flujo (cada paso con test):
//! 1. `Broker::begin`: valida la solicitud, resuelve el ejecutable con una
//!    cadena de confianza (nunca con el PATH del usuario), busca la regla en
//!    `sudo.conf` y, si existe, abre un desafío de autenticación atado al hash
//!    de ESA solicitud.
//! 2. `Broker::answer`: la credencial (PIN o biometría) se entrega al
//!    autenticador (`cauthd`), que devuelve un token firmado. `cprivd` lo
//!    VERIFICA él mismo (firma, solicitud, usuario, método, un solo uso): no
//!    se fía de lo que le diga el autenticador.
//! 3. Solo entonces sale un `LaunchSpec`.
//!
//! El cliente nunca elige qué se ejecuta más allá de `argv`: perfil, entorno y
//! usuario destino los fija el broker.

pub mod backend;
pub mod broker;
pub mod client;
pub mod exe;
pub mod identity;
pub mod launch;
pub mod proto;
pub mod server;

pub use backend::CauthdBackend;
pub use broker::{
    AuthBackend, AuthFailure, AuthOffer, AuthQuery, Broker, ChallengeInfo, Cred, DenyReason,
    LaunchSpec, Outcome, Peer, RetryInfo,
};
pub use exe::{ExeError, ExeResolver};
pub use identity::{Directory, Identity, SystemDirectory};
