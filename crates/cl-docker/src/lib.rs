//! Docker engine access: bollard wrapped with clouduler's container spec/state
//! types and the ownership labels that tell its containers from the user's.

/// Generates `as_str` and `Display` for a unit-variant enum from one variant/name
/// table; a macro because the match arms would otherwise be written out twice per
/// enum and drift apart.
macro_rules! str_enum {
    ($vis:vis $ty:ident { $($variant:ident => $s:literal),+ $(,)? }) => {
        impl $ty {
            $vis fn as_str(self) -> &'static str {
                match self {
                    $($ty::$variant => $s,)+
                }
            }
        }

        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

mod action;
mod client;
mod container;
mod error;
mod events;
mod exec;
mod handle;
mod image;
mod logs;
mod network;
mod ownership;
mod seed;

pub use action::LABEL_ACTION_HOLD;
pub use client::{Docker, DOCKER_SOCKET_PATH};
pub use container::{
    BindMount, ContainerAttachment, ContainerSpec, ContainerState, DeviceMount, GpuRequest,
    HealthState, Healthcheck, LogSpec, PathKind, PathRead, PortMapping, PortProtocol,
    ResourceLimits, RestartPolicy, RunState, TmpfsMount, LABEL_INSTANCE, LABEL_MANAGED,
    LABEL_SERVICE, LABEL_STACK, LABEL_TERRAFORM_RUN, MANAGED_VALUE,
};
pub use error::{DockerError, Result};
pub use events::ContainerEvent;
pub use exec::{ExecChunk, ExecSession, ExecSpec, ExecStream};
pub use handle::DockerHandle;
pub use image::{ImageRef, LocalImage, RegistryCredentials, DOCKER_HUB};
pub use logs::{LogLine, LogOptions, LogStream, Tail};
pub use network::NetworkSpec;
pub use ownership::{apply_volume_ownership, VolumeOwnership};
pub use seed::{SeedMode, VolumeSeed, SEED_MARKER};
