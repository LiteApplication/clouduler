//! Alerts: the catalog of events, the settings model, and delivery to
//! webhooks, Discord, Matrix and email. The engine that decides what to send lives in
//! `cl-api` (it needs the cluster state); this crate only knows how to say it.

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

pub mod catalog;
pub mod deliver;
pub mod message;
pub mod settings;

pub use catalog::{Category, EventDef, EVENTS};
pub use deliver::{deliver, DeliveryError, DestinationSecrets};
pub use message::{AlertMessage, Body, Link, Notification, Phase};
pub use settings::{
    AlertSettings, Destination, DestinationKind, DiscordNotify, DiscordNotifyLevels,
    DiscordOptions, DiscordStyle, EventOverride, MatrixOptions, MatrixStyle, Route, Severity,
    SmtpSecurity, SmtpSettings, Thresholds,
};
