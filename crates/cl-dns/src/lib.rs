//! DNS providers (Cloudflare and others): API clients and the reconciler that owns clouduler records.

mod acme;
mod api;
mod client;
mod desec;
mod desired;
mod error;
mod http;
mod ownership;
mod reconcile;
mod rfc2136;
mod txt;
mod webhook;

pub use acme::{await_propagation, clear_challenge, set_challenge};
pub use api::{Cloudflare, Record, RecordInput, RecordType};
pub use client::{DnsClient, ZoneInfo};
pub use txt::{txt_plain, txt_quote, txt_unquote};
pub use desired::{records_for, web_records_for, DesiredRecord};
pub use error::{DnsError, Result, CF_ERR_DUPLICATE, CF_ERR_RECORD_EXISTS};
pub use ownership::{is_owned_by, parse_tag, record_key, tag_content, tag_name, Tag};
pub use reconcile::{apply, normalize_desired, plan, plan_with_known, Plan};
