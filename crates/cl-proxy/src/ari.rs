//! When to renew each held certificate: at a time inside the window the CA
//! suggests through ACME Renewal Information (ARI, RFC 9773), or a fixed
//! [`RENEWAL_WINDOW`] before expiry when the CA has nothing to say.
//!
//! Nothing here is replicated. The point picked inside a window is derived
//! from the certificate itself, so a new leader arrives at the same one.

use std::collections::HashMap;
use std::time::Duration;

use cl_raft::CertificateState;
use instant_acme::{Account, CertificateIdentifier, RenewalInfo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::acme::{needs_renewal, RENEWAL_WINDOW};

/// Bounds on the server's `Retry-After`, so a bad value neither floods the CA
/// nor hides a window it moved.
const MIN_RECHECK: Duration = Duration::from_secs(60);
const MAX_RECHECK: Duration = Duration::from_secs(24 * 60 * 60);
const ERROR_RECHECK: Duration = Duration::from_secs(60 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A suggested window never postpones renewal past this long before expiry.
const EXPIRY_MARGIN: i64 = 24 * 60 * 60;

/// What the leader remembers between renewal passes.
#[derive(Default)]
pub struct RenewalSchedule {
    entries: HashMap<String, Entry>,
}

struct Entry {
    /// Digest of the chain this entry describes; a new certificate resets it.
    chain: [u8; 32],
    /// `None` for a certificate ARI cannot name (no authority key identifier).
    id: Option<CertificateIdentifier<'static>>,
    /// Unix seconds, picked inside the last suggested window.
    renew_at: Option<i64>,
    next_check: Option<Instant>,
    /// An operator asked for a new certificate; stays set until one replaces
    /// this one, so a failed attempt is retried.
    requested: bool,
}

impl Entry {
    fn new(cert: &CertificateState, chain: [u8; 32]) -> Self {
        Self {
            chain,
            id: identifier(&cert.chain_pem),
            renew_at: None,
            next_check: None,
            requested: false,
        }
    }
}

/// A certificate to renew now.
pub(crate) struct Due {
    /// Sent with the order so the CA knows what it replaces.
    pub replaces: Option<CertificateIdentifier<'static>>,
    pub requested: bool,
}

impl RenewalSchedule {
    /// Forget certificates that are no longer held.
    pub(crate) fn retain(&mut self, held: impl Fn(&str) -> bool) {
        self.entries.retain(|fqdn, _| held(fqdn));
    }

    /// Whether `cert` should be renewed now, asking the CA for its suggested
    /// window when the last answer has expired.
    pub(crate) async fn due(
        &mut self,
        account: &Account,
        cert: &CertificateState,
        requested: bool,
        now: i64,
    ) -> Option<Due> {
        let chain: [u8; 32] = Sha256::digest(cert.chain_pem.as_bytes()).into();
        let entry = self
            .entries
            .entry(cert.fqdn.clone())
            .or_insert_with(|| Entry::new(cert, chain));
        if entry.chain != chain {
            *entry = Entry::new(cert, chain);
        }
        entry.requested |= requested;

        if let Some(id) = &entry.id {
            if entry.next_check.is_none_or(|at| Instant::now() >= at) {
                let answer = tokio::time::timeout(REQUEST_TIMEOUT, account.renewal_info(id)).await;
                let recheck = match answer {
                    Ok(Ok((info, retry_after))) => {
                        let picked = pick_time(&info, &chain);
                        if picked != entry.renew_at {
                            info!(
                                fqdn = %cert.fqdn,
                                renew_at = picked,
                                explanation = info.explanation_url.as_deref(),
                                "certificate authority suggested a renewal time"
                            );
                        }
                        entry.renew_at = picked;
                        retry_after.clamp(MIN_RECHECK, MAX_RECHECK)
                    }
                    Ok(Err(instant_acme::Error::Unsupported(_))) => {
                        debug!(fqdn = %cert.fqdn, "certificate authority has no renewal information");
                        MAX_RECHECK
                    }
                    // The last suggestion, if any, still applies.
                    Ok(Err(e)) => {
                        warn!(fqdn = %cert.fqdn, error = %e, "cannot fetch renewal information");
                        ERROR_RECHECK
                    }
                    Err(_) => {
                        warn!(fqdn = %cert.fqdn, "timed out fetching renewal information");
                        ERROR_RECHECK
                    }
                };
                entry.next_check = Some(Instant::now() + recheck);
            }
        }

        (entry.requested || is_due(entry.renew_at, cert.not_after, now)).then(|| Due {
            replaces: entry.id.clone(),
            requested: entry.requested,
        })
    }
}

fn identifier(chain_pem: &str) -> Option<CertificateIdentifier<'static>> {
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()?
        .ok()?;
    CertificateIdentifier::try_from(&leaf)
        .ok()
        .map(CertificateIdentifier::into_owned)
}

/// A point spread evenly over the window by `seed`; `None` if the window is
/// backwards, which RFC 9773 says to treat as no answer.
fn pick_time(info: &RenewalInfo, seed: &[u8; 32]) -> Option<i64> {
    let start = info.suggested_window.start.unix_timestamp();
    let end = info.suggested_window.end.unix_timestamp();
    let span = u64::try_from(end.checked_sub(start)?).ok()?;
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&seed[..8]);
    Some(start + (u64::from_le_bytes(bytes) % (span + 1)) as i64)
}

fn is_due(renew_at: Option<i64>, not_after: i64, now: i64) -> bool {
    match renew_at {
        Some(at) => now >= at.min(not_after - EXPIRY_MARGIN),
        None => needs_renewal(not_after, now, RENEWAL_WINDOW),
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;

    use base64::Engine;
    use bytes::Bytes;
    use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use super::*;

    const DAY: i64 = 24 * 60 * 60;

    /// A CA that only serves its directory and, unless `window` is `None`,
    /// that one suggested renewal window.
    struct FakeCa {
        window: Option<(&'static str, &'static str)>,
    }

    impl HttpClient for FakeCa {
        fn request(
            &self,
            req: http::Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
        {
            let body = match self.window {
                Some((start, end)) if req.uri().path().starts_with("/ari/") => {
                    serde_json::json!({"suggestedWindow": {"start": start, "end": end}})
                }
                window => {
                    let mut directory = serde_json::json!({
                        "newNonce": "https://ca.test/nonce",
                        "newAccount": "https://ca.test/account",
                        "newOrder": "https://ca.test/order",
                    });
                    if window.is_some() {
                        directory["renewalInfo"] = "https://ca.test/ari".into();
                    }
                    directory
                }
            };
            let response = http::Response::builder()
                .header("Retry-After", "21600")
                .body(BodyWrapper::from(body.to_string().into_bytes()))
                .unwrap();
            Box::pin(async move { Ok(BytesResponse::from(response)) })
        }
    }

    async fn account(window: Option<(&'static str, &'static str)>) -> Account {
        let key = KeyPair::generate().unwrap().serialize_der();
        let credentials = serde_json::from_value(serde_json::json!({
            "id": "https://ca.test/account/1",
            "key_pkcs8": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
            "directory": "https://ca.test/directory",
        }))
        .unwrap();
        Account::builder_with_http(Box::new(FakeCa { window }))
            .from_credentials(credentials)
            .await
            .unwrap()
    }

    /// A leaf signed by a throwaway CA, carrying the authority key identifier
    /// ARI names certificates by.
    fn certificate(not_after: i64) -> CertificateState {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = Issuer::new(ca, KeyPair::generate().unwrap());
        let mut leaf = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        leaf.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().unwrap();
        CertificateState {
            fqdn: "example.com".to_string(),
            chain_pem: leaf.signed_by(&key, &issuer).unwrap().pem(),
            key_pem: key.serialize_pem(),
            not_after,
            issued_at: 0,
        }
    }

    fn now() -> i64 {
        1_800_000_000 // January 2027
    }

    #[tokio::test]
    async fn a_window_in_the_past_renews_a_certificate_far_from_expiry() {
        let account = account(Some(("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z"))).await;
        let due = RenewalSchedule::default()
            .due(&account, &certificate(now() + 80 * DAY), false, now())
            .await
            .expect("the ca says renew");
        assert!(due.replaces.is_some());
        assert!(!due.requested);
    }

    #[tokio::test]
    async fn a_future_window_overrides_the_fixed_one() {
        let account = account(Some(("2035-01-01T00:00:00Z", "2035-01-02T00:00:00Z"))).await;
        let mut schedule = RenewalSchedule::default();
        let cert = certificate(now() + 10 * DAY);
        assert!(schedule.due(&account, &cert, false, now()).await.is_none());
        // But never to the point of letting it expire.
        let last_day = cert.not_after - DAY / 2;
        assert!(schedule
            .due(&account, &cert, false, last_day)
            .await
            .is_some());
    }

    #[tokio::test]
    async fn without_renewal_information_the_fixed_window_applies() {
        let account = account(None).await;
        let mut schedule = RenewalSchedule::default();
        let early = certificate(now() + 31 * DAY);
        assert!(schedule.due(&account, &early, false, now()).await.is_none());
        let late = certificate(now() + 29 * DAY);
        assert!(schedule.due(&account, &late, false, now()).await.is_some());
    }

    #[tokio::test]
    async fn a_requested_renewal_is_retried_until_the_certificate_changes() {
        let account = account(None).await;
        let mut schedule = RenewalSchedule::default();
        let old = certificate(now() + 80 * DAY);
        assert!(schedule.due(&account, &old, true, now()).await.is_some());
        // The attempt failed, leaving an error status instead of the request.
        assert!(schedule.due(&account, &old, false, now()).await.is_some());
        let new = certificate(now() + 90 * DAY);
        assert!(schedule.due(&account, &new, false, now()).await.is_none());
    }

    #[test]
    fn the_picked_time_is_stable_and_inside_the_window() {
        let info: RenewalInfo = serde_json::from_value(serde_json::json!({"suggestedWindow": {
            "start": "2027-01-01T00:00:00Z", "end": "2027-01-03T00:00:00Z"
        }}))
        .unwrap();
        let start = info.suggested_window.start.unix_timestamp();
        for seed in [[0; 32], [7; 32], [255; 32]] {
            let picked = pick_time(&info, &seed).unwrap();
            assert!((start..=start + 2 * DAY).contains(&picked));
            assert_eq!(pick_time(&info, &seed), Some(picked));
        }
    }

    #[test]
    fn a_backwards_window_is_ignored() {
        let info: RenewalInfo = serde_json::from_value(serde_json::json!({"suggestedWindow": {
            "start": "2027-01-03T00:00:00Z", "end": "2027-01-01T00:00:00Z"
        }}))
        .unwrap();
        assert_eq!(pick_time(&info, &[1; 32]), None);
    }
}
