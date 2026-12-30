//! Talking to a node that is already in the cluster, to join it.
//!
//! The joining machine is not in raft yet, so it cannot read the replicated
//! config. It fetches it over the http api instead, adds itself, and pushes it
//! back; the cluster replicates the result to everyone, this node included, the
//! moment its daemon comes up.

use std::sync::Arc;

use parking_lot::Mutex;

use anyhow::{bail, Context, Result};
use cl_config::ClusterConfig;
use reqwest::StatusCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The peer may still answer in the form an earlier release wrote.
#[derive(Deserialize)]
struct FetchedConfig(
    #[serde(deserialize_with = "cl_config::deserialize_cluster_config")] ClusterConfig,
);

/// A new cluster serves a self signed certificate, so there is no chain to check;
/// the certificate is verified by fingerprint instead.
///
/// With a pin, a mismatch aborts the join. Without one, the certificate is
/// accepted and its fingerprint recorded; `probe_fingerprint` uses that to show
/// the operator the fingerprint before any request carries the api key.
#[derive(Debug)]
struct PinnedVerifier {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

pub fn fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Fingerprints compare equal regardless of separators or case.
fn same_fingerprint(a: &str, b: &str) -> bool {
    let normalize = |text: &str| {
        text.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect::<String>()
    };
    normalize(a) == normalize(b)
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = fingerprint(end_entity);
        if let Some(expected) = &self.expected {
            if !same_fingerprint(expected, &seen) {
                return Err(rustls::Error::General(format!(
                    "certificate fingerprint {seen} does not match the pinned {expected}"
                )));
            }
        }
        *self.seen.lock() = Some(seen);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The pin only proves the certificate is the expected one; the handshake
        // signature proves the peer holds its private key, so replaying the
        // public certificate is not enough.
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The process wide crypto provider, or ring's when none is installed. The tls
/// client and the verifier must agree on it.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

pub struct Peer {
    client: reqwest::Client,
    base: String,
    token: String,
    seen: Arc<Mutex<Option<String>>>,
}

/// Default port to reach the api on. The web port is in the config we have not
/// fetched yet, so a cluster on a different port has to be given `host:port`.
const DEFAULT_API_PORT: u16 = 8443;

impl Peer {
    pub fn connect(address: &str, token: String, pin: Option<String>) -> Result<Self> {
        let seen = Arc::new(Mutex::new(None));
        let verifier = Arc::new(PinnedVerifier {
            expected: pin,
            seen: seen.clone(),
        });

        // reqwest's rustls setup installs roots we deliberately do not want to
        // consult, so the whole client config is built here instead.
        let provider = crypto_provider();
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("building the tls client")?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context("building the http client")?;

        Ok(Self {
            client,
            base: base_url(address),
            token,
            seen,
        })
    }

    /// Learn the fingerprint of the certificate `address` serves, sending no
    /// credentials: one unauthenticated request, whatever it answers, only to
    /// complete the TLS handshake. The caller must have the operator confirm the
    /// result and pin it before the api key goes anywhere.
    pub async fn probe_fingerprint(address: &str) -> Result<String> {
        let peer = Self::connect(address, String::new(), None)?;
        peer.client
            .get(format!("{}/api/tls-fingerprint", peer.base))
            .send()
            .await
            .with_context(|| format!("connecting to {} to read its certificate", peer.base))?;
        peer.peer_fingerprint()
            .context("the peer completed no tls handshake, so there is no certificate to show")
    }

    /// Fingerprint of the certificate the peer presented, once a request was made.
    pub fn peer_fingerprint(&self) -> Option<String> {
        self.seen.lock().clone()
    }

    pub async fn fetch_config(&self) -> Result<ClusterConfig> {
        let response = self
            .client
            .get(format!("{}/api/config", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("asking {} for the cluster config", self.base))?;

        let response = check(response).await?;
        response
            .json()
            .await
            .map(|fetched: FetchedConfig| fetched.0)
            .context("the cluster config the peer returned does not parse")
    }

    pub async fn push_config(&self, config: &ClusterConfig) -> Result<()> {
        #[derive(Serialize)]
        struct Body<'a> {
            config: &'a ClusterConfig,
        }

        let response = self
            .client
            .put(format!("{}/api/config", self.base))
            .bearer_auth(&self.token)
            .json(&Body { config })
            .send()
            .await
            .context("sending the amended cluster config")?;
        check(response).await?;
        Ok(())
    }

    /// Ask the cluster for its secret key, wrapped for `public_key`, and open it.
    ///
    /// The raft channel authenticates with this key, so a new node needs it
    /// before its daemon starts. Only the wrapped copy crosses the wire.
    pub async fn fetch_cluster_key(
        &self,
        node_name: &str,
        keypair: &cl_secret::NodeKeypair,
    ) -> Result<cl_secret::ClusterKey> {
        #[derive(Serialize)]
        struct Body<'a> {
            node: &'a str,
            public_key: String,
        }
        #[derive(Deserialize)]
        struct Wrapped {
            ephemeral_public: String,
            sealed: String,
            key_fingerprint: String,
        }

        let response = self
            .client
            .post(format!("{}/api/secrets/key/wrap", self.base))
            .bearer_auth(&self.token)
            .json(&Body {
                node: node_name,
                public_key: keypair.public_key_encoded(),
            })
            .send()
            .await
            .context("asking the cluster for its secret key")?;
        let wrapped: Wrapped = check(response)
            .await?
            .json()
            .await
            .context("the wrapped key the peer returned does not parse")?;

        let key = cl_secret::WrappedKey {
            ephemeral_public: wrapped.ephemeral_public,
            sealed: cl_secret::Sealed::from_blob(wrapped.sealed),
        }
        .unwrap_with(keypair, node_name)
        .context("the key the peer returned does not open with this node's keypair")?;
        if key.fingerprint() != wrapped.key_fingerprint {
            bail!("the unwrapped cluster key does not match the fingerprint the peer reported");
        }
        Ok(key)
    }
}

/// Turn a response into an error carrying what the api actually said.
async fn check(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }

    let leader = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = response.text().await.unwrap_or_default();

    match status {
        StatusCode::UNAUTHORIZED => {
            bail!("the cluster rejected the api key. Pass a valid one with --token or --token-file")
        }
        StatusCode::FORBIDDEN => {
            bail!("that api key is not an admin key, so it cannot join a node or fetch the cluster key")
        }
        StatusCode::SERVICE_UNAVAILABLE => bail!(
            "the cluster has no leader right now, so it cannot accept the join. {}",
            match leader {
                Some(leader) => format!("Try again through {leader}"),
                None => "Try again once a manager quorum is up".to_string(),
            }
        ),
        _ => bail!("the cluster answered {status}: {}", body.trim()),
    }
}

fn base_url(address: &str) -> String {
    let address = address.trim_end_matches('/');
    if address.starts_with("https://") || address.starts_with("http://") {
        return address.to_string();
    }
    if has_explicit_port(address) {
        return format!("https://{address}");
    }
    format!("https://{address}:{DEFAULT_API_PORT}")
}

/// A colon means a port, except inside a bare ipv6 literal, which has several.
fn has_explicit_port(address: &str) -> bool {
    match address.rfind(':') {
        Some(at) => {
            address[at + 1..].chars().all(|c| c.is_ascii_digit()) && !address[at + 1..].is_empty()
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::internal::msgs::codec::{Codec, Reader};

    #[test]
    fn a_bare_host_gets_https_and_the_default_port() {
        assert_eq!(base_url("10.10.0.1"), "https://10.10.0.1:8443");
        assert_eq!(
            base_url("n1.int.example.com"),
            "https://n1.int.example.com:8443"
        );
    }

    #[test]
    fn an_explicit_port_or_url_is_left_alone() {
        assert_eq!(base_url("10.10.0.1:8443"), "https://10.10.0.1:8443");
        assert_eq!(base_url("https://n1:8443/"), "https://n1:8443");
    }

    #[test]
    fn an_ipv6_literal_keeps_its_own_port() {
        assert_eq!(base_url("[fd00::1]"), "https://[fd00::1]:8443");
        assert_eq!(base_url("[fd00::1]:8443"), "https://[fd00::1]:8443");
    }

    #[test]
    fn a_fingerprint_is_the_hex_sha256_of_the_certificate() {
        // Known SHA-256 of the empty input.
        let expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let printed = fingerprint(b"").replace(':', "");
        assert_eq!(printed, expected);
    }

    #[test]
    fn fingerprints_compare_past_separators_and_case() {
        assert!(same_fingerprint("AA:BB:CC", "aabbcc"));
        assert!(same_fingerprint("aa bb cc", "AA-BB-CC"));
        assert!(!same_fingerprint("aabbcc", "aabbcd"));
    }

    #[test]
    fn a_pinned_verifier_refuses_a_certificate_that_is_not_the_pinned_one() {
        let verifier = PinnedVerifier {
            expected: Some(fingerprint(b"the real one")),
            seen: Arc::new(Mutex::new(None)),
        };
        let name = ServerName::try_from("n1.example.com").unwrap();

        let good = verifier.verify_server_cert(
            &CertificateDer::from(b"the real one".to_vec()),
            &[],
            &name,
            &[],
            UnixTime::now(),
        );
        let bad = verifier.verify_server_cert(
            &CertificateDer::from(b"an impostor".to_vec()),
            &[],
            &name,
            &[],
            UnixTime::now(),
        );

        assert!(good.is_ok());
        assert!(bad.is_err());
    }

    #[test]
    fn the_verifier_checks_handshake_signatures_instead_of_asserting_them() {
        let verifier = PinnedVerifier {
            expected: None,
            seen: Arc::new(Mutex::new(None)),
        };
        assert!(!verifier.supported_verify_schemes().is_empty());

        // Not a certificate and not a signature: a real check must reject it.
        // Wire form: scheme 0x0403 (ecdsa_secp256r1_sha256), u16 length, signature.
        let wire = [0x04, 0x03, 0x00, 0x03, 1, 2, 3];
        let dss = DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap();
        let cert = CertificateDer::from(b"not a certificate".to_vec());
        assert!(verifier
            .verify_tls13_signature(b"msg", &cert, &dss)
            .is_err());
        assert!(verifier
            .verify_tls12_signature(b"msg", &cert, &dss)
            .is_err());
    }

    #[test]
    fn without_a_pin_the_certificate_is_accepted_and_its_fingerprint_recorded() {
        let seen = Arc::new(Mutex::new(None));
        let verifier = PinnedVerifier {
            expected: None,
            seen: seen.clone(),
        };
        let name = ServerName::try_from("n1.example.com").unwrap();

        let result = verifier.verify_server_cert(
            &CertificateDer::from(b"whatever".to_vec()),
            &[],
            &name,
            &[],
            UnixTime::now(),
        );

        assert!(result.is_ok());
        assert_eq!(
            seen.lock().as_deref(),
            Some(fingerprint(b"whatever").as_str())
        );
    }
}
