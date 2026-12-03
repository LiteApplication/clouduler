use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::cookie::CookieJar;

use crate::error::ApiError;
use crate::server::AppState;

use super::keys::{self, ApiKeyStore};
use super::session::COOKIE_NAME;
use super::{Identity, Role};

impl FromRequestParts<AppState> for Identity {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(header) = parts.headers.get(axum::http::header::AUTHORIZATION) {
            let value = header
                .to_str()
                .map_err(|_| ApiError::Unauthenticated("malformed authorization header".into()))?;
            if let Some((id, secret)) = keys::parse_authorization_header(value) {
                let cluster_state = state.cluster.snapshot().await;
                let store = ApiKeyStore::load(&cluster_state);
                return keys::verify(&store, id, secret)
                    .map(|record| Identity {
                        subject: record.id.clone(),
                        username: record.name.clone().unwrap_or_else(|| record.id.clone()),
                        role: Role::Admin,
                    })
                    .ok_or_else(|| ApiError::Unauthenticated("invalid api key".into()));
            }
            return Err(ApiError::Unauthenticated(
                "malformed authorization header".into(),
            ));
        }

        let jar = CookieJar::from_headers(&parts.headers);
        if let Some(cookie) = jar.get(COOKIE_NAME) {
            if let Some(identity) = state.sessions.get(cookie.value()).await {
                check_csrf(&parts.method, &parts.headers)?;
                return Ok(identity);
            }
        }

        Err(ApiError::Unauthenticated("no credentials presented".into()))
    }
}

/// A cookie is sent by the browser on any same-site request, so a state-changing request
/// authenticated by one must provably come from this origin. Bearer keys and the internal
/// HMAC are attached by the caller on purpose and need no such check.
///
/// `Sec-Fetch-Site` decides when present; otherwise the `Origin` host must equal `Host`.
/// A request with neither header is not from a browser's cross-site machinery (browsers
/// always send `Origin` on non-safe methods), so it passes.
pub(crate) fn check_csrf(
    method: &axum::http::Method,
    headers: &axum::http::HeaderMap,
) -> Result<(), ApiError> {
    use axum::http::Method;
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    let denied = || ApiError::Forbidden("cross-site request refused".into());
    if let Some(site) = headers.get("sec-fetch-site") {
        return match site.to_str() {
            Ok("same-origin") | Ok("none") => Ok(()),
            _ => Err(denied()),
        };
    }
    let Some(origin) = headers.get(axum::http::header::ORIGIN) else {
        return Ok(());
    };
    let origin = origin.to_str().map_err(|_| denied())?;
    let origin_host = origin
        .split_once("://")
        .map(|(_, h)| h)
        .ok_or_else(denied)?;
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(denied)?;
    if origin_host.eq_ignore_ascii_case(host) {
        Ok(())
    } else {
        Err(denied())
    }
}

/// Rejects a viewer with 403; use on every admin-only route so a viewer never reaches code that might leak a secret value.
pub struct RequireAdmin(pub Identity);

impl FromRequestParts<AppState> for RequireAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let identity = Identity::from_request_parts(parts, state).await?;
        if identity.role.is_admin() {
            Ok(RequireAdmin(identity))
        } else {
            Err(ApiError::Forbidden("admin role required".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_role_passes_the_require_admin_check() {
        assert!(Role::Admin.is_admin());
        assert!(!Role::Viewer.is_admin());
    }

    fn headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn csrf_check_follows_fetch_metadata_then_origin() {
        use axum::http::Method;
        let post = Method::POST;
        assert!(check_csrf(&Method::GET, &headers(&[("sec-fetch-site", "cross-site")])).is_ok());
        for site in ["same-origin", "none"] {
            assert!(check_csrf(&post, &headers(&[("sec-fetch-site", site)])).is_ok());
        }
        for site in ["same-site", "cross-site"] {
            assert!(check_csrf(&post, &headers(&[("sec-fetch-site", site)])).is_err());
        }
        // Fetch metadata wins over a matching origin.
        assert!(check_csrf(
            &post,
            &headers(&[
                ("sec-fetch-site", "same-site"),
                ("origin", "https://a.example"),
                ("host", "a.example"),
            ])
        )
        .is_err());
        let ok = headers(&[
            ("origin", "https://cloud.example:8443"),
            ("host", "cloud.example:8443"),
        ]);
        assert!(check_csrf(&post, &ok).is_ok());
        let sibling = headers(&[
            ("origin", "https://blog.example"),
            ("host", "cloud.example"),
        ]);
        assert!(check_csrf(&post, &sibling).is_err());
        assert!(check_csrf(
            &post,
            &headers(&[("origin", "null"), ("host", "cloud.example")])
        )
        .is_err());
        assert!(check_csrf(&post, &headers(&[])).is_ok());
    }
}
