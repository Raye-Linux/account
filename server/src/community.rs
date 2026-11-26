//! Signing in to Raye Community with the Raye account.
//!
//! Raye Community is a separate server. It never sees a password, a cookie
//! or an access token of this site: it receives a short ticket, signed here
//! with an ed25519 key whose public half it holds, that says "this visitor is
//! account <uuid>, named <name>", for the next two minutes, once.
//!
//! The hand-off, all top-level navigations:
//!   1. community /auth/start       sets a state cookie on its own site and
//!                                  sends the visitor to
//!   2. /account/community/ticket?state=<s>   (this file). Signed out: the
//!                                  sign-in page first, which comes back here
//!                                  without the state, so we send the visitor
//!                                  back to step 1 to get a fresh one.
//!   3. community /auth/callback#ticket=<t>   the fragment never reaches a
//!                                  server log; the page posts it, and the
//!                                  community server checks the signature,
//!                                  the audience, the expiry, the nonce, and
//!                                  that the state is the one in its cookie.
//!
//! Ticket: "rc1." + b64url(payload) + "." + b64url(signature), the signature
//! being over "raye-community-ticket-v1." + b64url(payload). Payload:
//! {"aud":"raye-community","sub":uuid,"name":str,"state":str,"iat":s,"exp":s,"nonce":str,
//!  "role":"member"|"moderator"|"staff","badges":[str]}
//! The role is the account's own (migration 0008): Raye Community takes it
//! from the ticket at every sign-in, so there is one place that decides it.

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::web::MaybeWeb;
use crate::Shared;
use raye_account_common::random_token;

pub const AUDIENCE: &str = "raye-community";
pub const SIGNED_PREFIX: &str = "raye-community-ticket-v1.";
pub const TICKET_TTL_SECS: i64 = 120;

#[derive(Clone)]
pub struct CommunityIssuer {
    pub key: SigningKey,
    /// The community site, https (or loopback), without a trailing slash.
    pub url: String,
}

impl std::fmt::Debug for CommunityIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunityIssuer").field("key", &"<redacted>").field("url", &self.url).finish()
    }
}

impl CommunityIssuer {
    pub fn from_env(key: Option<String>, url: Option<String>) -> Result<Option<CommunityIssuer>, String> {
        match (key, url) {
            (None, None) => Ok(None),
            (Some(k), Some(u)) => {
                let bytes = URL_SAFE_NO_PAD.decode(k.trim()).map_err(|_| "RAYE_ACCOUNT_COMMUNITY_KEY: not base64url")?;
                let seed: [u8; 32] =
                    bytes.try_into().map_err(|_| "RAYE_ACCOUNT_COMMUNITY_KEY: want 32 bytes as base64url")?;
                let url = u.trim_end_matches('/').to_owned();
                if !crate::config::base_url_ok(&url) {
                    return Err(format!("RAYE_ACCOUNT_COMMUNITY_URL: {url} is not https (or loopback)"));
                }
                Ok(Some(CommunityIssuer { key: SigningKey::from_bytes(&seed), url }))
            }
            _ => Err("RAYE_ACCOUNT_COMMUNITY_KEY and RAYE_ACCOUNT_COMMUNITY_URL go together".into()),
        }
    }

    pub fn ticket(&self, account: Uuid, name: &str, state: &str, now: i64, role: &str, badges: &[String]) -> String {
        let payload = serde_json::json!({
            "aud": AUDIENCE,
            "sub": account,
            "name": name,
            "state": state,
            "iat": now,
            "exp": now + TICKET_TTL_SECS,
            "nonce": random_token(),
            "role": role,
            "badges": badges,
        });
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let sig = self.key.sign(format!("{SIGNED_PREFIX}{body}").as_bytes());
        format!("rc1.{body}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }
}

/// The same rule as the OAuth state: it lands in a URL.
/// The form-action sources of a page: browsers apply form-action to the
/// redirects that follow a form, and the sign-in form that started from
/// the community ends there.
pub fn form_targets(app: &Shared, base: &str) -> String {
    match app.config.community.as_ref() {
        Some(c) => format!("{base} {}", c.url),
        None => base.to_owned(),
    }
}

fn state_ok(s: &str) -> bool {
    (16..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
pub struct TicketQuery {
    state: Option<String>,
}

/// `GET /account/community/ticket?state=...`
pub async fn ticket(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Query(q): Query<TicketQuery>) -> Response {
    let Some(issuer) = app.config.community.as_ref() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let Some(w) = who else {
        return Redirect::to("/signin?next=/account/community/ticket").into_response();
    };
    let to = match q.state.filter(|s| state_ok(s)) {
        // Back from the sign-in page, or a hand-made link: start over on the
        // community side, which makes a state the visitor's browser holds.
        None => format!("{}/auth/start", issuer.url),
        Some(state) => {
            let badges = match crate::profile::badges_of(&app, w.account_id).await {
                Ok(b) => b,
                Err(e) => return e.into_response(),
            };
            let t = issuer.ticket(w.account_id, &w.name, &state, OffsetDateTime::now_utc().unix_timestamp(), &w.role, &badges);
            format!("{}/auth/callback#ticket={t}", issuer.url)
        }
    };
    let mut res = Redirect::to(&to).into_response();
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    fn issuer() -> CommunityIssuer {
        CommunityIssuer { key: SigningKey::from_bytes(&[7u8; 32]), url: "https://community.rayelinux.com".into() }
    }

    #[test]
    fn a_ticket_verifies_with_the_public_key_and_names_the_account() {
        let i = issuer();
        let id = Uuid::new_v4();
        let t = i.ticket(id, "Ana <b>", "state-0123456789abcdef", 1000, "moderator", &["og-tester".into()]);
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "rc1");
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        i.key.verifying_key().verify(format!("{SIGNED_PREFIX}{}", parts[1]).as_bytes(), &sig).unwrap();
        let p: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(p["aud"], AUDIENCE);
        assert_eq!(p["sub"], id.to_string());
        assert_eq!(p["name"], "Ana <b>");
        assert_eq!(p["exp"], 1000 + TICKET_TTL_SECS);
        assert_eq!(p["role"], "moderator");
        assert_eq!(p["badges"], serde_json::json!(["og-tester"]));
        assert_ne!(i.ticket(id, "Ana", "state-0123456789abcdef", 1000, "member", &[]), i.ticket(id, "Ana", "state-0123456789abcdef", 1000, "member", &[]), "nonce");
    }

    #[test]
    fn the_key_is_never_printed() {
        let shown = format!("{:?}", issuer());
        assert!(shown.contains("<redacted>") && !shown.contains("7, 7"), "{shown}");
    }

    #[test]
    fn half_a_configuration_is_refused() {
        assert!(CommunityIssuer::from_env(None, None).unwrap().is_none());
        assert!(CommunityIssuer::from_env(Some(URL_SAFE_NO_PAD.encode([1u8; 32])), None).is_err());
        assert!(CommunityIssuer::from_env(Some("short".into()), Some("https://c.example".into())).is_err());
        assert!(CommunityIssuer::from_env(Some(URL_SAFE_NO_PAD.encode([1u8; 32])), Some("http://c.example".into())).is_err());
        let ok = CommunityIssuer::from_env(Some(URL_SAFE_NO_PAD.encode([1u8; 32])), Some("https://c.example/".into())).unwrap().unwrap();
        assert_eq!(ok.url, "https://c.example");
    }
}
