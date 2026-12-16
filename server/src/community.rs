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
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::Error;
use crate::tokens::AuthDevice;
use crate::web::MaybeWeb;
use crate::Shared;
use raye_account_common::random_token;

pub const AUDIENCE: &str = "raye-community";
pub const SIGNED_PREFIX: &str = "raye-community-ticket-v1.";
pub const TICKET_TTL_SECS: i64 = 120;

pub const AVATAR_AUDIENCE: &str = "raye-community-avatar";
pub const AVATAR_SIGNED_PREFIX: &str = "raye-community-avatar-v1.";
pub const AVATAR_TTL_SECS: i64 = 300;

/// The Raye Team panel of rayelinux.com signs in the same way, with its own
/// key and audience: a Community ticket never opens the panel.
pub const STAFF_AUDIENCE: &str = "raye-staff";
pub const STAFF_SIGNED_PREFIX: &str = "raye-staff-ticket-v1.";

/// rayelinux.com itself (reviews of Raye Linux): its own key and audience too,
/// so a site ticket opens neither Community nor the panel.
pub const SITE_AUDIENCE: &str = "raye-site";
pub const SITE_SIGNED_PREFIX: &str = "raye-site-ticket-v1.";

#[derive(Clone)]
pub struct CommunityIssuer {
    pub key: SigningKey,
    /// The community site, https (or loopback), without a trailing slash.
    pub url: String,
    pub aud: &'static str,
    pub prefix: &'static str,
    /// where the visitor goes: `<url><start>` to begin, `<url><callback>#ticket=` at the end
    pub start: &'static str,
    pub callback: &'static str,
}

impl std::fmt::Debug for CommunityIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunityIssuer").field("key", &"<redacted>").field("url", &self.url).finish()
    }
}

impl CommunityIssuer {
    /// The Raye Community issuer from a key already read.
    pub fn community(key: SigningKey, url: String) -> CommunityIssuer {
        CommunityIssuer { key, url, aud: AUDIENCE, prefix: SIGNED_PREFIX, start: "/auth/start", callback: "/auth/callback" }
    }

    pub fn from_env(key: Option<String>, url: Option<String>) -> Result<Option<CommunityIssuer>, String> {
        Self::read(key, url, "RAYE_ACCOUNT_COMMUNITY", AUDIENCE, SIGNED_PREFIX, "/auth/start", "/auth/callback")
    }

    /// RAYE_ACCOUNT_STAFF_KEY / RAYE_ACCOUNT_STAFF_URL: the Raye Team panel.
    pub fn staff_from_env(key: Option<String>, url: Option<String>) -> Result<Option<CommunityIssuer>, String> {
        Self::read(key, url, "RAYE_ACCOUNT_STAFF", STAFF_AUDIENCE, STAFF_SIGNED_PREFIX,
                   "/api/staff/auth/start", "/api/staff/auth/callback")
    }

    /// RAYE_ACCOUNT_SITE_KEY / RAYE_ACCOUNT_SITE_URL: sign-in on rayelinux.com.
    pub fn site_from_env(key: Option<String>, url: Option<String>) -> Result<Option<CommunityIssuer>, String> {
        Self::read(key, url, "RAYE_ACCOUNT_SITE", SITE_AUDIENCE, SITE_SIGNED_PREFIX,
                   "/api/site/auth/start", "/api/site/auth/callback")
    }

    fn read(key: Option<String>, url: Option<String>, var: &str, aud: &'static str, prefix: &'static str,
            start: &'static str, callback: &'static str) -> Result<Option<CommunityIssuer>, String> {
        match (key, url) {
            (None, None) => Ok(None),
            (Some(k), Some(u)) => {
                let bytes = URL_SAFE_NO_PAD.decode(k.trim()).map_err(|_| format!("{var}_KEY: not base64url"))?;
                let seed: [u8; 32] =
                    bytes.try_into().map_err(|_| format!("{var}_KEY: want 32 bytes as base64url"))?;
                let url = u.trim_end_matches('/').to_owned();
                if !crate::config::base_url_ok(&url) {
                    return Err(format!("{var}_URL: {url} is not https (or loopback)"));
                }
                Ok(Some(CommunityIssuer { key: SigningKey::from_bytes(&seed), url, aud, prefix, start, callback }))
            }
            _ => Err(format!("{var}_KEY and {var}_URL go together")),
        }
    }

    pub fn ticket(&self, account: Uuid, name: &str, state: &str, now: i64, role: &str, badges: &[String]) -> String {
        self.ticket_with_avatar(account, name, state, now, role, badges, None)
    }

    pub fn avatar_token(&self, account: Uuid, etag: &str, now: i64) -> String {
        let payload = serde_json::json!({
            "aud": AVATAR_AUDIENCE,
            "sub": account,
            "etag": etag,
            "iat": now,
            "exp": now + AVATAR_TTL_SECS,
        });
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let sig = self.key.sign(format!("{AVATAR_SIGNED_PREFIX}{body}").as_bytes());
        format!("av1.{body}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    pub fn verify_avatar_token(&self, raw: &str, now: i64) -> Option<(Uuid, String)> {
        if raw.len() > 2048 {
            return None;
        }
        let mut parts = raw.split('.');
        let (Some("av1"), Some(body), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
        let sig = Signature::from_slice(&sig).ok()?;
        self.key.verifying_key().verify_strict(format!("{AVATAR_SIGNED_PREFIX}{body}").as_bytes(), &sig).ok()?;
        #[derive(Deserialize)]
        struct AvatarClaims {
            aud: String,
            sub: Uuid,
            etag: String,
            iat: i64,
            exp: i64,
        }
        let claims: AvatarClaims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
        if claims.aud != AVATAR_AUDIENCE || claims.iat > now + 30 || claims.exp < now - 30 {
            return None;
        }
        Some((claims.sub, claims.etag))
    }

    pub fn ticket_with_avatar(
        &self,
        account: Uuid,
        name: &str,
        state: &str,
        now: i64,
        role: &str,
        badges: &[String],
        avatar_etag: Option<&str>,
    ) -> String {
        self.ticket_full(account, name, state, now, role, badges, avatar_etag, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ticket_full(
        &self,
        account: Uuid,
        name: &str,
        state: &str,
        now: i64,
        role: &str,
        badges: &[String],
        avatar_etag: Option<&str>,
        email: Option<&str>,
        raye_os: Option<&RayeOsSummary>,
    ) -> String {
        let mut payload = serde_json::json!({
            "aud": self.aud,
            "sub": account,
            "name": name,
            "state": state,
            "iat": now,
            "exp": now + TICKET_TTL_SECS,
            "nonce": random_token(),
            "role": role,
            "badges": badges,
        });
        if self.aud == AUDIENCE {
            if let Some(etag) = avatar_etag {
                payload["avatar_etag"] = serde_json::Value::String(etag.to_owned());
                payload["avatar_token"] = serde_json::Value::String(self.avatar_token(account, etag, now));
            }
        }
        if self.aud == SITE_AUDIENCE {
            if let Some(addr) = email {
                payload["email"] = serde_json::Value::String(addr.to_owned());
            }
            if let Some(os) = raye_os {
                payload["raye_os"] = serde_json::json!(os);
            }
        }
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let sig = self.key.sign(format!("{}{body}", self.prefix).as_bytes());
        format!("rc1.{body}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }
}

/// Compact Raye Linux usage summary from the existing `devices` table (zero
/// trackers): how many Raye PCs are synced, when the latest synced, and its
/// reported `raye_version`.
#[derive(Clone, Debug, Serialize)]
pub struct RayeOsSummary {
    pub devices: i64,
    pub last_seen: Option<i64>,
    pub version: Option<String>,
}

/// The same rule as the OAuth state: it lands in a URL.
/// The form-action sources of a page: browsers apply form-action to the
/// redirects that follow a form, and the sign-in form that started from
/// the community ends there.
pub fn form_targets(app: &Shared, base: &str) -> String {
    let mut out = base.to_owned();
    for c in [app.config.community.as_ref(), app.config.staff.as_ref(), app.config.site.as_ref()]
        .into_iter()
        .flatten() {
        out.push(' ');
        out.push_str(&c.url);
    }
    out
}

fn state_ok(s: &str) -> bool {
    (16..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
pub struct TicketQuery {
    state: Option<String>,
    prompt: Option<String>,
    screen: Option<String>,
    email: Option<String>,
}

#[derive(Deserialize)]
pub struct ApiTicketBody {
    state: String,
}

#[derive(Serialize)]
pub struct ApiTicketReply {
    ticket: String,
}

/// `POST /v1/community/ticket`: issues a one-time Community sign-in ticket for
/// a desktop Raye Account session (Bearer token), bound to `state`.
pub async fn api_ticket(
    State(app): State<Shared>,
    auth: AuthDevice,
    Json(body): Json<ApiTicketBody>,
) -> crate::error::Result<Json<ApiTicketReply>> {
    let Some(issuer) = app.config.community.as_ref() else {
        return Err(Error::NotFound);
    };
    if !state_ok(&body.state) {
        return Err(Error::BadRequest("bad_state"));
    }
    let (name, role, avatar_etag): (String, String, Option<String>) = sqlx::query_as(
        "SELECT display_name, role, avatar_etag FROM accounts WHERE id = $1",
    )
    .bind(auth.account_id)
    .fetch_optional(&app.db)
    .await?
    .ok_or(Error::Unauthorized)?;
    let badges = crate::profile::badges_of(&app, auth.account_id).await?;
    let ticket = issuer.ticket_with_avatar(
        auth.account_id,
        &name,
        &body.state,
        OffsetDateTime::now_utc().unix_timestamp(),
        &role,
        &badges,
        avatar_etag.as_deref(),
    );
    Ok(Json(ApiTicketReply { ticket }))
}

fn cors_headers(res: &mut Response, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        let h = res.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, OPTIONS"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization"));
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
}

/// `OPTIONS /v1/community/avatar`: CORS preflight for Raye Community.
pub async fn avatar_preflight(State(app): State<Shared>) -> Response {
    let Some(issuer) = app.config.community.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut res = StatusCode::NO_CONTENT.into_response();
    cors_headers(&mut res, &issuer.url);
    res
}

/// `GET /v1/community/avatar`: serves the Raye Account PNG to Raye Community
/// using the short-lived `av1.*` bearer token issued inside a sign-in ticket.
/// Works even when the account's public profile is disabled.
pub async fn avatar(State(app): State<Shared>, headers: HeaderMap) -> Response {
    let Some(issuer) = app.config.community.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let err = |status: StatusCode| {
        let mut res = status.into_response();
        cors_headers(&mut res, &issuer.url);
        res
    };
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return err(StatusCode::UNAUTHORIZED);
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let Some((account_id, expected_etag)) = issuer.verify_avatar_token(raw.trim(), now) else {
        return err(StatusCode::UNAUTHORIZED);
    };
    let row: std::result::Result<Option<(Option<Vec<u8>>, Option<String>)>, _> =
        sqlx::query_as("SELECT avatar_png, avatar_etag FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&app.db)
            .await;
    let Ok(Some((Some(png), Some(etag)))) = row else {
        return err(StatusCode::NOT_FOUND);
    };
    if etag != expected_etag {
        return err(StatusCode::NOT_FOUND);
    }
    let mut res = (
        [
            (header::CONTENT_TYPE, "image/png".to_owned()),
            (header::ETAG, format!("\"{etag}\"")),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        png,
    )
        .into_response();
    cors_headers(&mut res, &issuer.url);
    res
}

/// `GET /account/community/ticket?state=...`
pub async fn ticket(State(app): State<Shared>, who: MaybeWeb, q: Query<TicketQuery>) -> Response {
    let issuer = app.config.community.clone();
    hand_off(app, issuer, "/account/community/ticket", who, q).await
}

/// `GET /account/staff/ticket?state=...`: the Raye Team panel of rayelinux.com
pub async fn staff_ticket(State(app): State<Shared>, who: MaybeWeb, q: Query<TicketQuery>) -> Response {
    let issuer = app.config.staff.clone();
    hand_off(app, issuer, "/account/staff/ticket", who, q).await
}

/// `GET /account/site/ticket?state=...`: sign-in on rayelinux.com (reviews)
pub async fn site_ticket(State(app): State<Shared>, who: MaybeWeb, q: Query<TicketQuery>) -> Response {
    let issuer = app.config.site.clone();
    hand_off(app, issuer, "/account/site/ticket", who, q).await
}

async fn hand_off(app: Shared, issuer: Option<CommunityIssuer>, here: &str, MaybeWeb(who): MaybeWeb,
                  Query(q): Query<TicketQuery>) -> Response {
    let Some(issuer) = issuer.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(w) = who else {
        if q.prompt.as_deref() == Some("none") {
            let mut res = Redirect::to(&format!("{}{}#silent=1", issuer.url, issuer.callback)).into_response();
            let h = res.headers_mut();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            return res;
        }
        let base = if q.screen.as_deref() == Some("signup")
            && (here == "/account/site/ticket" || here == "/account/community/ticket")
        {
            "/signup"
        } else {
            "/signin"
        };
        let mut location = format!("{base}?next={}", crate::pages::urlencode(here));
        if let Some(email) = q.email.as_deref().and_then(crate::oauth::normalize_email) {
            location.push_str("&email=");
            location.push_str(&crate::pages::urlencode(&email));
        }
        return Redirect::to(&location).into_response();
    };
    let to = match q.state.filter(|s| state_ok(s)) {
        // Back from the sign-in page, or a hand-made link: start over on the
        // community side, which makes a state the visitor's browser holds.
        None => format!("{}{}", issuer.url, issuer.start),
        Some(state) => {
            let badges = match crate::profile::badges_of(&app, w.account_id).await {
                Ok(b) => b,
                Err(e) => return e.into_response(),
            };
            let avatar_etag: Option<String> = match sqlx::query_scalar("SELECT avatar_etag FROM accounts WHERE id = $1")
                .bind(w.account_id)
                .fetch_optional(&app.db)
                .await
            {
                Ok(v) => v.flatten(),
                Err(e) => return crate::error::Error::from(e).into_response(),
            };
            let raye_os = if issuer.aud == SITE_AUDIENCE {
                let row: std::result::Result<(i64, Option<OffsetDateTime>, Option<String>), _> = sqlx::query_as(
                    "SELECT count(*)::bigint,
                            max(last_seen_at),
                            (SELECT raye_version FROM devices WHERE account_id = $1 ORDER BY last_seen_at DESC LIMIT 1)
                       FROM devices
                      WHERE account_id = $1",
                )
                .bind(w.account_id)
                .fetch_one(&app.db)
                .await;
                match row {
                    Ok((devices, last_seen, version)) => Some(RayeOsSummary {
                        devices,
                        last_seen: last_seen.map(|t| t.unix_timestamp()),
                        version,
                    }),
                    Err(e) => return crate::error::Error::from(e).into_response(),
                }
            } else {
                None
            };
            let t = issuer.ticket_full(
                w.account_id,
                &w.name,
                &state,
                OffsetDateTime::now_utc().unix_timestamp(),
                &w.role,
                &badges,
                avatar_etag.as_deref(),
                (issuer.aud == SITE_AUDIENCE).then_some(w.email.as_str()),
                raye_os.as_ref(),
            );
            format!("{}{}#ticket={t}", issuer.url, issuer.callback)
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
        CommunityIssuer::from_env(Some(URL_SAFE_NO_PAD.encode([7u8; 32])), Some("https://community.rayelinux.com".into()))
            .unwrap()
            .unwrap()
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
    fn a_staff_ticket_has_its_own_audience_and_prefix() {
        let i = CommunityIssuer::staff_from_env(Some(URL_SAFE_NO_PAD.encode([9u8; 32])), Some("https://www.rayelinux.com".into()))
            .unwrap()
            .unwrap();
        let t = i.ticket(Uuid::new_v4(), "Ana", "state-0123456789abcdef", 1000, "staff", &[]);
        let parts: Vec<&str> = t.split('.').collect();
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        i.key.verifying_key().verify(format!("{STAFF_SIGNED_PREFIX}{}", parts[1]).as_bytes(), &sig).unwrap();
        assert!(i.key.verifying_key().verify(format!("{SIGNED_PREFIX}{}", parts[1]).as_bytes(), &sig).is_err());
        let p: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(p["aud"], STAFF_AUDIENCE);
        assert_eq!(i.callback, "/api/staff/auth/callback");
    }

    #[test]
    fn a_site_ticket_opens_neither_the_panel_nor_community() {
        let i = CommunityIssuer::site_from_env(Some(URL_SAFE_NO_PAD.encode([7u8; 32])), Some("https://rayelinux.com".into()))
            .unwrap()
            .unwrap();
        let t = i.ticket(Uuid::new_v4(), "Ana", "state-0123456789abcdef", 1000, "member", &[]);
        let parts: Vec<&str> = t.split('.').collect();
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        i.key.verifying_key().verify(format!("{SITE_SIGNED_PREFIX}{}", parts[1]).as_bytes(), &sig).unwrap();
        for other in [SIGNED_PREFIX, STAFF_SIGNED_PREFIX] {
            assert!(i.key.verifying_key().verify(format!("{other}{}", parts[1]).as_bytes(), &sig).is_err());
        }
        let p: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(p["aud"], SITE_AUDIENCE);
        assert_eq!(i.callback, "/api/site/auth/callback");
    }

    #[test]
    fn a_site_ticket_carries_email_and_raye_os_only_for_site_audience() {
        let site = CommunityIssuer::site_from_env(Some(URL_SAFE_NO_PAD.encode([7u8; 32])), Some("https://rayelinux.com".into()))
            .unwrap()
            .unwrap();
        let os = RayeOsSummary { devices: 2, last_seen: Some(1_797_000_000), version: Some("1.0.26".into()) };
        let t = site.ticket_full(Uuid::new_v4(), "Ana", "state-0123456789abcdef", 1000, "member", &[], None, Some("ana@example.com"), Some(&os));
        let p: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(t.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(p["email"], "ana@example.com");
        assert_eq!(p["raye_os"]["devices"], 2);
        assert_eq!(p["raye_os"]["version"], "1.0.26");

        let comm = issuer();
        let tc = comm.ticket_full(Uuid::new_v4(), "Ana", "state-0123456789abcdef", 1000, "member", &[], None, Some("ana@example.com"), Some(&os));
        let pc: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(tc.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert!(pc.get("email").is_none(), "community ticket must not carry email");
        assert!(pc.get("raye_os").is_none(), "community ticket must not carry raye_os");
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

    #[test]
    fn avatar_token_verifies_and_expires() {
        let i = issuer();
        let id = Uuid::new_v4();
        let t = i.ticket_with_avatar(id, "Ana", "state-0123456789abcdef", 1000, "member", &[], Some("abc123etag"));
        let parts: Vec<&str> = t.split('.').collect();
        let p: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(p["avatar_etag"], "abc123etag");
        let av = p["avatar_token"].as_str().expect("avatar_token present");
        assert_eq!(i.verify_avatar_token(av, 1050), Some((id, "abc123etag".to_owned())));
        assert_eq!(i.verify_avatar_token(av, 1000 + AVATAR_TTL_SECS + 100), None);
        assert_eq!(i.verify_avatar_token("av1.bad.sig", 1050), None);
    }
}
