//! The hand-off to Raye Community: a signed, short, single-account ticket,
//! only for a signed-in visitor, only to the configured community site.

#[allow(dead_code)]
mod common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use ed25519_dalek::{Signature, SigningKey, Verifier};
use raye_account_server::community::{CommunityIssuer, SIGNED_PREFIX};

const COMMUNITY: &str = "https://community.rayelinux.com";

async fn get(app: &App, uri: &str, cookie: &str) -> (StatusCode, axum::http::HeaderMap) {
    let req = Request::get(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
    let (s, h, _) = app.call(req).await;
    (s, h)
}

fn location(h: &axum::http::HeaderMap) -> String {
    h[header::LOCATION].to_str().unwrap().to_owned()
}

/// Signs up (the API way) then signs in on the website, as tests/web.rs does.
async fn web_session(app: &App, email: &str) -> String {
    sign_up(app, email, "Bureau").await;
    let (_, page) = app.page("/signin").await;
    let mut f: Vec<(String, String)> = vec![("action".into(), "password".into())];
    for k in ["next", "ts", "mac"] {
        f.push((k.into(), hidden(&page, k)));
    }
    f.push(("email".into(), email.into()));
    f.push(("password".into(), PASSWORD.into()));
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, _, page) = app.form("/signin", &refs).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let code = email_code_in_last_letter(app, email);
    let mut f: Vec<(String, String)> = vec![("action".into(), "emailcode".into()), ("code".into(), code)];
    for k in ["next", "ts", "mac", "account"] {
        if page.contains(&format!("name=\"{k}\" value=\"")) {
            f.push((k.into(), hidden(&page, k)));
        }
    }
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, h, page) = app.form("/signin", &refs).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    h.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn the_ticket_page_is_off_until_configured() {
    let Some(app) = app().await else { return };
    let (s, _) = get(&app, "/account/community/ticket?state=state-0123456789abcdef", "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_signed_in_visitor_is_sent_back_with_a_ticket_for_their_account() {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let k2 = key.clone();
    let Some(app) = app_with(move |c| c.community = Some(CommunityIssuer::community(k2, COMMUNITY.into()))).await else { return };

    // Signed out: to the sign-in page, which comes back here.
    let (s, h) = get(&app, "/account/community/ticket?state=state-0123456789abcdef", "").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin?next=%2Faccount%2Fcommunity%2Fticket");

    let cookie = web_session(&app, "ana@example.com").await;
    // No (or a bad) state: start over on the community side, no ticket.
    for q in ["", "?state=short", "?state=state-0123456789abcdef%0D%0Ax"] {
        let (s, h) = get(&app, &format!("/account/community/ticket{q}"), &cookie).await;
        assert_eq!(s, StatusCode::SEE_OTHER, "{q}");
        assert_eq!(location(&h), format!("{COMMUNITY}/auth/start"), "{q}");
    }
    let (s, h) = get(&app, "/account/community/ticket?state=state-0123456789abcdef", &cookie).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    let to = location(&h);
    let t = to.strip_prefix(&format!("{COMMUNITY}/auth/callback#ticket=")).expect(&to);
    let p: Vec<&str> = t.split('.').collect();
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(p[2]).unwrap()).unwrap();
    key.verifying_key().verify(format!("{SIGNED_PREFIX}{}", p[1]).as_bytes(), &sig).expect("signed by the key");
    let body: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p[1]).unwrap()).unwrap();
    let (id,): (uuid::Uuid,) =
        sqlx::query_as("SELECT id FROM accounts WHERE email = 'ana@example.com'").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(body["sub"], id.to_string());
    assert_eq!(body["name"], "Ana Tremblay");
    assert_eq!(body["state"], "state-0123456789abcdef");
    assert_eq!(body["aud"], "raye-community");
    app.db.drop_db().await;
}

/// Browsers apply form-action to the redirects that follow a form: the
/// sign-in form that ends on the community site has to name it, or the
/// browser stops at the last account page.
#[tokio::test]
async fn sign_in_pages_let_the_form_end_on_the_community_site() {
    let csp_of = |h: &axum::http::HeaderMap| h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_owned();
    let form_action = |csp: &str| csp.split(';').map(str::trim).find(|d| d.starts_with("form-action")).unwrap().to_owned();

    let Some(plain) = app().await else { return };
    let (_, h) = get(&plain, "/signin?next=/account/community/ticket", "").await;
    assert!(!form_action(&csp_of(&h)).contains("community"), "off until configured");
    plain.db.drop_db().await;

    let key = SigningKey::from_bytes(&[9u8; 32]);
    let Some(app) = app_with(move |c| c.community = Some(CommunityIssuer::community(key, COMMUNITY.into()))).await else { return };
    let (_, h) = get(&app, "/signin?next=/account/community/ticket", "").await;
    assert_eq!(form_action(&csp_of(&h)), format!("form-action 'self' {COMMUNITY}"));

    // The code page, where the last form of the sign-in is.
    sign_up(&app, "ben@example.com", "Bureau").await;
    let (_, page) = app.page("/signin?next=/account/community/ticket").await;
    let mut f: Vec<(String, String)> = vec![("action".into(), "password".into())];
    for k in ["next", "ts", "mac"] {
        f.push((k.into(), hidden(&page, k)));
    }
    f.push(("email".into(), "ben@example.com".into()));
    f.push(("password".into(), PASSWORD.into()));
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, h, page) = app.form("/signin", &refs).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(page.contains("name=\"code\""), "{page}");
    assert!(form_action(&csp_of(&h)).contains(COMMUNITY), "{}", csp_of(&h));
    app.db.drop_db().await;
}
