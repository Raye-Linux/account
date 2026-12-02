//! The admin panel: staff with a second step only, invisible to everyone
//! else, every action logged, a suspension that holds everywhere.

#[allow(dead_code)]
mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use common::*;
use serde_json::json;

async fn get(app: &App, uri: &str, cookie: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let req = Request::get(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
    let (s, h, b) = app.call(req).await;
    (s, h, String::from_utf8_lossy(&b).into_owned())
}

async fn post(app: &App, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> (StatusCode, axum::http::HeaderMap, String) {
    let body = fields.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&");
    let req = Request::post(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let (s, h, b) = app.call(req).await;
    (s, h, String::from_utf8_lossy(&b).into_owned())
}

fn session_cookie(h: &axum::http::HeaderMap) -> String {
    h.get(header::SET_COOKIE).expect("a session cookie").to_str().unwrap().split(';').next().unwrap().to_owned()
}

/// Signs in on the website (password, then the code by email).
async fn web_sign_in(app: &App, email: &str) -> String {
    let (_, _, page) = get(app, "/signin", "").await;
    let fields = |page: &str, action: &str, extra: Vec<(&str, String)>| {
        let mut v: Vec<(String, String)> = vec![("action".into(), action.into())];
        for k in ["next", "ts", "mac", "account"] {
            if page.contains(&format!("name=\"{k}\" value=\"")) {
                v.push((k.into(), hidden(page, k)));
            }
        }
        for (k, val) in extra {
            v.push((k.into(), val));
        }
        v
    };
    let f = fields(&page, "password", vec![("email", email.into()), ("password", PASSWORD.into())]);
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, _, page) = post(app, "/signin", "", &refs).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let code = email_code_in_last_letter(app, email);
    let f = fields(&page, "emailcode", vec![("code", code)]);
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (s, h, page) = post(app, "/signin", "", &refs).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    session_cookie(&h)
}

async fn csrf(app: &App, cookie: &str) -> String {
    let (_, _, page) = get(app, "/account/info", cookie).await;
    hidden(&page, "csrf")
}

async fn id_of(app: &App, email: &str) -> String {
    let (id,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM accounts WHERE email = $1").bind(email).fetch_one(&app.db.pool).await.unwrap();
    id.to_string()
}

/// A staff account with the authenticator app on, signed in on the website.
async fn staff(app: &App, email: &str) -> String {
    sign_up(app, email, "PC of the staff").await;
    let out = raye_account_server::role_command(&app.db.pool, &["set".into(), email.into(), "staff".into()]).await.unwrap();
    assert_eq!(out, format!("{email}: staff"));
    let cookie = web_sign_in(app, email).await;
    sqlx::query("UPDATE accounts SET totp_enabled = true WHERE email = $1").bind(email).execute(&app.db.pool).await.unwrap();
    cookie
}

#[tokio::test]
async fn the_panel_answers_like_a_missing_page_to_anyone_but_the_staff() {
    let Some(app) = app().await else { return };
    let missing = get(&app, "/account/no-such-page", "").await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    for uri in ["/account/admin", "/account/admin/log", "/account/admin/u/00000000-0000-0000-0000-000000000000"] {
        let (s, _, body) = get(&app, uri, "").await;
        assert_eq!((s, body.as_str()), (missing.0, missing.2.as_str()), "signed out: {uri}");
    }
    sign_up(&app, "member@example.org", "PC").await;
    let member = web_sign_in(&app, "member@example.org").await;
    let (_, _, home) = get(&app, "/account", &member).await;
    assert!(!home.contains("/account/admin"), "a member sees no way in");
    for uri in ["/account/admin", "/account/admin/log"] {
        let (s, _, body) = get(&app, uri, &member).await;
        assert_eq!((s, body.as_str()), (missing.0, missing.2.as_str()), "member: {uri}");
    }
    let token = csrf(&app, &member).await;
    let me = id_of(&app, "member@example.org").await;
    let (s, _, _) = post(&app, &format!("/account/admin/u/{me}/badge"), &member, &[("csrf", &token), ("badge", "developer"), ("action", "grant")]).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a member cannot give himself a badge");
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM account_badges").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);

    // Staff without a second step on the sign-in: told to turn one on.
    sign_up(&app, "lead@example.org", "PC").await;
    raye_account_server::role_command(&app.db.pool, &["set".into(), "lead@example.org".into(), "staff".into()]).await.unwrap();
    let lead = web_sign_in(&app, "lead@example.org").await;
    let (s, _, page) = get(&app, "/account/admin", &lead).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(page.contains("/account/security"), "{page}");
    sqlx::query("UPDATE accounts SET totp_enabled = true WHERE email = 'lead@example.org'").execute(&app.db.pool).await.unwrap();
    let (s, _, page) = get(&app, "/account/admin", &lead).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(page.contains("href=\"/account/admin\""), "the side menu shows the way in to the staff");
}

#[tokio::test]
async fn the_staff_finds_an_account_without_ever_seeing_its_address_whole() {
    let Some(app) = app().await else { return };
    let lead = staff(&app, "lead@example.org").await;
    let d = sign_up(&app, "ana.tremblay@example.org", "PC of Ana").await;
    let (s, _) = app.json(Method::PATCH, "/v1/me/profile", &d.tokens.access_token, Some(json!({ "handle": "ana-t" }))).await;
    assert_eq!(s, StatusCode::OK);

    let token = csrf(&app, &lead).await;
    for q in ["ana.tremblay@example.org", "ANA-", "ana_"] {
        let (s, _, page) = post(&app, "/account/admin", &lead, &[("csrf", &token), ("q", q)]).await;
        assert_eq!(s, StatusCode::OK);
        if q == "ana_" {
            // `_` is a letter of a public name, not a wildcard.
            assert!(page.contains("No account matches"), "{page}");
            continue;
        }
        assert!(page.contains("@ana-t") && page.contains("a***@e***.org"), "{q}: {page}");
        assert!(!page.contains("ana.tremblay@"), "the address is shown whole: {page}");
    }
    // Part of an address finds nothing: it must be typed whole.
    let (_, _, page) = post(&app, "/account/admin", &lead, &[("csrf", &token), ("q", "ana.trem")]).await;
    assert!(page.contains("No account matches"), "{page}");
    let id = id_of(&app, "ana.tremblay@example.org").await;
    let (s, _, page) = get(&app, &format!("/account/admin/u/{id}"), &lead).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!page.contains("ana.tremblay@"), "{page}");
}

#[tokio::test]
async fn badges_roles_and_suspension_are_logged_and_hold_everywhere() {
    let Some(app) = app().await else { return };
    let lead = staff(&app, "lead@example.org").await;
    let token = csrf(&app, &lead).await;
    let d = sign_up(&app, "ana@example.org", "PC of Ana").await;
    let ana_token = d.tokens.access_token.clone();
    let ana_web = web_sign_in(&app, "ana@example.org").await;
    let id = id_of(&app, "ana@example.org").await;
    let page = format!("/account/admin/u/{id}");

    // Without the form's token, nothing happens.
    let (s, _, _) = post(&app, &format!("{page}/badge"), &lead, &[("csrf", "nope"), ("badge", "developer"), ("action", "grant")]).await;
    assert_ne!(s, StatusCode::SEE_OTHER);
    // A badge, given then taken away.
    let (s, h, _) = post(&app, &format!("{page}/badge"), &lead, &[("csrf", &token), ("badge", "beta-tester"), ("action", "grant")]).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().ends_with("done=badge"));
    let (_, me) = app.json(Method::GET, "/v1/me", &ana_token, None).await;
    assert_eq!(me["badges"], json!(["beta-tester"]));
    assert_eq!(me["roles"], json!([]));
    let (s, _, _) = post(&app, &format!("{page}/badge"), &lead, &[("csrf", &token), ("badge", "king"), ("action", "grant")]).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "an unknown badge is refused, not stored");
    post(&app, &format!("{page}/badge"), &lead, &[("csrf", &token), ("badge", "beta-tester"), ("action", "revoke")]).await;
    let (_, me) = app.json(Method::GET, "/v1/me", &ana_token, None).await;
    assert_eq!(me["badges"], json!([]));

    // Moderator, never staff, from the panel.
    post(&app, &format!("{page}/role"), &lead, &[("csrf", &token), ("role", "moderator")]).await;
    let (_, me) = app.json(Method::GET, "/v1/me", &ana_token, None).await;
    assert_eq!(me["roles"], json!(["moderator"]));
    let (_, h, _) = post(&app, &format!("{page}/role"), &lead, &[("csrf", &token), ("role", "staff")]).await;
    assert!(h[header::LOCATION].to_str().unwrap().ends_with("done=staff"));
    let (_, me) = app.json(Method::GET, "/v1/me", &ana_token, None).await;
    assert_eq!(me["roles"], json!(["moderator"]));

    // A password proven long ago: the staff is asked to sign in again first.
    sqlx::query("UPDATE web_sessions SET auth_at = now() - interval '1 hour' WHERE account_id = (SELECT id FROM accounts WHERE email = 'lead@example.org')")
        .execute(&app.db.pool)
        .await
        .unwrap();
    let (s, h, _) = post(&app, &format!("{page}/suspend"), &lead, &[("csrf", &token), ("action", "suspend"), ("reason", "spam")]).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().starts_with("/signin"), "{:?}", h[header::LOCATION]);
    sqlx::query("UPDATE web_sessions SET auth_at = now()").execute(&app.db.pool).await.unwrap();

    // Suspended: signed out of the website and of every PC, and no new sign-in.
    let (s, h, _) = post(&app, &format!("{page}/suspend"), &lead, &[("csrf", &token), ("action", "suspend"), ("reason", "spam links")]).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().ends_with("done=suspend"));
    let (s, _) = app.json(Method::GET, "/v1/me", &ana_token, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, h, _) = get(&app, "/account", &ana_web).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().starts_with("/signin"));
    let challenge = raye_account_common::pkce::challenge(&raye_account_common::pkce::new_verifier());
    assert!(browser_code(&app, "signin", "ana@example.org", PASSWORD, &challenge).await.is_err(), "a suspended account cannot sign in");

    // Restored: it signs in again.
    post(&app, &format!("{page}/suspend"), &lead, &[("csrf", &token), ("action", "restore")]).await;
    advance_email_cooldown().await;
    let again = web_sign_in(&app, "ana@example.org").await;
    assert_eq!(get(&app, "/account", &again).await.0, StatusCode::OK);

    // Not on oneself, not on another staff account.
    let lead_id = id_of(&app, "lead@example.org").await;
    let (_, h, _) = post(&app, &format!("/account/admin/u/{lead_id}/suspend"), &lead, &[("csrf", &token), ("action", "suspend"), ("reason", "x")]).await;
    assert!(h[header::LOCATION].to_str().unwrap().ends_with("done=self"));
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM accounts WHERE suspended_at IS NOT NULL").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);

    // The command line is logged too.
    raye_account_server::badge_command(&app.db.pool, &["grant".into(), "ana@example.org".into(), "og-tester".into()]).await.unwrap();

    let (s, _, log) = get(&app, "/account/admin/log", &lead).await;
    assert_eq!(s, StatusCode::OK);
    for want in ["gave the badge", "took away the badge", "set the role", "suspended", "restored", "spam links", "server command line", "l***@e***.org"] {
        assert!(log.contains(want), "{want} missing from the log: {log}");
    }
    // (the staff's own address is in the account menu at the top of every page)
    assert!(!log.contains("ana@example.org"), "{log}");
    let rows: Vec<(Option<uuid::Uuid>, String)> = sqlx::query_as("SELECT actor, action FROM admin_log ORDER BY id").fetch_all(&app.db.pool).await.unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(actions, ["role", "badge-grant", "badge-revoke", "role", "suspend", "restore", "badge-grant"]);
    assert!(rows[0].0.is_none() && rows[1].0.is_some() && rows[6].0.is_none(), "who did it");
}

#[tokio::test]
async fn the_panel_has_a_rate_limit() {
    let Some(app) = app().await else { return };
    let lead = staff(&app, "lead@example.org").await;
    let mut last = StatusCode::OK;
    for _ in 0..70 {
        last = get(&app, "/account/admin", &lead).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}
