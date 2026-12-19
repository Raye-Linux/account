//! The "Resend email" buttons of the website: the sign-up confirmation link and the
//! password-reset link. Each is limited to one send a minute and five a day, and
//! never says whether an address has an account.

#[allow(dead_code)]
mod common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use common::*;

fn cookie_of(h: &HeaderMap, prefix: &str) -> String {
    h.get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.contains(prefix))
        .map(|v| v.split(';').next().unwrap().to_owned())
        .unwrap_or_else(|| panic!("no {prefix} cookie in {h:?}"))
}

async fn post_with_cookie(app: &App, uri: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> (StatusCode, String) {
    let body = fields.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&");
    let mut req = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let (s, _, b) = app.call(req.body(Body::from(body)).unwrap()).await;
    (s, String::from_utf8_lossy(&b).into_owned())
}

fn letters_to(app: &App, address: &str) -> usize {
    app.state.outbox.all().iter().filter(|m| m.to == address).count()
}

async fn web_sign_up(app: &App, email: &str) -> String {
    let (_, page) = app.page("/signup?next=/account").await;
    let (s, h, out) = app
        .form(
            "/signup",
            &[
                ("display_name", "Resender"),
                ("email", email),
                ("password", PASSWORD),
                ("next", &hidden(&page, "next")),
                ("ts", &hidden(&page, "ts")),
                ("mac", &hidden(&page, "mac")),
                ("q1", "pet"),
                ("q2", "city"),
                ("q3", "teacher"),
                ("a1", "Rex"),
                ("a2", "Montréal"),
                ("a3", "Mme Roy"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(out.contains("/signup/resend"), "the sent page offers the resend button: {out}");
    cookie_of(&h, "raye_resend")
}

#[tokio::test]
async fn the_sign_up_resend_waits_a_minute_then_sends_a_working_link() {
    let Some(app) = app().await else { return };
    let cookie = web_sign_up(&app, "again@example.com").await;
    assert_eq!(letters_to(&app, "again@example.com"), 1);

    let (s, page) = post_with_cookie(&app, "/signup/resend", Some(&cookie), &[("next", "/account")]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{page}");
    assert_eq!(letters_to(&app, "again@example.com"), 1, "no second letter inside the minute");

    advance_email_cooldown().await;
    let (s, page) = post_with_cookie(&app, "/signup/resend", Some(&cookie), &[("next", "/account")]).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(letters_to(&app, "again@example.com"), 2);

    let token = token_of(&link_in_last_letter(&app, "again@example.com"));
    let (s, _, out) = app.form("/verify-email", &[("token", &token)]).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let verified: (bool,) = sqlx::query_as("SELECT email_verified FROM accounts WHERE email = $1")
        .bind("again@example.com")
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert!(verified.0);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_sign_up_resend_stops_at_five_letters_a_day() {
    let Some(app) = app().await else { return };
    let cookie = web_sign_up(&app, "cap@example.com").await;
    for _ in 0..4 {
        advance_email_cooldown().await;
        let (s, page) = post_with_cookie(&app, "/signup/resend", Some(&cookie), &[("next", "/account")]).await;
        assert_eq!(s, StatusCode::OK, "{page}");
    }
    assert_eq!(letters_to(&app, "cap@example.com"), 5);
    advance_email_cooldown().await;
    let (s, page) = post_with_cookie(&app, "/signup/resend", Some(&cookie), &[("next", "/account")]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{page}");
    assert_eq!(letters_to(&app, "cap@example.com"), 5, "the sixth is refused");
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_sign_up_resend_needs_its_own_signed_cookie() {
    let Some(app) = app().await else { return };
    let (s, _) = post_with_cookie(&app, "/signup/resend", None, &[("next", "/account")]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = post_with_cookie(&app, "/signup/resend", Some("raye_resend=signup.1.eA.forged"), &[("next", "/account")]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(app.state.outbox.all().is_empty());
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_reset_resend_waits_a_minute_then_sends_a_new_link() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "forgot@example.com").await;
    advance_email_cooldown().await;
    let (s, h, page) = app.form("/reset-password", &[("action", "request"), ("email", "forgot@example.com")]).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let cookie = cookie_of(&h, "raye_resend");
    let before = letters_to(&app, "forgot@example.com");

    let (s, page) = post_with_cookie(&app, "/reset-password", Some(&cookie), &[("action", "resend")]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{page}");
    assert_eq!(letters_to(&app, "forgot@example.com"), before);

    advance_email_cooldown().await;
    let (s, page) = post_with_cookie(&app, "/reset-password", Some(&cookie), &[("action", "resend")]).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(letters_to(&app, "forgot@example.com"), before + 1);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_reset_resend_looks_the_same_for_an_address_with_no_account() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "real@example.com").await;
    advance_email_cooldown().await;
    let (_, hr, _) = app.form("/reset-password", &[("action", "request"), ("email", "real@example.com")]).await;
    let (_, hn, _) = app.form("/reset-password", &[("action", "request"), ("email", "nobody@example.com")]).await;
    let (cr, cn) = (cookie_of(&hr, "raye_resend"), cookie_of(&hn, "raye_resend"));
    advance_email_cooldown().await;
    let (sr, real) = post_with_cookie(&app, "/reset-password", Some(&cr), &[("action", "resend")]).await;
    let (sn, none) = post_with_cookie(&app, "/reset-password", Some(&cn), &[("action", "resend")]).await;
    assert_eq!(sr, sn);
    assert_eq!(real.split("<main").nth(1), none.split("<main").nth(1), "nothing tells the two apart");
    assert_eq!(letters_to(&app, "nobody@example.com"), 0);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_reset_resend_without_a_cookie_is_refused() {
    let Some(app) = app().await else { return };
    let (s, _) = post_with_cookie(&app, "/reset-password", None, &[("action", "resend")]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    app.db.drop_db().await;
}
