//! Creating a Raye account on the website: the same letter and the same
//! answer as the app's sign-up screen, then a sign-in on the web.

#[allow(dead_code)]
mod common;

use axum::http::StatusCode;
use common::*;

async fn submit(app: &App, page: &str, email: &str, name: &str) -> (StatusCode, String) {
    let (s, _, out) = app
        .form(
            "/signup",
            &[
                ("display_name", name),
                ("email", email),
                ("password", PASSWORD),
                ("next", &hidden(page, "next")),
                ("ts", &hidden(page, "ts")),
                ("mac", &hidden(page, "mac")),
                ("q1", "pet"),
                ("q2", "city"),
                ("q3", "teacher"),
                ("a1", "Rex"),
                ("a2", "Montréal"),
                ("a3", "Mme Roy"),
            ],
        )
        .await;
    (s, out)
}

#[tokio::test]
async fn a_web_sign_up_sends_the_letter_and_the_link_makes_the_account() {
    let Some(app) = app().await else { return };
    let (s, page) = app.page("/signup?next=/account").await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("name=\"display_name\"") && page.contains("autocomplete=\"new-password\""), "{page}");
    let (s, out) = submit(&app, &page, "web@example.com", "Web Ana").await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let token = token_of(&link_in_last_letter(&app, "web@example.com"));
    let (s, _, confirmed) = app.form("/verify-email", &[("token", &token)]).await;
    assert_eq!(s, StatusCode::OK, "{confirmed}");
    let made: (bool, String) = sqlx::query_as("SELECT email_verified, display_name FROM accounts WHERE email = $1")
        .bind("web@example.com")
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(made, (true, "Web Ana".to_owned()));
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_taken_address_gets_the_same_page_and_a_stale_form_is_refused() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "taken@example.com").await;
    let (_, page) = app.page("/signup").await;
    let (s1, free) = submit(&app, &page, "free@example.com", "Free").await;
    let (_, page) = app.page("/signup").await;
    let (s2, taken) = submit(&app, &page, "taken@example.com", "Taken").await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(free.split("<main").nth(1), taken.split("<main").nth(1), "nothing tells the two apart");
    let (s, _, out) = app
        .form("/signup", &[("display_name", "X"), ("email", "x@example.com"), ("password", PASSWORD),
                           ("next", "/account"), ("ts", "1"), ("mac", "nope")])
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{out}");
    assert!(sqlx::query("SELECT 1 FROM pending_signups WHERE email = 'x@example.com'")
        .fetch_optional(&app.db.pool).await.unwrap().is_none());
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_sign_in_page_links_to_the_sign_up() {
    let Some(app) = app().await else { return };
    let (_, page) = app.page("/signin?next=/account").await;
    assert!(page.contains("href=\"/signup?next="), "{page}");
    app.db.drop_db().await;
}

#[tokio::test]
async fn site_signup_carries_email_prefill_and_returns_signed_in_after_verify() {
    use axum::body::Body;
    use axum::http::{header, Request};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use raye_account_server::community::CommunityIssuer;

    let Some(app) = app_with(|c| {
        c.site = CommunityIssuer::site_from_env(
            Some(URL_SAFE_NO_PAD.encode([5u8; 32])),
            Some("https://www.rayelinux.com".into()),
        )
        .unwrap();
    })
    .await
    else {
        return;
    };
    let (s, h, _) = app
        .call(
            Request::get("/account/site/ticket?state=0123456789abcdef&screen=signup&email=join%40example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = h.get(header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(loc, "/signup?next=%2Faccount%2Fsite%2Fticket&email=join%40example.com");

    let (s, page) = app.page(loc).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("value=\"join@example.com\""), "{page}");

    let (s, out) = submit(&app, &page, "join@example.com", "Joiner").await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let link = link_in_last_letter(&app, "join@example.com");
    assert!(link.contains("&next=%2Faccount%2Fsite%2Fticket"), "{link}");
    let path_q = link.strip_prefix("http://127.0.0.1:8787").unwrap();
    let (s, vpage) = app.page(path_q).await;
    assert_eq!(s, StatusCode::OK);
    let token = hidden(&vpage, "token");
    let next = hidden(&vpage, "next");
    assert_eq!(next, "/account/site/ticket");

    let (s, vh, _) = app.form("/verify-email", &[("token", &token), ("next", &next)]).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(vh.get(header::LOCATION).unwrap(), "/account/site/ticket");
    assert!(
        vh.get_all(header::SET_COOKIE).iter().any(|v| v.to_str().unwrap_or("").starts_with("raye_session=")),
        "must sign the newly verified account in"
    );
    app.db.drop_db().await;
}

#[tokio::test]
async fn internal_account_check_enforces_peer_ip_and_bearer_token() {
    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use raye_account_server::config::InternalToken;

    let token = "test-internal-token-0123456789abcdef";
    let Some(app) = app_with(|c| {
        c.trust_proxy = true;
        c.internal_token = InternalToken::parse(token);
        // MockConnectInfo peer is 192.0.2.10; start without allowing it.
        c.internal_ips = vec!["127.0.0.1".parse().unwrap()];
    })
    .await
    else {
        return;
    };
    confirm_account(&app, "known@example.com").await;

    // Disallowed peer IP must get 404 even with valid token and spoofed CF-Connecting-IP.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/internal/account-check")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("cf-connecting-ip", "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"email":"known@example.com"}"#))
        .unwrap();
    let (s, _, _) = app.call(req).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "spoofed CF-Connecting-IP must not bypass peer allowlist");
    app.db.drop_db().await;

    // Now allow the test peer IP 192.0.2.10.
    let Some(app) = app_with(|c| {
        c.internal_token = InternalToken::parse(token);
        c.internal_ips = vec!["192.0.2.10".parse().unwrap()];
    })
    .await
    else {
        return;
    };
    confirm_account(&app, "known@example.com").await;

    // Wrong token -> 404.
    let (s, _) = app
        .json(Method::POST, "/internal/account-check", "wrong-token-0123456789abcdef01234", Some(serde_json::json!({"email": "known@example.com"})))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Known verified email -> exists: true, suspended: false.
    let (s, v) = app
        .json(Method::POST, "/internal/account-check", token, Some(serde_json::json!({"email": "KNOWN@example.com"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, serde_json::json!({"exists": true, "suspended": false}));

    // Unknown email -> exists: false.
    let (s, v) = app
        .json(Method::POST, "/internal/account-check", token, Some(serde_json::json!({"email": "nobody@example.com"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, serde_json::json!({"exists": false, "suspended": false}));

    // Suspended account -> exists: true, suspended: true.
    sqlx::query("UPDATE accounts SET suspended_at = now() WHERE email = 'known@example.com'")
        .execute(&app.db.pool)
        .await
        .unwrap();
    let (s, v) = app
        .json(Method::POST, "/internal/account-check", token, Some(serde_json::json!({"email": "known@example.com"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, serde_json::json!({"exists": true, "suspended": true}));
    app.db.drop_db().await;
}
