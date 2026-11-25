//! Public profiles and badges: private by default, and a private profile
//! looks exactly like one that does not exist.

#[allow(dead_code)]
mod common;

use axum::http::{Method, StatusCode};
use common::*;
use serde_json::json;

#[tokio::test]
async fn a_new_account_shows_nothing_to_anyone() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "ana@example.org", "PC of Ana").await;
    let t = &d.tokens.access_token;

    let (s, me) = app.json(Method::GET, "/v1/me", t, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["handle"], serde_json::Value::Null);
    assert_eq!(me["profile_public"], false);
    assert_eq!(me["badges"], json!([]));

    // A handle alone does not open anything.
    let (s, me) = app.json(Method::PATCH, "/v1/me/profile", t, Some(json!({ "handle": "Ana_T" }))).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["handle"], "ana_t");
    assert_eq!(me["profile_public"], false);

    let private = app.page("/v1/profiles/ana_t").await;
    let missing = app.page("/v1/profiles/nobody-here").await;
    assert_eq!(private.0, StatusCode::NOT_FOUND);
    assert_eq!(private, missing, "a private profile must read like a missing one");
    let (s, page) = app.page("/u/ana_t").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(!page.contains("ana_t") && !page.contains("ana@example.org"), "{page}");
    assert_eq!(app.page("/u/ana_t/photo").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_public_profile_shows_the_handle_and_badges_never_the_name_or_address() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "ana@example.org", "PC of Ana").await;
    let t = &d.tokens.access_token;
    let (s, _) = app.json(Method::PATCH, "/v1/me", t, Some(json!({ "display_name": "Ana Tremblay" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, me) = app.json(Method::PATCH, "/v1/me/profile", t, Some(json!({ "handle": "ana-t", "public": true }))).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["profile_public"], true);

    let out = raye_account_server::badge_command(&app.db.pool, &["grant".into(), "Ana@Example.org".into(), "og-tester".into()])
        .await
        .unwrap();
    assert_eq!(out, "ana@example.org: og-tester");
    let err = raye_account_server::badge_command(&app.db.pool, &["grant".into(), "ana@example.org".into(), "king".into()])
        .await
        .unwrap_err();
    assert!(err.contains("unknown badge"), "{err}");
    // The database refuses a badge the code does not know, whatever asks.
    let raw = sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, 'king' FROM accounts")
        .execute(&app.db.pool)
        .await;
    assert!(raw.is_err());

    let (s, body) = app.page("/v1/profiles/ANA-T").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v, json!({ "handle": "ana-t", "has_photo": false, "badges": [{ "id": "og-tester", "label": "OG Tester" }] }));

    let (s, page) = app.page("/u/ana-t").await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("@ana-t") && page.contains("OG Tester"), "{page}");
    assert!(!page.contains("Ana Tremblay") && !page.contains("example.org"), "the page leaks: {page}");

    let (_, me) = app.json(Method::GET, "/v1/me", t, None).await;
    assert_eq!(me["badges"], json!(["og-tester"]));

    // Turning it off closes it again, at once.
    let (s, _) = app.json(Method::PATCH, "/v1/me/profile", t, Some(json!({ "handle": "ana-t", "public": false }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(app.page("/v1/profiles/ana-t").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn handles_are_checked_unique_and_needed_for_a_public_profile() {
    let Some(app) = app().await else { return };
    let a = sign_up(&app, "ana@example.org", "PC of Ana").await;
    let b = sign_up(&app, "bob@example.org", "PC of Bob").await;
    let (ta, tb) = (&a.tokens.access_token, &b.tokens.access_token);

    for bad in ["ab", "admin", "Raye", "ana.t", "<b>x</b>"] {
        let (s, _) = app.json(Method::PATCH, "/v1/me/profile", ta, Some(json!({ "handle": bad, "public": true }))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Public without a name stays private.
    let (s, me) = app.json(Method::PATCH, "/v1/me/profile", ta, Some(json!({ "public": true }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["profile_public"], false);

    let (s, _) = app.json(Method::PATCH, "/v1/me/profile", ta, Some(json!({ "handle": "same", "public": true }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = app.json(Method::PATCH, "/v1/me/profile", tb, Some(json!({ "handle": "SAME" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // Deleting the account takes the handle and the badges with it.
    raye_account_server::badge_command(&app.db.pool, &["grant".into(), "ana@example.org".into(), "translator".into()])
        .await
        .unwrap();
    sqlx::query("DELETE FROM accounts WHERE email = 'ana@example.org'").execute(&app.db.pool).await.unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM account_badges").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);
    let (s, _) = app.json(Method::PATCH, "/v1/me/profile", tb, Some(json!({ "handle": "same" }))).await;
    assert_eq!(s, StatusCode::OK);
}
