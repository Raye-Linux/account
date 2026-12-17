//! The website asks this server to email the author of a review that the team
//! replied to: the site only knows the account id, never the address.

#[allow(dead_code)]
mod common;

use axum::http::{Method, StatusCode};
use common::*;
use raye_account_server::config::InternalToken;
use serde_json::{json, Value};
use uuid::Uuid;

const TOKEN: &str = "test-internal-token-0123456789abcdef";
const PATH: &str = "/internal/notify-review-reply";
const EMAIL: &str = "ana@example.com";

async fn app() -> Option<App> {
    app_with(|c| {
        c.internal_token = InternalToken::parse(TOKEN);
        c.internal_ips = vec!["192.0.2.10".parse().unwrap()];
    })
    .await
}

async fn account_id(app: &App, email: &str) -> Uuid {
    let row: (Uuid,) = sqlx::query_as("SELECT id FROM accounts WHERE email = $1")
        .bind(email)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    row.0
}

fn body(id: Uuid) -> Value {
    json!({
        "account_id": id,
        "reviewer_name": "Ana",
        "reply_text": "Thank you Ana, glad it runs well!\n\nSecond paragraph.",
        "link": "https://rayelinux.com/en/#reviews",
        "link_fr": "https://rayelinux.com/#avis",
        "lang": "en",
    })
}

async fn post(app: &App, b: Value) -> (StatusCode, Value) {
    app.json(Method::POST, PATH, TOKEN, Some(b)).await
}

#[tokio::test]
async fn only_the_site_with_the_token_can_ask() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    let (s, _) = app.json(Method::POST, PATH, "wrong-token-0123456789abcdef01234", Some(body(id))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(app.state.outbox.all().iter().all(|m| !m.subject.contains("replied")));
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_author_gets_the_reply_in_english_with_the_link() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    let (s, v) = post(&app, body(id)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"sent": true}));
    let letter = app.state.outbox.last_to(EMAIL).unwrap();
    assert!(letter.subject.starts_with("The Raye team replied"), "{}", letter.subject);
    assert!(letter.body.contains("Thank you Ana, glad it runs well!"));
    assert!(letter.body.contains("https://rayelinux.com/en/#reviews"));
    assert!(!letter.body.contains("Bonjour"), "one language when it is known");
    assert!(!letter.subject.contains("Thank you"), "the reply stays out of the subject");
    assert!(letter.html().contains("Thank you Ana"));
    app.db.drop_db().await;
}

#[tokio::test]
async fn french_accounts_get_french_and_an_unknown_language_gets_both() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    let mut b = body(id);
    b["lang"] = json!("fr");
    assert_eq!(post(&app, b).await.1, json!({"sent": true}));
    let letter = app.state.outbox.last_to(EMAIL).unwrap();
    assert!(letter.subject.starts_with("L'équipe Raye a répondu"), "{}", letter.subject);
    assert!(letter.body.contains("https://rayelinux.com/#avis"));
    assert!(!letter.body.contains("Hello"));
    assert!(letter.html().contains("lang=\"fr\""));
    advance_email_cooldown().await;
    let mut b = body(id);
    b.as_object_mut().unwrap().remove("lang");
    post(&app, b).await;
    let letter = app.state.outbox.last_to(EMAIL).unwrap();
    assert!(letter.body.contains("Hello") && letter.body.contains("Bonjour"));
    app.db.drop_db().await;
}

#[tokio::test]
async fn nothing_goes_to_an_unknown_unverified_or_suspended_account() {
    let Some(app) = app().await else { return };
    let (s, v) = post(&app, body(Uuid::new_v4())).await;
    assert_eq!((s, v), (StatusCode::OK, json!({"sent": false})));
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    sqlx::query("UPDATE accounts SET suspended_at = now() WHERE id = $1").bind(id).execute(&app.db.pool).await.unwrap();
    assert_eq!(post(&app, body(id)).await.1, json!({"sent": false}));
    sqlx::query("UPDATE accounts SET suspended_at = NULL, email_verified = false WHERE id = $1")
        .bind(id)
        .execute(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(post(&app, body(id)).await.1, json!({"sent": false}));
    assert!(app.state.outbox.last_to(EMAIL).map_or(true, |m| !m.subject.contains("replied")));
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_answer_never_carries_the_address() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    let (_, v) = post(&app, body(id)).await;
    assert!(!v.to_string().contains('@'));
    app.db.drop_db().await;
}

#[tokio::test]
async fn it_is_rate_limited_per_account() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    for _ in 0..3 {
        assert_eq!(post(&app, body(id)).await.0, StatusCode::OK);
    }
    let (s, v) = post(&app, body(id)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["sent"], json!(false));
    let sent = app.state.outbox.all().iter().filter(|m| m.subject.contains("replied")).count();
    assert_eq!(sent, 3);
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_bad_request_is_refused() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    for (key, value) in [
        ("link", json!("https://evil.example/")),
        ("link", json!("http://rayelinux.com/")),
        ("link", json!("https://rayelinux.com/ x")),
        ("link_fr", json!("https://evil.example/")),
        ("reply_text", json!("")),
        ("reply_text", json!("x".repeat(1001))),
        ("lang", json!("de")),
    ] {
        let mut b = body(id);
        b[key] = value.clone();
        let (s, _) = post(&app, b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{key} = {value}");
    }
    assert!(app.state.outbox.last_to(EMAIL).map_or(true, |m| !m.subject.contains("replied")));
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_reply_cannot_forge_the_letter_halves() {
    let Some(app) = app().await else { return };
    confirm_account(&app, EMAIL).await;
    let id = account_id(&app, EMAIL).await;
    let mut b = body(id);
    b["reply_text"] = json!("Hi\n--\nhttps://evil.example/\n\n    1234\n<b>x</b>");
    post(&app, b).await;
    let html = app.state.outbox.last_to(EMAIL).unwrap().html();
    assert!(!html.contains("evil.example\" style"), "no button for a link written in a reply");
    assert!(!html.contains("<b>x</b>"));
    app.db.drop_db().await;
}
