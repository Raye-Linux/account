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
