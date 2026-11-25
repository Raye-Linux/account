//! What the account pages look like and how sign-in flows: the address
//! first, then the password, in one centred column with a footer, and a
//! stylesheet address that changes when the styles do.

#[allow(dead_code)]
mod common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use common::*;

const STATE: &str = "state-0123456789abcdef";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn authorize_uri() -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id=raye-desktop&redirect_uri={}&state={STATE}&code_challenge={CHALLENGE}&code_challenge_method=S256",
        enc(REDIRECT)
    )
}

/// The page with every per-request value blanked, so two answers can be
/// compared for what they say rather than for their timestamps and MACs.
fn shape(page: &str) -> String {
    let mut out = String::new();
    let mut rest = page;
    while let Some(i) = rest.find("value=\"") {
        out.push_str(&rest[..i + 7]);
        rest = &rest[i + 7..];
        let end = rest.find('"').unwrap();
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn the_desktop_sign_in_asks_the_address_first_then_the_password() {
    let Some(app) = app().await else { return };
    sign_up(&app, "ana@example.com", "PC").await;

    let (s, page) = app.page(&authorize_uri()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("name=\"email\""), "{page}");
    assert!(!page.contains("type=\"password\""), "the first step asks only the address: {page}");

    let step = |email: &'static str| {
        let page = page.clone();
        let app = &app;
        async move {
            app.form(
                "/oauth/authorize",
                &[
                    ("action", "signin"),
                    ("email", email),
                    ("redirect_uri", &hidden(&page, "redirect_uri")),
                    ("state", &hidden(&page, "state")),
                    ("code_challenge", &hidden(&page, "code_challenge")),
                    ("ts", &hidden(&page, "ts")),
                    ("csrf", &hidden(&page, "csrf")),
                ],
            )
            .await
        }
    };
    let (s, _, known) = step("ana@example.com").await;
    assert_eq!(s, StatusCode::OK, "{known}");
    assert!(known.contains("type=\"password\"") && known.contains("ana@example.com"), "{known}");
    assert!(known.contains("class=\"who-change\""), "a way back to change the address");
    // The second step says nothing about whether the address has an account.
    let (s, _, unknown) = step("nobody@example.com").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(shape(&known).replace("ana@example.com", "X"), shape(&unknown).replace("nobody@example.com", "X"));

    let (s, _, bad) = step("not-an-address").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!bad.contains("type=\"password\""), "a bad address stays on the first step");
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_website_sign_in_asks_the_address_first_then_the_password() {
    let Some(app) = app().await else { return };
    let (s, page) = app.page("/signin").await;
    assert_eq!(s, StatusCode::OK);
    assert!(!page.contains("type=\"password\""), "{page}");
    assert!(page.contains("value=\"email\""), "the form posts the address step");
    let (s, _, next) = app
        .form(
            "/signin",
            &[
                ("action", "email"),
                ("email", "ana@example.com"),
                ("next", &hidden(&page, "next")),
                ("ts", &hidden(&page, "ts")),
                ("mac", &hidden(&page, "mac")),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{next}");
    assert!(next.contains("type=\"password\"") && next.contains("ana@example.com") && next.contains("value=\"password\""), "{next}");
    app.db.drop_db().await;
}

#[tokio::test]
async fn every_page_sits_in_one_column_with_a_footer_and_a_versioned_stylesheet() {
    let Some(app) = app().await else { return };
    for uri in ["/signin".to_string(), "/reset-password".to_string(), authorize_uri()] {
        let (s, page) = app.page(&uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert!(page.contains("<body class=\"flow\"><div class=\"column\"><header class=\"masthead\">"), "{uri}: {page}");
        assert!(page.contains("<footer class=\"foot\">"), "{uri}");
        assert!(page.contains("https://www.rayelinux.com/en/privacy/") && page.contains("https://www.rayelinux.com/en/terms/"), "{uri}");
        assert!(page.contains("href=\"/lang/fr?back="), "{uri}: the language switch is in the footer");
        assert!(page.contains("/static/account.css?v="), "{uri}: a stylesheet address that changes with it");
        assert!(page.contains("class=\"primary\"") || page.contains("<button type=\"submit\""), "{uri}: a real button");
    }
    let req = Request::get("/signin").header(header::ACCEPT_LANGUAGE, "fr-CA").body(Body::empty()).unwrap();
    let (_, _, b) = app.call(req).await;
    let fr = String::from_utf8_lossy(&b);
    assert!(fr.contains("https://www.rayelinux.com/confidentialite/") && fr.contains("lang=\"en\""), "{fr}");
    let (s, css) = app.page("/static/account.css").await;
    assert_eq!(s, StatusCode::OK);
    assert!(css.contains("body.flow") && css.contains(".column") && css.contains("place-items: center"));
    app.db.drop_db().await;
}
