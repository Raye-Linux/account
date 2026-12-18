//! Security questions (Raye 3.0): asked at sign-up on the website, changed
//! on the Security page with the password, read and set once by a PC. The
//! answers themselves are never kept, shown or exported.

#[allow(dead_code)]
mod common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use common::*;
use raye_account_server::questions;
use serde_json::{json, Value};
use uuid::Uuid;

const IDS: [&str; 3] = ["pet", "city", "teacher"];
const ANSWERS: [&str; 3] = ["Zorglub Rex", "Montréal", "Mme Roy"];
const URI: &str = "/v1/me/recovery-questions";

/// Nothing of any answer, raw or normalized, may show up in `text`.
fn assert_no_answer_in(text: &str, what: &str) {
    let low = text.to_lowercase();
    for needle in ["zorglub", "montr", "mme roy", "lada", "kiwi"] {
        assert!(!low.contains(needle), "{what} holds an answer ({needle}): {text}");
    }
}

async fn get(app: &App, uri: &str, cookie: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::get(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
    let (s, h, b) = app.call(req).await;
    (s, h, String::from_utf8_lossy(&b).into_owned())
}

async fn post(app: &App, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> (StatusCode, HeaderMap, String) {
    let body = fields.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&");
    let req = Request::post(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let (s, h, b) = app.call(req).await;
    (s, h, String::from_utf8_lossy(&b).into_owned())
}

fn location(h: &HeaderMap) -> String {
    h.get(header::LOCATION).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default()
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
        v.extend(extra.into_iter().map(|(k, val)| (k.to_owned(), val)));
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
    h.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned()
}

/// The web sign-up form with `questions` as (field, value) pairs.
async fn web_signup(app: &App, email: &str, questions: &[(&str, &str)]) -> (StatusCode, String) {
    let (s, page) = app.page("/signup").await;
    assert_eq!(s, StatusCode::OK);
    let (next, ts, mac) = (hidden(&page, "next"), hidden(&page, "ts"), hidden(&page, "mac"));
    let mut fields: Vec<(&str, &str)> = vec![
        ("display_name", "Ana"),
        ("email", email),
        ("password", PASSWORD),
        ("next", &next),
        ("ts", &ts),
        ("mac", &mac),
    ];
    fields.extend_from_slice(questions);
    let (s, _, out) = app.form("/signup", &fields).await;
    (s, out)
}

fn good_questions() -> Vec<(&'static str, &'static str)> {
    vec![("q1", IDS[0]), ("q2", IDS[1]), ("q3", IDS[2]), ("a1", ANSWERS[0]), ("a2", ANSWERS[1]), ("a3", ANSWERS[2])]
}

async fn account_id(app: &App, email: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1").bind(email).fetch_one(&app.db.pool).await.unwrap()
}

async fn stored(app: &App, id: Uuid) -> Option<(String, String, String, String)> {
    sqlx::query_as("SELECT q1, q2, q3, verifier FROM recovery_questions WHERE account_id = $1")
        .bind(id)
        .fetch_optional(&app.db.pool)
        .await
        .unwrap()
}

fn put_body(ids: &[&str], answers: &[&str]) -> Value {
    json!({ "ids": ids, "answers": answers })
}

// ------------------------------------------------------------------ sign-up

#[tokio::test]
async fn the_signup_page_asks_three_labelled_questions_in_both_languages() {
    let Some(app) = app().await else { return };
    let (_, page) = app.page("/signup").await;
    for n in 1..=3 {
        assert!(page.contains(&format!("<label for=\"q{n}\"")) && page.contains(&format!("<select id=\"q{n}\" name=\"q{n}\" required")), "{page}");
        assert!(page.contains(&format!("<label for=\"a{n}\"")) && page.contains(&format!("id=\"a{n}\" name=\"a{n}\"")), "{page}");
    }
    for q in questions::CATALOG.iter() {
        assert!(page.contains(&format!("<option value=\"{}\">{}</option>", q.id, q.en)), "{}: {page}", q.id);
    }
    let req = Request::get("/signup").header(header::COOKIE, "raye_lang=fr").body(Body::empty()).unwrap();
    let (_, _, fr) = app.call(req).await;
    let fr = String::from_utf8(fr).unwrap();
    assert!(fr.contains("Questions de sécurité") && fr.contains(questions::CATALOG[0].fr.replace('\'', "&#39;").as_str()), "{fr}");
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_web_signup_keeps_a_verifier_and_never_the_answers() {
    let Some(app) = app().await else { return };
    let (s, out) = web_signup(&app, "q@example.com", &good_questions()).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_no_answer_in(&out, "the page");
    let pending: String = sqlx::query_scalar("SELECT p::text FROM pending_signups p WHERE email = 'q@example.com'")
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert!(pending.contains("$argon2id$v=19$m=65536,t=3,p=1$"), "{pending}");
    assert_no_answer_in(&pending, "the pending sign-up");
    let letter = app.state.outbox.last_to("q@example.com").unwrap();
    assert_no_answer_in(&letter.body, "the letter");

    let token = token_of(&link_in_last_letter(&app, "q@example.com"));
    let (s, _, page) = app.form("/verify-email", &[("token", &token)]).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let id = account_id(&app, "q@example.com").await;
    let (q1, q2, q3, verifier) = stored(&app, id).await.expect("questions kept with the new account");
    assert_eq!([q1.as_str(), q2.as_str(), q3.as_str()], IDS);
    assert!(questions::verify(&verifier, &ANSWERS));
    assert!(questions::verify(&verifier, &["zorglub  rex!", "MONTREAL", "mme roy"]));
    let row: String = sqlx::query_scalar("SELECT r::text FROM recovery_questions r WHERE account_id = $1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_no_answer_in(&row, "the stored row");
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_web_signup_without_good_questions_is_refused_without_echoing_answers() {
    let Some(app) = app().await else { return };
    let long = "z".repeat(questions::MAX_ANSWER_CHARS + 1);
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("none", vec![]),
        ("two", vec![("q1", "pet"), ("q2", "city"), ("a1", "Zorglub"), ("a2", "Montréal")]),
        ("duplicate", vec![("q1", "pet"), ("q2", "pet"), ("q3", "car"), ("a1", "Zorglub"), ("a2", "Kiwi"), ("a3", "Lada")]),
        ("unknown", vec![("q1", "pet"), ("q2", "dog"), ("q3", "car"), ("a1", "Zorglub"), ("a2", "Kiwi"), ("a3", "Lada")]),
        ("empty", vec![("q1", "pet"), ("q2", "city"), ("q3", "car"), ("a1", "Zorglub"), ("a2", " !! "), ("a3", "Lada")]),
        ("long", vec![("q1", "pet"), ("q2", "city"), ("q3", "car"), ("a1", &long), ("a2", "Kiwi"), ("a3", "Lada")]),
    ];
    for (what, fields) in cases {
        app.state.limits.clear();
        let (s, out) = web_signup(&app, "bad@example.com", &fields).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {out}");
        assert!(out.contains("role=\"alert\""), "{what}: {out}");
        assert_no_answer_in(&out, what);
        assert!(!out.contains(&long), "{what}");
        if what == "duplicate" {
            assert!(out.contains("<option value=\"car\" selected>"), "the picked questions stay picked: {out}");
        }
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pending_signups").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0, "nothing waits for a refused sign-up");
    assert!(app.state.outbox.last_to("bad@example.com").is_none());
    app.db.drop_db().await;
}

// ------------------------------------------------------------ security page

#[tokio::test]
async fn the_security_page_changes_the_questions_only_with_the_password() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "sec@example.com").await;
    let id = account_id(&app, "sec@example.com").await;
    let cookie = web_sign_in(&app, "sec@example.com").await;
    let (s, _, page) = get(&app, "/account/security", &cookie).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Security questions") && page.contains("Not set yet"), "{page}");
    assert!(page.contains("action=\"/account/security/questions\""), "{page}");
    let csrf = hidden(&page, "csrf");
    let form = |csrf: &str, current: &str, ids: [&'static str; 3], answers: [&'static str; 3]| {
        vec![
            ("csrf".to_owned(), csrf.to_owned()),
            ("current".to_owned(), current.to_owned()),
            ("q1".to_owned(), ids[0].to_owned()),
            ("q2".to_owned(), ids[1].to_owned()),
            ("q3".to_owned(), ids[2].to_owned()),
            ("a1".to_owned(), answers[0].to_owned()),
            ("a2".to_owned(), answers[1].to_owned()),
            ("a3".to_owned(), answers[2].to_owned()),
        ]
    };
    let send = |f: Vec<(String, String)>| {
        let app = &app;
        let cookie = cookie.clone();
        async move {
            let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            post(app, "/account/security/questions", &cookie, &refs).await
        }
    };

    let (s, _, out) = send(form("not the token", PASSWORD, IDS, ANSWERS)).await;
    assert_ne!(s, StatusCode::SEE_OTHER, "{out}");
    let (s, h, _) = send(form(&csrf, "a wrong password!", IDS, ANSWERS)).await;
    assert_eq!((s, location(&h).as_str()), (StatusCode::SEE_OTHER, "/account/security?done=error"));
    assert!(stored(&app, id).await.is_none(), "a wrong password changes nothing");
    let (s, h, _) = send(form(&csrf, PASSWORD, ["pet", "pet", "car"], ANSWERS)).await;
    assert_eq!((s, location(&h).as_str()), (StatusCode::SEE_OTHER, "/account/security?done=questions-bad"));
    assert!(stored(&app, id).await.is_none());

    let (s, h, _) = send(form(&csrf, PASSWORD, IDS, ANSWERS)).await;
    assert_eq!((s, location(&h).as_str()), (StatusCode::SEE_OTHER, "/account/security?done=questions"));
    let first = stored(&app, id).await.expect("saved");
    assert!(questions::verify(&first.3, &ANSWERS));
    let (_, _, page) = get(&app, "/account/security?done=questions", &cookie).await;
    for q in IDS {
        assert!(page.contains(&questions::CATALOG.iter().find(|c| c.id == q).unwrap().en.replace('\'', "&#39;")), "{page}");
    }
    assert!(!page.contains("Not set yet") && !page.contains("argon2"), "{page}");
    assert_no_answer_in(&page, "the security page");

    let (s, h, _) = send(form(&csrf, PASSWORD, ["car", "food", "school"], ["Lada", "Kiwi", "Zorglub"])).await;
    assert_eq!((s, location(&h).as_str()), (StatusCode::SEE_OTHER, "/account/security?done=questions"));
    let second = stored(&app, id).await.unwrap();
    assert_eq!((second.0.as_str(), second.1.as_str(), second.2.as_str()), ("car", "food", "school"));
    assert!(questions::verify(&second.3, &["Lada", "Kiwi", "Zorglub"]));
    app.db.drop_db().await;
}

#[tokio::test]
async fn wrong_passwords_on_the_security_page_are_rate_limited() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "slow@example.com").await;
    let id = account_id(&app, "slow@example.com").await;
    let cookie = web_sign_in(&app, "slow@example.com").await;
    let (_, _, page) = get(&app, "/account/security", &cookie).await;
    let csrf = hidden(&page, "csrf");
    let try_with = |password: &'static str| {
        let (app, cookie, csrf) = (&app, cookie.clone(), csrf.clone());
        async move {
            let mut f = vec![("csrf", csrf.as_str()), ("current", password)];
            f.extend(good_questions());
            location(&post(app, "/account/security/questions", &cookie, &f).await.1)
        }
    };
    for _ in 0..5 {
        assert_eq!(try_with("a wrong password!").await, "/account/security?done=error");
    }
    assert_eq!(try_with(PASSWORD).await, "/account/security?done=error", "even the right one waits now");
    assert!(stored(&app, id).await.is_none());
    app.db.drop_db().await;
}

// ---------------------------------------------------------------- device API

#[tokio::test]
async fn a_pc_reads_and_sets_only_its_own_account_questions_once() {
    let Some(app) = app().await else { return };
    let a = sign_up(&app, "a@example.com", "PC A").await;
    let b = sign_up(&app, "b@example.com", "PC B").await;
    let (ta, tb) = (a.tokens.access_token.as_str(), b.tokens.access_token.as_str());

    let req = Request::get(URI).body(Body::empty()).unwrap();
    assert_eq!(app.call(req).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(app.json(Method::GET, URI, ta, None).await.0, StatusCode::NOT_FOUND);

    let (s, _) = app.json(Method::PUT, URI, ta, Some(put_body(&IDS, &ANSWERS))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, got) = app.json(Method::GET, URI, ta, None).await;
    assert_eq!(s, StatusCode::OK);
    let keys: Vec<&String> = got.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["ids", "verifier"], "{got}");
    assert_eq!(got["ids"], json!(IDS));
    let verifier = got["verifier"].as_str().unwrap().to_owned();
    assert!(verifier.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{verifier}");
    assert!(questions::verify(&verifier, &ANSWERS));
    assert_no_answer_in(&got.to_string(), "the GET answer");

    assert_eq!(app.json(Method::GET, URI, tb, None).await.0, StatusCode::NOT_FOUND, "B does not see A's");
    let (s, _) = app.json(Method::PUT, URI, tb, Some(put_body(&["car", "food", "school"], &["Lada", "Kiwi", "Zorglub"]))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, got_b) = app.json(Method::GET, URI, tb, None).await;
    assert_eq!(got_b["ids"], json!(["car", "food", "school"]));

    // Changing them needs the website and the password.
    let (s, err) = app.json(Method::PUT, URI, ta, Some(put_body(&["car", "food", "school"], &["x", "y", "z"]))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{err}");
    let (_, again) = app.json(Method::GET, URI, ta, None).await;
    assert_eq!(again["verifier"].as_str(), Some(verifier.as_str()), "the first ones stay");
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_pc_cannot_set_bad_questions() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "bad-api@example.com", "PC").await;
    let t = d.tokens.access_token.as_str();
    let long = "z".repeat(questions::MAX_ANSWER_CHARS + 1);
    let cases = [
        put_body(&["pet", "city"], &["a", "b"]),
        put_body(&["pet", "city", "teacher"], &["a", "b"]),
        put_body(&["pet", "pet", "teacher"], &["a", "b", "c"]),
        put_body(&["pet", "dog", "teacher"], &["a", "b", "c"]),
        put_body(&["pet", "city", "teacher"], &["a", "!!", "c"]),
        put_body(&["pet", "city", "teacher"], &[long.as_str(), "b", "c"]),
        json!({ "ids": ["pet", "city", "teacher"] }),
    ];
    for body in cases {
        app.state.limits.clear();
        let (s, out) = app.json(Method::PUT, URI, t, Some(body.clone())).await;
        assert!(s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY, "{body}: {s} {out}");
        assert!(!out.to_string().contains(&long));
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_questions").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_device_api_is_rate_limited_per_account() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "rl@example.com", "PC").await;
    let t = d.tokens.access_token.as_str();
    let mut reads = Vec::new();
    for _ in 0..12 {
        reads.push(app.json(Method::GET, URI, t, None).await.0);
    }
    assert!(reads[..10].iter().all(|s| *s == StatusCode::NOT_FOUND), "{reads:?}");
    assert_eq!(reads[10], StatusCode::TOO_MANY_REQUESTS, "{reads:?}");
    let mut writes = Vec::new();
    for _ in 0..6 {
        writes.push(app.json(Method::PUT, URI, t, Some(put_body(&["pet", "pet", "car"], &ANSWERS))).await.0);
    }
    assert!(writes[..5].iter().all(|s| *s == StatusCode::BAD_REQUEST), "{writes:?}");
    assert_eq!(writes[5], StatusCode::TOO_MANY_REQUESTS, "{writes:?}");
    let (s, _) = app.json(Method::PUT, URI, t, Some(put_body(&IDS, &ANSWERS))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "a good body waits too");
    app.db.drop_db().await;
}

// ------------------------------------------------------- export and deletion

#[tokio::test]
async fn the_export_lists_the_questions_but_never_the_verifier() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "ex@example.com", "PC").await;
    let t = d.tokens.access_token.as_str();
    let (_, before) = app.json(Method::GET, "/v1/me/export", t, None).await;
    assert_eq!(before["security_questions"], Value::Null, "{before}");
    assert_eq!(app.json(Method::PUT, URI, t, Some(put_body(&IDS, &ANSWERS))).await.0, StatusCode::NO_CONTENT);
    let (s, export) = app.json(Method::GET, "/v1/me/export", t, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(export["security_questions"]["ids"], json!(IDS), "{export}");
    assert!(export["security_questions"]["updated_at"].is_string(), "{export}");
    let text = export.to_string();
    assert!(!text.contains("argon2") && !text.contains("verifier"), "{text}");
    assert_no_answer_in(&text, "the export");

    let cookie = web_sign_in(&app, "ex@example.com").await;
    let (s, _, web) = get(&app, "/account/privacy/export", &cookie).await;
    assert_eq!(s, StatusCode::OK, "{web}");
    assert!(web.contains("\"security_questions\"") && !web.contains("argon2"), "{web}");
    app.db.drop_db().await;
}

#[tokio::test]
async fn closing_the_account_removes_its_questions() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "gone@example.com", "PC").await;
    let t = d.tokens.access_token.as_str();
    let id = account_id(&app, "gone@example.com").await;
    assert_eq!(app.json(Method::PUT, URI, t, Some(put_body(&IDS, &ANSWERS))).await.0, StatusCode::NO_CONTENT);
    assert!(stored(&app, id).await.is_some());
    let (s, _) = app.json(Method::POST, "/v1/me/delete", t, Some(json!({ "password": PASSWORD }))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(stored(&app, id).await.is_none());
    app.db.drop_db().await;
}

// ------------------------------------------------------- review follow-ups

#[tokio::test]
async fn verifier_hashes_have_their_own_slot_and_say_busy_instead_of_waiting() {
    let Some(app) = app().await else { return };
    let hold = app.state.questions_heavy.try_acquire().expect("the one slot");
    // Sign-ins never need that slot.
    let d = sign_up(&app, "busy@example.com", "PC").await;
    let (s, _) = app.json(Method::PUT, URI, &d.tokens.access_token, Some(put_body(&IDS, &ANSWERS))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    for _ in 0..3 {
        let (s, out) = web_signup(&app, "wait@example.com", &good_questions()).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{out}");
        assert!(out.contains("role=\"alert\"") && out.contains("busy"), "{out}");
        assert_no_answer_in(&out, "the busy page");
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pending_signups").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);
    let cookie = web_sign_in(&app, "busy@example.com").await;
    let (_, _, page) = get(&app, "/account/security", &cookie).await;
    let mut f = vec![("csrf", hidden(&page, "csrf")), ("current", PASSWORD.to_owned())];
    f.extend(good_questions().into_iter().map(|(k, v)| (k, v.to_owned())));
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (*a, b.as_str())).collect();
    let (_, h, _) = post(&app, "/account/security/questions", &cookie, &refs).await;
    assert_eq!(location(&h), "/account/security?done=busy");
    drop(hold);
    // The busy tries spent nothing the person needs: the sign-up goes through now.
    let (s, out) = web_signup(&app, "wait@example.com", &good_questions()).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(app.state.outbox.last_to("wait@example.com").is_some(), "the letter goes out");
    app.db.drop_db().await;
}

#[tokio::test]
async fn changing_questions_on_the_website_needs_a_recent_sign_in_and_tells_the_owner() {
    let Some(app) = app().await else { return };
    confirm_account(&app, "told@example.com").await;
    let id = account_id(&app, "told@example.com").await;
    let cookie = web_sign_in(&app, "told@example.com").await;
    let (_, _, page) = get(&app, "/account/security", &cookie).await;
    let mut f = vec![("csrf", hidden(&page, "csrf")), ("current", PASSWORD.to_owned())];
    f.extend(good_questions().into_iter().map(|(k, v)| (k, v.to_owned())));
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (*a, b.as_str())).collect();

    sqlx::query("UPDATE web_sessions SET auth_at = now() - interval '1 hour'").execute(&app.db.pool).await.unwrap();
    let before = app.state.outbox.all().len();
    let (s, h, _) = post(&app, "/account/security/questions", &cookie, &refs).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(location(&h).starts_with("/signin?next="), "{}", location(&h));
    assert!(stored(&app, id).await.is_none(), "an old session changes nothing");
    assert_eq!(app.state.outbox.all().len(), before);

    sqlx::query("UPDATE web_sessions SET auth_at = now()").execute(&app.db.pool).await.unwrap();
    let (_, h, _) = post(&app, "/account/security/questions", &cookie, &refs).await;
    assert_eq!(location(&h), "/account/security?done=questions");
    assert!(stored(&app, id).await.is_some());
    let letter = app.state.outbox.last_to("told@example.com").expect("a letter to the owner");
    assert!(letter.subject.contains("security questions"), "{}", letter.subject);
    assert!(letter.body.contains("questions de sécurité"), "{}", letter.body);
    assert_no_answer_in(&letter.body, "the letter");
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_refused_second_put_spends_no_write_token() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "once@example.com", "PC").await;
    let t = d.tokens.access_token.as_str();
    assert_eq!(app.json(Method::PUT, URI, t, Some(put_body(&IDS, &ANSWERS))).await.0, StatusCode::NO_CONTENT);
    for _ in 0..8 {
        assert_eq!(app.json(Method::PUT, URI, t, Some(put_body(&IDS, &ANSWERS))).await.0, StatusCode::CONFLICT);
    }
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_website_replaces_questions_a_pc_set() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "both@example.com", "PC").await;
    let id = account_id(&app, "both@example.com").await;
    assert_eq!(
        app.json(Method::PUT, URI, &d.tokens.access_token, Some(put_body(&["car", "food", "school"], &["Lada", "Kiwi", "Zorglub"]))).await.0,
        StatusCode::NO_CONTENT
    );
    let cookie = web_sign_in(&app, "both@example.com").await;
    let (_, _, page) = get(&app, "/account/security", &cookie).await;
    assert!(page.contains("<option value=\"car\" selected>"), "the page shows the PC's choice");
    let mut f = vec![("csrf", hidden(&page, "csrf")), ("current", PASSWORD.to_owned())];
    f.extend(good_questions().into_iter().map(|(k, v)| (k, v.to_owned())));
    let refs: Vec<(&str, &str)> = f.iter().map(|(a, b)| (*a, b.as_str())).collect();
    let (_, h, _) = post(&app, "/account/security/questions", &cookie, &refs).await;
    assert_eq!(location(&h), "/account/security?done=questions");
    let (q1, q2, q3, verifier) = stored(&app, id).await.unwrap();
    assert_eq!([q1.as_str(), q2.as_str(), q3.as_str()], IDS);
    assert!(questions::verify(&verifier, &ANSWERS));
    app.db.drop_db().await;
}
