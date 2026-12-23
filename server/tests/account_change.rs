//! The two changes a PC can ask for that decide who gets into an account:
//! new security questions (as a hash made on the PC) and a new email address.

#[allow(dead_code)]
mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use common::*;
use serde_json::{json, Value};
use uuid::Uuid;

const URI: &str = "/v1/me/recovery-questions";
const CHANGE: &str = "/v1/me/email/change";
const CONFIRM: &str = "/v1/me/email/change/confirm";
const IDS: [&str; 3] = ["pet", "city", "teacher"];

fn phc(params: &str, fill: char) -> String {
    format!("$argon2id$v=19${params}${}${}", "A".repeat(22), format!("{}{}", fill.to_string().repeat(42), 'A'))
}

fn good() -> String {
    phc("m=65536,t=3,p=1", 'B')
}

fn other() -> String {
    phc("m=262144,t=10,p=4", 'C')
}

async fn put(app: &App, token: &str, body: Value) -> (StatusCode, Value) {
    app.json(Method::PUT, URI, token, Some(body)).await
}

async fn stored_verifier(app: &App, email: &str) -> Option<String> {
    sqlx::query_as::<_, (String,)>(
        "SELECT q.verifier FROM recovery_questions q JOIN accounts a ON a.id = q.account_id WHERE a.email = $1",
    )
    .bind(email)
    .fetch_optional(&app.db.pool)
    .await
    .unwrap()
    .map(|r| r.0)
}

async fn account_id(app: &App, email: &str) -> Uuid {
    sqlx::query_as::<_, (Uuid,)>("SELECT id FROM accounts WHERE email = $1")
        .bind(email)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
        .0
}

async fn address_of(app: &App, id: Uuid) -> String {
    sqlx::query_as::<_, (String,)>("SELECT email FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
        .0
}

fn letters_to(app: &App, address: &str) -> usize {
    app.state.outbox.all().iter().filter(|m| m.to == address).count()
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn unbase32(s: &str) -> Vec<u8> {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = A.iter().position(|&a| a == c).expect("base32") as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Turns two-step verification on; gives the ten recovery codes.
async fn enrol(app: &App, access: &str) -> Vec<String> {
    let (s, start) = app.json(Method::POST, "/v1/me/totp/start", access, None).await;
    assert_eq!(s, StatusCode::OK, "{start}");
    let secret = unbase32(start["secret"].as_str().unwrap());
    let code = raye_account_server::otp::code_at(&secret, now());
    let (s, out) = app.json(Method::POST, "/v1/me/totp/confirm", access, Some(json!({"code": code}))).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    out["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect()
}

async fn app_totp() -> Option<App> {
    app_with(|c| c.totp_key = Some(raye_account_server::otp::SecretKey([7u8; 32]))).await
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ------------------------------------------------------------ the questions

#[tokio::test]
async fn a_pc_sends_a_hash_and_never_the_answers() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "hash@example.com", "A").await;
    let log = Log::default();
    let sink = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(move || sink.clone()).finish(),
    );

    let (s, b) = put(&app, &d.tokens.access_token, json!({"ids": IDS, "verifier": good()})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    assert_eq!(stored_verifier(&app, "hash@example.com").await, Some(good()));
    let (s, b) = app.json(Method::GET, URI, &d.tokens.access_token, None).await;
    assert_eq!((s, b), (StatusCode::OK, json!({"ids": IDS, "verifier": good()})));

    let (s, b) = put(&app, &d.tokens.access_token, json!({"ids": IDS, "verifier": other(), "password": PASSWORD})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("security questions"), "the log was captured: {text}");
    for secret in [good(), other(), PASSWORD.to_owned(), "C".repeat(42), "B".repeat(42)] {
        assert!(!text.contains(&secret), "the log holds {secret}");
    }
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_hostile_hash_is_refused() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "bounds@example.com", "A").await;
    let t = &d.tokens.access_token;
    let (salt, hash) = ("A".repeat(22), "A".repeat(43));
    let bad = [
        phc("m=262145,t=3,p=1", 'B'),
        phc("m=4294967295,t=3,p=1", 'B'),
        phc("m=65536,t=11,p=1", 'B'),
        phc("m=65536,t=0,p=1", 'B'),
        phc("m=65536,t=3,p=5", 'B'),
        phc("m=65536,t=3,p=0", 'B'),
        phc("m=7,t=3,p=1", 'B'),
        phc("m=16,t=3,p=4", 'B'),
        phc("m=65536,t=3,p=1,keyid=AAAA", 'B'),
        phc("t=3,m=65536,p=1", 'B'),
        good().replace("argon2id", "argon2i"),
        good().replace("v=19", "v=16"),
        format!("$argon2id$v=19$m=65536,t=3,p=1${salt}"),
        format!("$argon2id$v=19$m=65536,t=3,p=1${}${hash}", "A".repeat(10)),
        format!("$argon2id$v=19$m=65536,t=3,p=1${salt}${}", "A".repeat(15)),
        format!("$argon2id$v=19$m=65536,t=3,p=1${salt}${}", "A".repeat(400)),
        format!("$argon2id$v=19$m=65536,t=3,p=1${salt}${hash}$extra"),
        format!("{}\n", good()),
        "montreal".to_owned(),
        String::new(),
    ];
    for v in bad {
        app.state.limits.clear();
        let (s, b) = put(&app, t, json!({"ids": IDS, "verifier": v})).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")), "{v:?} {b}");
    }
    for ids in [json!(["pet", "city"]), json!(["pet", "city", "pet"]), json!(["pet", "city", "dog"])] {
        let (s, b) = put(&app, t, json!({"ids": ids, "verifier": good()})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    }
    let both = json!({"ids": IDS, "verifier": good(), "answers": ["a", "b", "c"]});
    assert_eq!(put(&app, t, both).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(put(&app, t, json!({"ids": IDS})).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(stored_verifier(&app, "bounds@example.com").await, None);
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_device_token_alone_cannot_replace_the_questions() {
    let Some(app) = app().await else { return };
    let email = "replace@example.com";
    let d = sign_up(&app, email, "A").await;
    let t = &d.tokens.access_token;
    assert_eq!(put(&app, t, json!({"ids": IDS, "verifier": good()})).await.0, StatusCode::NO_CONTENT);
    let before = letters_to(&app, email);

    let (s, b) = put(&app, t, json!({"ids": IDS, "verifier": other()})).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("password_required")), "{b}");
    let (s, b) = put(&app, t, json!({"ids": IDS, "verifier": other(), "password": "not the password"})).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("wrong_password")), "{b}");
    // The answers form never replaces, with or without the password.
    let old = json!({"ids": IDS, "answers": ["a", "b", "c"], "password": PASSWORD});
    assert_eq!(put(&app, t, old).await.0, StatusCode::CONFLICT);
    assert_eq!(stored_verifier(&app, email).await, Some(good()));
    assert_eq!(letters_to(&app, email), before, "no letter for a refused change");

    let (s, b) = put(&app, t, json!({"ids": ["car", "food", "school"], "verifier": other(), "password": PASSWORD})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    assert_eq!(stored_verifier(&app, email).await, Some(other()));
    let letter = app.state.outbox.last_to(email).unwrap();
    assert!(letter.subject.starts_with("Your security questions were changed"), "{}", letter.subject);
    assert_eq!(letters_to(&app, email), before + 1);
    app.db.drop_db().await;
}

#[tokio::test]
async fn guessing_the_password_through_the_questions_is_rate_limited() {
    let Some(app) = app().await else { return };
    let email = "brute@example.com";
    let d = sign_up(&app, email, "A").await;
    let t = &d.tokens.access_token;
    assert_eq!(put(&app, t, json!({"ids": IDS, "verifier": good()})).await.0, StatusCode::NO_CONTENT);
    for i in 0..5 {
        let (s, b) = put(&app, t, json!({"ids": IDS, "verifier": other(), "password": format!("guess number {i}")})).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    }
    let (s, b) = put(&app, t, json!({"ids": IDS, "verifier": other(), "password": PASSWORD})).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::TOO_MANY_REQUESTS, Some("slow_down")), "{b}");
    // The same guesses count against the address change.
    let (s, _) = app
        .json(Method::POST, CHANGE, t, Some(json!({"password": PASSWORD, "new_email": "x@example.com"})))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(stored_verifier(&app, email).await, Some(good()));
    app.db.drop_db().await;
}

#[tokio::test]
async fn with_two_step_on_both_changes_ask_for_a_code() {
    let Some(app) = app_totp().await else { return };
    let email = "two@example.com";
    let d = sign_up(&app, email, "A").await;
    let t = &d.tokens.access_token;
    assert_eq!(put(&app, t, json!({"ids": IDS, "verifier": good()})).await.0, StatusCode::NO_CONTENT);
    let codes = enrol(&app, t).await;

    let change = json!({"ids": IDS, "verifier": other(), "password": PASSWORD});
    let mail = json!({"password": PASSWORD, "new_email": "moved@example.com"});
    for (method, uri, body) in [(Method::PUT, URI, change.clone()), (Method::POST, CHANGE, mail.clone())] {
        let (s, b) = app.json(method.clone(), uri, t, Some(body.clone())).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("totp_required")), "{uri} {b}");
        let mut wrong = body;
        wrong["totp"] = json!("000000x");
        let (s, b) = app.json(method, uri, t, Some(wrong)).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("wrong_totp")), "{uri} {b}");
    }
    assert_eq!(stored_verifier(&app, email).await, Some(good()));
    assert_eq!(letters_to(&app, "moved@example.com"), 0);

    let mut ok = change;
    ok["totp"] = json!(codes[0]);
    assert_eq!(put(&app, t, ok).await.0, StatusCode::NO_CONTENT);
    let mut ok = mail;
    ok["totp"] = json!(codes[1]);
    let (s, b) = app.json(Method::POST, CHANGE, t, Some(ok)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    app.db.drop_db().await;
}

// ------------------------------------------------------------- the address

async fn change(app: &App, token: &str, new_email: &str) -> (StatusCode, Value) {
    app.json(Method::POST, CHANGE, token, Some(json!({"password": PASSWORD, "new_email": new_email}))).await
}

async fn confirm(app: &App, token: &str, code: &str) -> (StatusCode, Value) {
    app.json(Method::POST, CONFIRM, token, Some(json!({"code": code}))).await
}

fn wrong_code(right: &str) -> String {
    format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000)
}

fn assert_invalid_code(r: (StatusCode, Value)) {
    assert_eq!((r.0, r.1["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_code")), "{}", r.1);
}

#[tokio::test]
async fn the_address_moves_only_with_the_password_and_the_code_from_the_new_one() {
    let Some(app) = app().await else { return };
    let (old, new) = ("old@example.com", "new@example.com");
    let d = sign_up(&app, old, "A").await;
    let t = &d.tokens.access_token;
    let id = account_id(&app, old).await;

    let (s, b) = app.json(Method::POST, CHANGE, t, Some(json!({"new_email": new}))).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("password_required")), "{b}");
    let (s, b) = app.json(Method::POST, CHANGE, t, Some(json!({"password": "nope nope nope", "new_email": new}))).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("wrong_password")), "{b}");
    for bad in ["not an address", "a@b.com,c@d.com", old, " OLD@example.com "] {
        assert_eq!(change(&app, t, bad).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(letters_to(&app, new), 0);

    let before = letters_to(&app, old);
    assert_eq!(change(&app, t, " New@Example.com ").await.0, StatusCode::NO_CONTENT);
    assert_eq!(letters_to(&app, old), before + 1, "the old address is told at once");
    let notice = app.state.outbox.last_to(old).unwrap();
    assert!(notice.body.contains(new) && notice.body.contains("Hello,") && notice.body.contains("Bonjour,"));
    let code = email_code_in_last_letter(&app, new);
    assert!(!notice.body.contains(&code), "the code goes to the new address only");
    assert_eq!(address_of(&app, id).await, old, "nothing moves before the code");
    let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT code_hash FROM email_changes WHERE account_id = $1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(stored.len(), 32, "a hash, not the code");

    // Outstanding links and codes of the old address.
    let other_device = sign_in(&app, old, "B").await;
    for sql in [
        "INSERT INTO password_resets (token_hash, account_id, expires_at) VALUES ('\\x01', $1, now() + interval '30 minutes')",
        "INSERT INTO email_tokens (token_hash, account_id, email, expires_at) VALUES ('\\x02', $1, 'old@example.com', now() + interval '1 day')",
        "INSERT INTO signin_codes (account_id, code_hash, expires_at) VALUES ($1, '\\x03', now() + interval '10 minutes')
         ON CONFLICT (account_id) DO UPDATE SET code_hash = '\\x03'",
    ] {
        sqlx::query(sql).bind(id).execute(&app.db.pool).await.unwrap();
    }

    let before = letters_to(&app, old);
    let (s, b) = confirm(&app, t, &code).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    let (email, verified): (String, bool) = sqlx::query_as("SELECT email, email_verified FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!((email.as_str(), verified), (new, true));
    assert_eq!(letters_to(&app, old), before + 1, "and told again when it happened");
    for table in ["password_resets", "email_tokens", "signin_codes", "email_changes"] {
        let (n,): (i64,) = sqlx::query_as(&format!(
            "SELECT count(*) FROM {table} WHERE account_id = $1{}",
            if table == "password_resets" { " AND used_at IS NULL" } else { "" }
        ))
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let (s, me) = app.json(Method::GET, "/v1/me", &other_device.tokens.access_token, None).await;
    assert_eq!((s, me["email"].as_str()), (StatusCode::OK, Some(new)), "the PCs stay signed in");
    assert_invalid_code(confirm(&app, t, &code).await);
    app.db.drop_db().await;
}

#[tokio::test]
async fn an_account_without_a_usable_password_cannot_move() {
    let Some(app) = app().await else { return };
    let email = "nopass@example.com";
    let d = sign_up(&app, email, "A").await;
    sqlx::query("UPDATE accounts SET password_hash = '' WHERE email = $1").bind(email).execute(&app.db.pool).await.unwrap();
    for password in ["", PASSWORD] {
        let body = json!({"password": password, "new_email": "gone@example.com"});
        let (s, b) = app.json(Method::POST, CHANGE, &d.tokens.access_token, Some(body)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    }
    assert_eq!(letters_to(&app, "gone@example.com"), 0);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_answer_does_not_say_whether_an_address_has_an_account() {
    let Some(app) = app().await else { return };
    let (mine, taken, free) = ("mine@example.com", "taken@example.com", "free@example.com");
    confirm_account(&app, taken).await;
    let d = sign_up(&app, mine, "A").await;
    let t = &d.tokens.access_token;
    let id = account_id(&app, mine).await;

    let (mine_before, taken_before) = (letters_to(&app, mine), letters_to(&app, taken));
    let for_taken = change(&app, t, taken).await;
    assert_eq!(letters_to(&app, mine), mine_before + 1);
    assert_eq!(letters_to(&app, taken), taken_before + 1, "its owner is told, once");
    let letter = app.state.outbox.last_to(taken).unwrap();
    assert!(!letter.body.lines().any(|l| l.trim().len() == 6 && l.trim().bytes().all(|b| b.is_ascii_digit())), "no code");

    let for_free = change(&app, t, free).await;
    assert_eq!(for_taken, for_free);
    assert_eq!(for_free.0, StatusCode::NO_CONTENT);
    assert_eq!(letters_to(&app, mine), mine_before + 2);

    // Both keep a pending row, and a wrong code reads the same on both.
    app.state.limits.clear();
    assert_eq!(change(&app, t, taken).await.0, StatusCode::NO_CONTENT);
    let pending: (i64,) = sqlx::query_as("SELECT count(*) FROM email_changes WHERE account_id = $1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(pending.0, 1);
    assert_invalid_code(confirm(&app, t, "000000").await);
    assert_eq!(address_of(&app, id).await, mine);
    app.db.drop_db().await;
}

#[tokio::test]
async fn the_code_gives_five_tries_and_fifteen_minutes() {
    let Some(app) = app().await else { return };
    let email = "tries@example.com";
    let d = sign_up(&app, email, "A").await;
    let t = &d.tokens.access_token;
    let id = account_id(&app, email).await;

    assert_eq!(change(&app, t, "a@example.com").await.0, StatusCode::NO_CONTENT);
    let code = email_code_in_last_letter(&app, "a@example.com");
    let (left,): (f64,) =
        sqlx::query_as("SELECT extract(epoch FROM expires_at - now())::float8 FROM email_changes WHERE account_id = $1")
            .bind(id)
            .fetch_one(&app.db.pool)
            .await
            .unwrap();
    assert!((840.0..=900.0).contains(&left), "{left}");
    for _ in 0..5 {
        app.state.limits.clear();
        assert_invalid_code(confirm(&app, t, &wrong_code(&code)).await);
    }
    app.state.limits.clear();
    assert_invalid_code(confirm(&app, t, &code).await);

    app.state.limits.clear();
    assert_eq!(change(&app, t, "b@example.com").await.0, StatusCode::NO_CONTENT);
    let code = email_code_in_last_letter(&app, "b@example.com");
    sqlx::query("UPDATE email_changes SET expires_at = now() - interval '1 second'").execute(&app.db.pool).await.unwrap();
    assert_invalid_code(confirm(&app, t, &code).await);
    assert_eq!(address_of(&app, id).await, email);
    app.db.drop_db().await;
}

#[tokio::test]
async fn asking_and_guessing_are_rate_limited_per_account_and_per_address() {
    let Some(app) = app().await else { return };
    let d = sign_up(&app, "flood@example.com", "A").await;
    let t = &d.tokens.access_token;
    for n in 0..3 {
        assert_eq!(change(&app, t, &format!("v{n}@example.com")).await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(change(&app, t, "v3@example.com").await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(letters_to(&app, "v3@example.com"), 0);

    app.state.limits.clear();
    for _ in 0..5 {
        assert_invalid_code(confirm(&app, t, "12").await);
    }
    assert_eq!(confirm(&app, t, "12").await.0, StatusCode::TOO_MANY_REQUESTS);

    // One PC address cannot keep asking by going from account to account.
    app.state.limits.clear();
    let mut tokens = Vec::new();
    for n in 0..3 {
        tokens.push(sign_up(&app, &format!("ip{n}@example.com"), "A").await.tokens.access_token);
    }
    app.state.limits.clear();
    let mut statuses = Vec::new();
    for (n, token) in tokens.iter().enumerate() {
        for m in 0..3 {
            statuses.push(change(&app, token, &format!("t{n}{m}@example.com")).await.0);
        }
    }
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");
    app.state.limits.clear();
    let mut statuses = Vec::new();
    for token in &tokens {
        for _ in 0..5 {
            statuses.push(confirm(&app, token, "12").await.0);
        }
    }
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");

    // Nor can one mailbox be flooded from several accounts.
    app.state.limits.clear();
    let mut statuses = Vec::new();
    for token in &tokens {
        for _ in 0..2 {
            statuses.push(change(&app, token, "victim@example.com").await.0);
        }
    }
    assert!(letters_to(&app, "victim@example.com") <= 3, "{statuses:?}");
    app.db.drop_db().await;
}

#[tokio::test]
async fn two_accounts_racing_for_one_address() {
    let Some(app) = app().await else { return };
    let prize = "prize@example.com";
    let a = sign_up(&app, "racer-a@example.com", "A").await;
    let b = sign_up(&app, "racer-b@example.com", "B").await;
    let (ta, tb) = (&a.tokens.access_token, &b.tokens.access_token);
    assert_eq!(change(&app, ta, prize).await.0, StatusCode::NO_CONTENT);
    let code_a = email_code_in_last_letter(&app, prize);
    assert_eq!(change(&app, tb, prize).await.0, StatusCode::NO_CONTENT);
    let code_b = email_code_in_last_letter(&app, prize);

    let (ra, rb) = tokio::join!(confirm(&app, ta, &code_a), confirm(&app, tb, &code_b));
    let (won, lost) = if ra.0 == StatusCode::NO_CONTENT { (ra, rb) } else { (rb, ra) };
    assert_eq!(won.0, StatusCode::NO_CONTENT, "{}", won.1);
    assert_invalid_code(lost);
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM accounts WHERE email = $1")
        .bind(prize)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    app.db.drop_db().await;
}

#[tokio::test]
async fn an_unconfirmed_claim_does_not_hold_the_address() {
    let Some(app) = app().await else { return };
    let wanted = "wanted@example.com";
    // A sign-up nobody confirmed, and an account from before confirmation.
    let (s, _) = sign_up_form(&app, wanted, PASSWORD).await;
    assert_eq!(s, StatusCode::OK);
    let link = token_of(&link_in_last_letter(&app, wanted));
    let squatter = Uuid::new_v4();
    sqlx::query("INSERT INTO accounts (id, email, email_verified, password_hash, display_name) VALUES ($1, $2, false, '', 'S')")
        .bind(squatter)
        .bind(wanted)
        .execute(&app.db.pool)
        .await
        .unwrap();
    let d = sign_up(&app, "mover@example.com", "A").await;
    let t = &d.tokens.access_token;
    assert_eq!(change(&app, t, wanted).await.0, StatusCode::NO_CONTENT);
    let code = email_code_in_last_letter(&app, wanted);
    let (s, b) = confirm(&app, t, &code).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");

    let (s, _, page) = app.form("/verify-email", &[("token", &link)]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "the old sign-up link is dead: {page}");
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM accounts WHERE email = $1")
        .bind(wanted)
        .fetch_one(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    app.db.drop_db().await;
}

#[tokio::test]
async fn a_password_reset_cancels_a_pending_change() {
    let Some(app) = app().await else { return };
    let email = "victim@example.com";
    let d = sign_up(&app, email, "A").await;
    assert_eq!(change(&app, &d.tokens.access_token, "thief@example.com").await.0, StatusCode::NO_CONTENT);
    let code = email_code_in_last_letter(&app, "thief@example.com");

    let (s, _, page) = app.form("/reset-password", &[("action", "request"), ("email", email)]).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let token = token_of(&link_in_last_letter(&app, email));
    let new = "another long password";
    let fields = [("action", "set"), ("token", token.as_str()), ("password", new), ("password2", new)];
    let (s, _, page) = app.form("/reset-password", &fields).await;
    assert_eq!(s, StatusCode::OK, "{page}");

    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM email_changes").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(confirm(&app, &d.tokens.access_token, &code).await.0, StatusCode::UNAUTHORIZED);
    app.db.drop_db().await;
}
