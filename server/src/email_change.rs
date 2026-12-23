//! Moving an account to another email address, asked from a PC.
//!
//! The address is what a password reset is mailed to, so moving it takes the
//! password (and the second factor), a code read in the new mailbox, and the
//! old mailbox is told when it is asked and when it happens. A request answers
//! the same, after the same work, whether the new address has an account or
//! not: its owner gets a notice instead of the code.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::Deserialize;
use sha2::Sha256;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::mail;
use crate::oauth::normalize_email;
use crate::tokens::{AuthDevice, ClientIp};
use crate::{ratelimit, Shared};

const CODE_TTL_MINUTES: i64 = 15;
const MAX_TRIES: i32 = 5;

/// Keyed with what only this process holds, like the sign-in codes: a copy
/// of the table is not a list of codes to try.
fn digest(app: &Shared, account: &Uuid, code: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256>>::new_from_slice(&app.form_key).expect("any key length");
    m.update(format!("email-change\n{account}\n{code}").as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// No Debug on purpose: the password must not reach a log line.
#[derive(Deserialize)]
pub struct ChangeBody {
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: String,
    new_email: String,
}

/// `POST /v1/me/email/change`: mails a code to the new address.
pub async fn request(
    State(app): State<Shared>,
    auth: AuthDevice,
    ClientIp(ip): ClientIp,
    Json(b): Json<ChangeBody>,
) -> Result<StatusCode> {
    let account = auth.account_id;
    let new = normalize_email(&b.new_email).ok_or(Error::BadRequest("new_email: not a valid address"))?;
    let (old,): (String,) = sqlx::query_as("SELECT email FROM accounts WHERE id = $1")
        .bind(account)
        .fetch_optional(&app.db)
        .await?
        .ok_or(Error::Unauthorized)?;
    if new == old {
        return Err(Error::BadRequest("new_email: that is already your address"));
    }
    crate::me::reauth(&app, account, b.password, b.totp).await?;
    // Spent the same way whoever holds the new address.
    if !app.limits.take("email-change", &account.to_string(), ratelimit::MAIL_PER_ACCOUNT)
        || !app.limits.take("email-change-ip", &ip.to_string(), ratelimit::RESET_IP)
        || !app.limits.take("email-change-to", &new, ratelimit::MAIL_PER_ACCOUNT)
    {
        return Err(Error::TooMany);
    }
    // Only a confirmed account holds an address, as at sign-up.
    let taken: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM accounts WHERE email = $1 AND email_verified")
        .bind(&new)
        .fetch_optional(&app.db)
        .await?;
    // Made and kept for a taken address too; it is just never mailed.
    let code = format!("{:06}", rand::rngs::OsRng.gen_range(0..1_000_000u32));
    sqlx::query("DELETE FROM email_changes WHERE expires_at < now()").execute(&app.db).await?;
    sqlx::query(
        "INSERT INTO email_changes (account_id, new_email, code_hash, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (account_id) DO UPDATE SET new_email = $2, code_hash = $3, expires_at = $4, tries = 0, created_at = now()",
    )
    .bind(account)
    .bind(&new)
    .bind(digest(&app, &account, &code))
    .bind(OffsetDateTime::now_utc() + Duration::minutes(CODE_TTL_MINUTES))
    .execute(&app.db)
    .await?;
    app.post(&old, mail::email_change_asked_letter(&new));
    match taken {
        Some(_) => app.post(&new, mail::email_change_taken_letter()),
        None => app.post(&new, mail::email_change_code_letter(&code)),
    }
    tracing::info!(account_id = %account, "change of email address asked");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ConfirmBody {
    code: String,
}

/// `POST /v1/me/email/change/confirm`: the code moves the account. Every
/// refusal of a code is the same `invalid_code`.
pub async fn confirm(
    State(app): State<Shared>,
    auth: AuthDevice,
    ClientIp(ip): ClientIp,
    Json(b): Json<ConfirmBody>,
) -> Result<StatusCode> {
    let account = auth.account_id;
    if !app.limits.take("email-change-confirm", &account.to_string(), ratelimit::TOTP_ACCOUNT)
        || !app.limits.take("email-change-confirm-ip", &ip.to_string(), ratelimit::SIGN_IN_IP)
    {
        return Err(Error::TooMany);
    }
    let code: String = b.code.chars().filter(|c| !c.is_whitespace()).collect();
    let mut tx = app.db.begin().await?;
    // The account first, in the order a password reset locks them.
    let (old,): (String,) = sqlx::query_as("SELECT email FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(account)
        .fetch_one(&mut *tx)
        .await?;
    let row: Option<(String, Vec<u8>, OffsetDateTime, i32)> = sqlx::query_as(
        "SELECT new_email, code_hash, expires_at, tries FROM email_changes WHERE account_id = $1 FOR UPDATE",
    )
    .bind(account)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((new, stored, expires_at, tries)) = row else {
        return Err(Error::InvalidCode);
    };
    if expires_at < OffsetDateTime::now_utc() || tries >= MAX_TRIES {
        return Err(Error::InvalidCode);
    }
    if !raye_account_common::ct_eq(&stored, &digest(&app, &account, &code)) {
        sqlx::query("UPDATE email_changes SET tries = tries + 1 WHERE account_id = $1")
            .bind(account)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(Error::InvalidCode);
    }
    // As when a sign-up is confirmed: whoever reads the mailbox takes the
    // address from claims that never proved anything.
    for sql in [
        "DELETE FROM accounts WHERE email = $1 AND NOT email_verified",
        "DELETE FROM pending_signups WHERE email = $1",
        "DELETE FROM invites WHERE email = $1",
    ] {
        sqlx::query(sql).bind(&new).execute(&mut *tx).await?;
    }
    // The unique index decides a race between two accounts.
    let moved = sqlx::query("UPDATE accounts SET email = $2, email_verified = true, updated_at = now() WHERE id = $1")
        .bind(account)
        .bind(&new)
        .execute(&mut *tx)
        .await;
    match moved {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Err(Error::InvalidCode),
        Err(e) => return Err(e.into()),
    }
    // Whatever was mailed to the old address, or started with it, is void.
    for sql in [
        "DELETE FROM password_resets WHERE account_id = $1 AND used_at IS NULL",
        "DELETE FROM email_tokens WHERE account_id = $1",
        "DELETE FROM signin_codes WHERE account_id = $1",
        "DELETE FROM oauth_codes WHERE account_id = $1",
        "DELETE FROM email_changes WHERE account_id = $1",
    ] {
        sqlx::query(sql).bind(account).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    app.post(&old, mail::email_changed_letter(&new));
    tracing::info!(account_id = %account, "email address changed");
    Ok(StatusCode::NO_CONTENT)
}
